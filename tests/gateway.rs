use minato::{Client, Config, Gateway, Https, Route};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    },
};

fn local(path: &std::path::Path) -> Config {
    let mut c = Config::new("myapp", path.join("state"));
    c.http_port = 0;
    c
}

fn request(host: &str) -> String {
    format!("GET /path?a=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

async fn get(addr: SocketAddr, host: &str) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request(host).as_bytes()).await.unwrap();
    let mut result = String::new();
    timeout(Duration::from_secs(5), client.read_to_string(&mut result))
        .await
        .unwrap()
        .unwrap();
    result
}

async fn backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    bytes.push(s.read_u8().await.unwrap());
                }
                let message = String::from_utf8(bytes).unwrap().to_ascii_lowercase();
                if message.contains("upgrade: websocket") {
                    s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
                    let mut msg = [0; 4];
                    while s.read_exact(&mut msg).await.is_ok() {
                        if s.write_all(&msg).await.is_err() {
                            break;
                        }
                    }
                } else {
                    s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{message}",
                            message.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shared_gateway_registration_is_live_and_rejects_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = local(tmp.path());
    config.control_socket = true;
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    assert!(Gateway::bind(config.clone()).await.is_err());
    let addr = gateway.http_addr().unwrap();
    assert!(gateway.https_addr().is_none());
    assert!(!config.directory.join("ca").exists());
    assert!(gateway.routes().add("loop", addr.port()).is_err());
    for bad in ["", "bad..label", ".test", "a.b/hi", "foo:12", "-invalid"] {
        assert!(gateway.routes().add(bad, 3000).is_err());
    }
    let serve = tokio::spawn(gateway.serve());
    let first = Client::new(config.socket());
    let other = Client::new(config.socket());
    let port = backend().await;
    first.add("api.shop", port).await.unwrap();
    assert!(other.add("API.shop", port).await.is_err());
    assert_eq!(
        other.list().await.unwrap()["api.shop"],
        Route {
            port,
            shared: false
        }
    );
    let resp = get(addr, "API.shop.localhost:8080").await;
    assert!(
        resp.contains("get /path?a=1") && resp.contains("x-forwarded-proto: http"),
        "{resp}"
    );
    for host in ["unknown.localhost", "api.shop.test", "api.shop.example.org"] {
        assert!(get(addr, host).await.contains("421"));
    }
    first.remove("api.shop").await.unwrap();
    assert!(get(addr, "api.shop.localhost").await.contains("421"));
    serve.abort();
    let _ = serve.await;
    assert!(!config.socket().exists());
}

#[tokio::test]
async fn https_uses_local_trust_redirects_only_registered_hosts_and_checks_sni() {
    for suffix in ["test", "tools.example"] {
        check_https_zone(suffix).await;
    }
}

async fn check_https_zone(suffix: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = local(tmp.path()).with_domain(suffix).unwrap();
    config.http_port = 0;
    config.https = Some(Https {
        address: Ipv4Addr::LOCALHOST,
        dns_port: 0,
        port: 0,
        public_port: 443,
    });
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    let http = gateway.http_addr().unwrap();
    let tls = gateway.https_addr().unwrap();
    let dns = gateway.dns_addr().unwrap();
    assert!(!config.socket().exists());
    gateway.routes().add("shop", backend().await).unwrap();
    let serve = tokio::spawn(gateway.serve());
    let registered = format!("shop.{suffix}");
    let reply = get(http, &registered).await;
    assert!(
        reply.contains("308") && reply.contains(&format!("https://{registered}/path?a=1")),
        "{reply}"
    );
    assert!(
        get(http, &format!("missing.{suffix}"))
            .await
            .contains("421")
    );
    assert!(get(http, "shop.other.example").await.contains("421"));
    if suffix != "test" {
        assert!(get(http, "shop.test").await.contains("421"));
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in registered.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    socket.send_to(&query, dns).await.unwrap();
    let mut buf = [0; 512];
    let n = timeout(Duration::from_secs(3), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[n - 4..n], [127, 0, 0, 1]);
    let cert = fs::read(config.directory.join("ca/ca.crt")).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&cert).unwrap())
        .unwrap();
    let connector = TlsConnector::from(std::sync::Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let wrong = TcpStream::connect(tls).await.unwrap();
    assert!(
        connector
            .connect("shop.other.example".try_into().unwrap(), wrong)
            .await
            .is_err()
    );
    for host in [registered.as_str(), &format!("another.{suffix}")] {
        let s = TcpStream::connect(tls).await.unwrap();
        let mut conn = connector
            .connect(registered.clone().try_into().unwrap(), s)
            .await
            .unwrap();
        conn.write_all(request(host).as_bytes()).await.unwrap();
        let mut body = String::new();
        conn.read_to_string(&mut body).await.unwrap();
        assert!(
            body.contains(if host == registered {
                "x-forwarded-proto: https"
            } else {
                "421"
            }),
            "{body}"
        );
    }
    serve.abort();
}

async fn upgrade(s: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin), host: &str) {
    s.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), async {
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(s.read_u8().await.unwrap());
        }
        assert!(buf.starts_with(b"HTTP/1.1 101"));
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_is_bidirectional_and_closes_on_gateway_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let gateway = Gateway::bind(local(tmp.path())).await.unwrap();
    gateway.routes().add("web", backend().await).unwrap();
    let addr = gateway.http_addr().unwrap();
    let serve = tokio::spawn(gateway.serve());
    let mut s = TcpStream::connect(addr).await.unwrap();
    upgrade(&mut s, "web.localhost").await;
    serve.abort();
    let _ = serve.await;
    assert_closed(&mut s).await;
}

fn lan_config(path: &std::path::Path) -> Config {
    let mut cfg = local(path);
    cfg.lan = Some(minato::Lan {
        address: Ipv4Addr::LOCALHOST,
        http_port: 0,
        https_port: 0,
    });
    cfg
}

#[tokio::test]
async fn sharing_is_explicit_and_cannot_bind_a_wildcard() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = local(tmp.path());
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    assert!(gateway.certificate().is_none());
    let routes = gateway.routes();
    routes.add("app", 3000).unwrap();
    assert!(routes.share("app").is_err());
    assert!(!routes.list()["app"].shared);
    assert!(!config.directory.join("lan-ca").exists());
    drop(gateway);
    for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(203, 0, 113, 1)] {
        config.lan = Some(minato::Lan::new(ip));
        assert!(Gateway::bind(config.clone()).await.is_err());
    }
}

#[tokio::test]
async fn lan_qr_bootstraps_only_shared_hosts_and_never_serves_the_private_key() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let mut config = lan_config(tmp.path());
    config.control_socket = true;
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    let loopback = gateway.http_addr().unwrap();
    let tls = gateway.lan_https_addr().unwrap();
    let ca = gateway.certificate().unwrap();
    let url = ca.url();
    let uri: hyper::Uri = url.parse().unwrap();
    let authority = uri.authority().unwrap().as_str();
    let addr: SocketAddr = authority.parse().unwrap();
    assert_eq!(uri.scheme_str(), Some("http"));
    assert_eq!(uri.path(), "/ca.crt");
    let expected = qrcode::QrCode::new(&url).unwrap();
    assert_eq!(
        ca.qr_code().unwrap(),
        expected
            .render::<qrcode::render::unicode::Dense1x2>()
            .build()
    );
    assert_eq!(
        ca.qr_svg().unwrap(),
        expected.render::<qrcode::render::svg::Color>().build()
    );
    let fingerprint = ca.fingerprint();
    let target = backend().await;
    let routes = gateway.routes();
    routes.add("private", target).unwrap();
    assert!(routes.share("missing").is_err());
    let client = Client::new(config.socket());
    let serve = tokio::spawn(gateway.serve());
    client.add("api.shop", target).await.unwrap();
    assert!(!routes.list()["api.shop"].shared);
    client.share("API.shop").await.unwrap();
    assert_eq!(
        routes.list()["api.shop"],
        Route {
            port: target,
            shared: true
        }
    );
    assert_eq!(client.list().await.unwrap(), routes.list());
    assert!(get(loopback, "api.shop.localhost").await.contains("200 OK"));
    assert!(get(loopback, "api.shop.local").await.contains("421"));
    for host in [
        "private.local",
        "private.localhost",
        "api.shop.test",
        "missing.local",
    ] {
        assert!(get(addr, host).await.contains("421"));
    }
    let redirect = get(addr, "api.shop.local").await;
    assert!(
        redirect.contains(&format!("https://api.shop.local:{}/path?a=1", tls.port())),
        "{redirect}"
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n",
                uri.path()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = vec![];
    stream.read_to_end(&mut bytes).await.unwrap();
    let boundary = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(String::from_utf8_lossy(&bytes[..boundary]).contains("application/x-x509-ca-cert"));
    let download = &bytes[boundary + 4..];
    let public = fs::read(config.directory.join("lan-ca/ca.crt")).unwrap();
    assert_eq!(
        download,
        CertificateDer::from_pem_slice(&public).unwrap().as_ref()
    );
    assert_eq!(
        fingerprint
            .split(':')
            .map(|v| u8::from_str_radix(v, 16).unwrap())
            .collect::<Vec<_>>(),
        Sha256::digest(download).to_vec()
    );
    assert!(!config.directory.join("ca").exists());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!("GET /ca.key HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    assert!(text.contains("421"));

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(download.to_vec())).unwrap();
    let connector = TlsConnector::from(std::sync::Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    for host in ["api.shop.local", "private.local", "api.shop.localhost"] {
        let stream = TcpStream::connect(tls).await.unwrap();
        let mut conn = connector
            .connect("api.shop.local".try_into().unwrap(), stream)
            .await
            .unwrap();
        conn.write_all(request(host).as_bytes()).await.unwrap();
        let mut body = String::new();
        conn.read_to_string(&mut body).await.unwrap();
        assert!(body.contains(if host == "api.shop.local" {
            "x-forwarded-proto: https"
        } else {
            "421"
        }));
    }
    let mut websocket = connector
        .connect(
            "api.shop.local".try_into().unwrap(),
            TcpStream::connect(tls).await.unwrap(),
        )
        .await
        .unwrap();
    upgrade(&mut websocket, "api.shop.local").await;
    routes.unshare("API.shop").unwrap();
    assert_closed(&mut websocket).await;
    let listing = client.list().await.unwrap();
    assert_eq!(
        listing["api.shop"],
        Route {
            port: target,
            shared: false
        }
    );
    assert!(get(loopback, "api.shop.localhost").await.contains("200 OK"));
    assert!(get(addr, "api.shop.local").await.contains("421"));
    let stream = TcpStream::connect(tls).await.unwrap();
    assert!(
        connector
            .connect("api.shop.local".try_into().unwrap(), stream)
            .await
            .is_err()
    );
    routes.share("api.shop").unwrap();
    assert!(get(addr, "api.shop.local").await.contains("308"));
    client.unshare("api.shop").await.unwrap();
    assert!(!routes.list()["api.shop"].shared);
    client.remove("api.shop").await.unwrap();
    assert!(!routes.list().contains_key("api.shop"));
    serve.abort();
}

#[tokio::test]
async fn publishes_a_real_mdns_address_on_the_selected_interface() {
    use mdns_sd::{HostnameResolutionEvent, IfKind, ServiceDaemon};
    let tmp = tempfile::tempdir().unwrap();
    let gateway = Gateway::bind(lan_config(tmp.path())).await.unwrap();
    let name = format!("dev-{}.shop", std::process::id());
    let host = format!("{name}.local.");
    let resolver = ServiceDaemon::new().unwrap();
    resolver.disable_interface(IfKind::All).unwrap();
    resolver.enable_interface(IfKind::LoopbackV4).unwrap();
    let events = resolver.resolve_hostname(&host, Some(6000)).unwrap();
    gateway.routes().add(&name, backend().await).unwrap();
    gateway.routes().share(&name).unwrap();
    let mut found = false;
    while let Ok(event) = events.recv_timeout(Duration::from_secs(8)) {
        match event {
            HostnameResolutionEvent::AddressesFound(domain, addresses) if domain == host => {
                found = addresses
                    .iter()
                    .any(|a| a.to_ip_addr() == Ipv4Addr::LOCALHOST);
                break;
            }
            HostnameResolutionEvent::SearchTimeout(_) => break,
            _ => {}
        }
    }
    gateway.routes().remove(&name).unwrap();
    resolver.shutdown().unwrap();
    assert!(found, "mDNS did not resolve {host} on loopback");
}

async fn assert_closed(stream: &mut (impl tokio::io::AsyncRead + Unpin)) {
    let result = timeout(Duration::from_secs(2), stream.read_u8())
        .await
        .expect("connection survived gateway shutdown");
    assert!(matches!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    ));
}

#[tokio::test]
async fn live_routes_work_without_a_directory_or_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let config = local(&tmp.path().join("z".repeat(120)));
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    let addr = gateway.http_addr().unwrap();
    let routes = gateway.routes();
    let serving = tokio::spawn(gateway.serve());
    let port = backend().await;
    assert!(get(addr, "api.localhost").await.contains("421"));
    routes.add("API", port).unwrap();
    assert!(get(addr, "api.localhost").await.contains("200 OK"));
    assert_eq!(
        routes.clone().list()["api"],
        Route {
            port,
            shared: false
        }
    );
    routes.remove("api").unwrap();
    assert!(get(addr, "api.localhost").await.contains("421"));
    assert!(!config.directory.exists());
    serving.abort();
    let _ = serving.await;
    assert!(routes.add("api", port).is_err());
    assert!(routes.list().is_empty());
}

#[tokio::test]
async fn keep_alive_connections_cannot_outlive_a_gateway_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = local(tmp.path());
    let gateway = Gateway::bind(cfg.clone()).await.unwrap();
    let addr = gateway.http_addr().unwrap();
    let routes = gateway.routes();
    routes.add("api", backend().await).unwrap();
    let serving = tokio::spawn(gateway.serve());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Two requests on the same connection prove it was reusable before cancellation.
    for _ in 0..2 {
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: api.localhost\r\n\r\n")
            .await
            .unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await.unwrap());
        }
        let headers = String::from_utf8(headers).unwrap().to_lowercase();
        assert!(headers.starts_with("http/1.1 200"));
        let len = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        stream.read_exact(&mut vec![0; len]).await.unwrap();
    }
    serving.abort();
    let _ = serving.await;
    cfg.http_port = addr.port();
    let replacement = Gateway::bind(cfg).await.unwrap();
    let next = tokio::spawn(replacement.serve());
    assert_closed(&mut stream).await;
    assert!(get(addr, "api.localhost").await.contains("421"));
    assert!(routes.list().is_empty());
    next.abort();
}
