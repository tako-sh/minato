use minato::{Client, Config, Gateway, Https, ca::Authority};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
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
                    s.read_exact(&mut msg).await.unwrap();
                    s.write_all(&msg).await.unwrap();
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
    let config = local(tmp.path());
    let gateway = Gateway::bind(config.clone()).await.unwrap();
    assert!(Gateway::bind(config.clone()).await.is_err());
    let addr = gateway.http_addr().unwrap();
    assert!(gateway.https_addr().is_none());
    assert!(!config.directory.join("ca").exists());
    assert!(gateway.add("loop", addr.port()).is_err());
    for bad in ["", "bad..label", ".test", "a.b/hi", "foo:12", "-invalid"] {
        assert!(gateway.add(bad, 3000).is_err());
    }
    let serve = tokio::spawn(gateway.serve());
    let first = Client::new(config.socket());
    let other = Client::new(config.socket());
    let port = backend().await;
    first.add("api.shop", port).await.unwrap();
    assert!(other.add("API.shop", port).await.is_err());
    assert_eq!(other.list().await.unwrap()["api.shop"], port);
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
    let tmp = tempfile::tempdir().unwrap();
    let mut config = local(tmp.path());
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
    gateway.add("shop", backend().await).unwrap();
    let serve = tokio::spawn(gateway.serve());
    let reply = get(http, "shop.test").await;
    assert!(
        reply.contains("308") && reply.contains("https://shop.test/path?a=1"),
        "{reply}"
    );
    assert!(get(http, "missing.test").await.contains("421"));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(
            b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x04shop\x04test\0\0\x01\0\x01",
            dns,
        )
        .await
        .unwrap();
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
    for host in ["shop.test", "another.test"] {
        let s = TcpStream::connect(tls).await.unwrap();
        let mut conn = connector
            .connect("shop.test".try_into().unwrap(), s)
            .await
            .unwrap();
        conn.write_all(request(host).as_bytes()).await.unwrap();
        let mut body = String::new();
        conn.read_to_string(&mut body).await.unwrap();
        assert!(
            body.contains(if host == "shop.test" {
                "x-forwarded-proto: https"
            } else {
                "421"
            }),
            "{body}"
        );
    }
    serve.abort();
}

#[tokio::test]
async fn upgrades_remain_bidirectional() {
    let tmp = tempfile::tempdir().unwrap();
    let gateway = Gateway::bind(local(tmp.path())).await.unwrap();
    gateway.add("web", backend().await).unwrap();
    let addr = gateway.http_addr().unwrap();
    let serve = tokio::spawn(gateway.serve());
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: web.localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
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
    serve.abort();
}

#[test]
fn private_ca_is_reused_and_never_replaced_on_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("authority");
    let load = || Authority::load_or_create(&dir, "example-dev");
    let ca = load().unwrap();
    assert_eq!(
        fs::metadata(dir.join("ca.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(ca.certificate_pem(), load().unwrap().certificate_pem());
    assert!(ca.server_config("example.org").is_err());
    assert!(Authority::load_or_create(&dir, "other").is_err());
    fs::write(dir.join("ca.key"), "broken").unwrap();
    assert!(load().is_err());
    assert_eq!(fs::read_to_string(dir.join("ca.key")).unwrap(), "broken");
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
    assert!(gateway.share("app", 3000).is_err());
    gateway.add("app", 3000).unwrap();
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
    let config = lan_config(tmp.path());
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
    gateway.add("private", target).unwrap();
    assert!(gateway.share("private", target).is_err());
    let client = Client::new(config.socket());
    let serve = tokio::spawn(gateway.serve());
    client.share("API.shop", target).await.unwrap();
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
    client.remove("api.shop").await.unwrap();
    assert!(get(addr, "api.shop.local").await.contains("421"));
    let stream = TcpStream::connect(tls).await.unwrap();
    assert!(
        connector
            .connect("api.shop.local".try_into().unwrap(), stream)
            .await
            .is_err()
    );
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
    gateway.share(&name, backend().await).unwrap();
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
    gateway.remove(&name).unwrap();
    resolver.shutdown().unwrap();
    assert!(found, "mDNS did not resolve {host} on loopback");
}
