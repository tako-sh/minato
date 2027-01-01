//! HTTP/1 proxy with streaming request/response bodies and WebSocket upgrades.
use super::Routes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, io, net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{LazyConfigAcceptor, rustls::server::Acceptor};

#[derive(Clone, Copy)]
pub(super) enum Endpoint {
    Http,
    Https,
    LanHttp,
    LanHttps,
}

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

fn reply(code: StatusCode) -> Response<Body> {
    Response::builder()
        .status(code)
        .body(
            Full::new(Bytes::from(code.canonical_reason().unwrap_or("")))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn strip(headers: &mut hyper::HeaderMap, upgrade: bool) {
    let names: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for name in names {
        if !(upgrade && name.eq_ignore_ascii_case("upgrade")) && !name.eq_ignore_ascii_case("host")
        {
            headers.remove(&name);
        }
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("upgrade"),
        );
    } else {
        headers.remove(header::UPGRADE);
    }
}

async fn forward(
    routes: &Routes,
    mut req: Request<Incoming>,
    port: u16,
    secure: bool,
) -> anyhow::Result<Response<Body>> {
    let upgrade = req
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let headers = req.headers_mut();
    strip(headers, upgrade);
    for name in [
        "forwarded",
        "x-forwarded-host",
        "x-forwarded-for",
        "x-forwarded-port",
        "x-real-ip",
    ] {
        headers.remove(name);
    }
    headers.insert(
        "x-forwarded-proto",
        header::HeaderValue::from_static(if secure { "https" } else { "http" }),
    );
    let upstream = timeout(
        Duration::from_secs(5),
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await?;
    routes.spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut res = sender.send_request(req).await?;
    let switching = res.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching {
        let Some(incoming) = client_upgrade else {
            return Ok(reply(StatusCode::BAD_GATEWAY));
        };
        let outgoing = hyper::upgrade::on(&mut res);
        routes.spawn(async move {
            if let Ok((a, b)) = tokio::try_join!(incoming, outgoing) {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(a), &mut TokioIo::new(b)).await;
            }
        });
    }
    strip(res.headers_mut(), switching);
    Ok(res.map(|body| body.boxed_unsync()))
}

async fn route(
    req: Request<Incoming>,
    routes: &Routes,
    endpoint: Endpoint,
    sni: Option<&str>,
) -> Response<Body> {
    if req.method() == hyper::Method::CONNECT
        || req.uri().authority().is_some()
        || req.headers().get_all(header::HOST).iter().count() != 1
    {
        return reply(StatusCode::BAD_REQUEST);
    }
    let Some(authority) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.parse::<hyper::http::uri::Authority>().ok())
    else {
        return reply(StatusCode::BAD_REQUEST);
    };
    let host = authority.host().trim_end_matches('.').to_ascii_lowercase();
    if sni.is_some_and(|s| s != host) {
        return reply(StatusCode::MISDIRECTED_REQUEST);
    }
    let Some(state) = routes.state.upgrade() else {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (name, redirect, shared) = match endpoint {
        Endpoint::LanHttp | Endpoint::LanHttps => {
            let Some(lan) = &state.lan else {
                return reply(StatusCode::SERVICE_UNAVAILABLE);
            };
            let cert = &lan.certificate;
            if matches!(endpoint, Endpoint::LanHttp)
                && host == cert.address.ip().to_string()
                && req.uri().path() == "/ca.crt"
            {
                if req.method() != hyper::Method::GET && req.method() != hyper::Method::HEAD {
                    return reply(StatusCode::METHOD_NOT_ALLOWED);
                }
                return Response::builder()
                    .header(header::CONTENT_TYPE, "application/x-x509-ca-cert")
                    .header(header::CONTENT_DISPOSITION, "attachment; filename=ca.crt")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(
                        Full::new(Bytes::copy_from_slice(&cert.der))
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    )
                    .unwrap();
            }
            (
                host.strip_suffix(".local"),
                Some(lan.mdns.https.port()),
                true,
            )
        }
        Endpoint::Http if host.ends_with(".localhost") => {
            (host.strip_suffix(".localhost"), None, false)
        }
        _ if state.redirect.is_some() => (state.domain.relative(&host), state.redirect, false),
        _ => return reply(StatusCode::MISDIRECTED_REQUEST),
    };
    let port = name.and_then(|name| {
        let map = state.map.read().unwrap();
        let route = map.get(name)?;
        (!shared || route.shared.is_some()).then_some(route.target)
    });
    let Some(port) = port else {
        return reply(StatusCode::MISDIRECTED_REQUEST);
    };
    if sni.is_none()
        && let Some(https) = redirect
    {
        let suffix = if https == 443 {
            String::new()
        } else {
            format!(":{https}")
        };
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
        return Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(header::LOCATION, format!("https://{host}{suffix}{path}"))
            .body(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
            .unwrap();
    }
    drop(state);
    forward(routes, req, port, sni.is_some())
        .await
        .unwrap_or_else(|_| reply(StatusCode::BAD_GATEWAY))
}

async fn http(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    routes: Routes,
    endpoint: Endpoint,
    sni: Option<String>,
) {
    let service = service_fn(|req| async {
        Ok::<_, Infallible>(route(req, &routes, endpoint, sni.as_deref()).await)
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(20))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

async fn tls(stream: TcpStream, mut routes: Routes, endpoint: Endpoint) -> anyhow::Result<()> {
    let (stream, name) = timeout(Duration::from_secs(10), async {
        let hello = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let host = hello
            .client_hello()
            .server_name()
            .ok_or_else(|| io::Error::other("missing SNI"))?
            .to_ascii_lowercase();
        let config = {
            let state = routes.state()?;
            let map = state.map.read().unwrap();
            match endpoint {
                Endpoint::LanHttps => host
                    .strip_suffix(".local")
                    .and_then(|name| map.get(name)?.shared.as_ref())
                    .map(|ad| {
                        // End existing LAN sessions and upgrades on unshare,
                        // even if the same name is immediately shared again.
                        routes.tasks = std::sync::Arc::downgrade(&ad.tasks);
                        ad.tls.clone()
                    }),
                Endpoint::Https => state
                    .domain
                    .relative(&host)
                    .and_then(|name| map.get(name)?.tls.clone()),
                _ => None,
            }
            .ok_or_else(|| io::Error::other("unregistered host"))?
        };
        Ok::<_, anyhow::Error>((hello.into_stream(config).await?, host))
    })
    .await??;
    routes.spawn(http(stream, routes.clone(), endpoint, Some(name)));
    Ok(())
}

pub(super) async fn listen(
    listener: &TcpListener,
    routes: &Routes,
    endpoint: Endpoint,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let handle = routes.clone();
        routes.spawn(async move {
            if matches!(endpoint, Endpoint::Https | Endpoint::LanHttps) {
                let _ = tls(stream, handle, endpoint).await;
            } else {
                http(stream, handle, endpoint, None).await;
            }
        });
    }
}
