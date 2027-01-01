//! A loopback gateway for local development. See [Gateway] and [Client].
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};
use tokio::net::{TcpListener, UdpSocket, UnixListener};
use tokio_rustls::rustls::ServerConfig;
pub mod ca;
mod control;
pub mod dns;
mod proxy;
pub use control::Client;
#[cfg(feature = "cli")]
pub mod cli;

fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)?;
    let m = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    ensure!(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "{} must be a private directory owned by you (0700)",
        path.display()
    );
    Ok(())
}

fn validate_label(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 63
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid DNS label"
    );
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(name.len() <= 243, "name too long");
    name.split('.').try_for_each(validate_label)
}

/// A product can run the gateway in its own process or connect to an existing
/// gateway via its private control socket. No global state or implicit setup.
#[derive(Clone, Debug)]
pub struct Config {
    pub product: String,
    pub directory: PathBuf,
    pub http_port: u16,
    /// None means .localhost only. Enabling TLS also enables .test DNS.
    pub https: Option<Https>,
}

#[derive(Clone, Debug)]
pub struct Https {
    pub port: u16,
    pub dns_port: u16,
    pub address: Ipv4Addr,
    /// Public port after host forwarding, used in HTTP redirects.
    pub public_port: u16,
}

impl Config {
    pub fn new(product: impl Into<String>, directory: impl Into<PathBuf>) -> Self {
        Self {
            product: product.into(),
            directory: directory.into(),
            http_port: 8080,
            https: None,
        }
    }
    pub fn socket(&self) -> PathBuf {
        self.directory.join("control.sock")
    }
}

struct Route {
    target: u16,
    tls: Option<Arc<ServerConfig>>,
}

#[derive(Clone)]
struct Routes {
    ca: Option<Arc<ca::Authority>>,
    redirect: Option<u16>,
    listeners: Vec<u16>,
    map: Arc<RwLock<BTreeMap<String, Route>>>,
}

impl Routes {
    fn add(&self, name: &str, port: u16) -> Result<()> {
        validate_name(name)?;
        ensure!(
            port != 0 && !self.listeners.contains(&port),
            "expected a nonzero backend port distinct from the gateway"
        );
        let name = name.to_ascii_lowercase();
        let mut map = self.map.write().unwrap();
        ensure!(!map.contains_key(&name), "route already registered");
        let tls = self
            .ca
            .as_ref()
            .map(|ca| ca.server_config(&format!("{name}.test")))
            .transpose()?;
        map.insert(name, Route { target: port, tls });
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<()> {
        self.map
            .write()
            .unwrap()
            .remove(&name.to_ascii_lowercase())
            .context("unknown route")?;
        Ok(())
    }

    fn list(&self) -> BTreeMap<String, u16> {
        self.map
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.target))
            .collect()
    }
}

/// Bound listeners. Drop or cancel [Gateway::serve] to release them.
pub struct Gateway {
    http: TcpListener,
    secure: Option<(TcpListener, UdpSocket, Ipv4Addr)>,
    control: UnixListener,
    routes: Routes,
    _lock: fs::File,
    socket: PathBuf,
}

impl Gateway {
    pub async fn bind(config: Config) -> Result<Self> {
        validate_label(&config.product)?;
        private_dir(&config.directory)?;
        let lock = fs::File::open(&config.directory)?;
        lock.try_lock()
            .context("gateway already running for this directory")?;
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, config.http_port)).await?;
        let mut ca = None;
        let mut redirect = None;
        let secure = if let Some(tls) = &config.https {
            ensure!(
                tls.address.is_loopback() && tls.public_port > 0,
                "invalid HTTPS configuration"
            );
            let https = TcpListener::bind((Ipv4Addr::LOCALHOST, tls.port)).await?;
            let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, tls.dns_port)).await?;
            ca = Some(Arc::new(ca::Authority::load_or_create(
                &config.directory.join("ca"),
                &config.product,
            )?));
            redirect = Some(tls.public_port);
            Some((https, dns, tls.address))
        } else {
            None
        };
        let socket = config.socket();
        if let Ok(meta) = socket.symlink_metadata() {
            use std::os::unix::fs::FileTypeExt;
            ensure!(meta.file_type().is_socket(), "unexpected control path");
            fs::remove_file(&socket)?;
        }
        let control = UnixListener::bind(&socket)?;
        let mut listeners = vec![http.local_addr()?.port()];
        if let Some((tls, _, _)) = &secure {
            listeners.push(tls.local_addr()?.port());
        }
        Ok(Self {
            http,
            secure,
            control,
            routes: Routes {
                listeners,
                map: Default::default(),
                ca,
                redirect,
            },
            _lock: lock,
            socket,
        })
    }

    pub fn http_addr(&self) -> std::io::Result<SocketAddr> {
        self.http.local_addr()
    }
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.secure.as_ref()?.0.local_addr().ok()
    }
    pub fn dns_addr(&self) -> Option<SocketAddr> {
        self.secure.as_ref()?.1.local_addr().ok()
    }

    /// Register a short or dotted name, e.g. "api.shop", in this process.
    pub fn add(&self, name: &str, port: u16) -> Result<()> {
        self.routes.add(name, port)
    }
    pub fn remove(&self, name: &str) -> Result<()> {
        self.routes.remove(name)
    }

    pub async fn serve(self) -> Result<()> {
        let https = async {
            let Some((listener, dns, ip)) = &self.secure else {
                return std::future::pending().await;
            };
            tokio::select! {
                result=proxy::listen(listener,&self.routes,true)=>result,
                result=dns::run(dns,*ip)=>result
            }
        };
        tokio::select! {
            result=proxy::listen(&self.http,&self.routes,false)=>result?,
            result=https=>result?,
            result=control::run(&self.control,&self.routes)=>result?,
        }
        Ok(())
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}
