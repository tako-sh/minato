//! Local development domains via [Gateway], LAN sharing via [Lan], and tunnel routing via [SplitDns].
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, Weak},
};
use tokio::{
    net::{TcpListener, UdpSocket, UnixListener},
    task::JoinSet,
};
use tokio_rustls::rustls::ServerConfig;

mod ca;
mod control;
mod dns;
mod domain;
mod lan;
mod proxy;
pub mod setup;
mod split;

pub use control::Client;
pub use dns::{serve_dns, serve_test_dns};
pub use domain::Domain;
pub use lan::{Certificate, Lan, Mdns, certificate_qr};
pub use split::SplitDns;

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

/// The default HTTP gateway runs entirely in memory. HTTPS, LAN sharing
/// and the optional control socket require a private state directory.
#[derive(Clone, Debug)]
pub struct Config {
    pub product: String,
    pub directory: PathBuf,
    pub http_port: u16,
    /// Allow trusted local processes to manage routes via [Client].
    pub control_socket: bool,
    /// Local HTTPS and DNS suffix. Defaults to `.test`.
    pub domain: Domain,
    /// Optional loopback HTTPS and DNS listeners, independent of LAN mode.
    pub https: Option<Https>,
    /// Enables separate .local listeners for explicitly shared routes.
    pub lan: Option<Lan>,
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
            domain: Domain::default(),
            control_socket: false,
            https: None,
            lan: None,
        }
    }
    /// Path used when [Config::control_socket] is enabled.
    pub fn socket(&self) -> PathBuf {
        self.directory.join("control.sock")
    }
}

/// A snapshot of a registered backend and its LAN visibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub port: u16,
    pub shared: bool,
}

struct Entry {
    target: u16,
    tls: Option<Arc<ServerConfig>>,
    shared: Option<lan::Advertisement>,
}

type Workers = Mutex<JoinSet<()>>;

struct State {
    domain: Domain,
    ca: Option<ca::Authority>,
    lan: Option<lan::Publisher>,
    redirect: Option<u16>,
    listeners: Vec<u16>,
    map: RwLock<BTreeMap<String, Entry>>,
    tasks: Arc<Workers>,
}

/// In-process handle to a gateway's live routes. Clones do not keep it running.
#[derive(Clone)]
pub struct Routes {
    state: Weak<State>,
    tasks: Weak<Workers>,
}

impl Routes {
    fn state(&self) -> Result<Arc<State>> {
        self.state.upgrade().context("gateway stopped")
    }

    // Connection tasks only carry weak handles. Dropping the gateway drops
    // this set and aborts the workers, including upgrades and upstream I/O.
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(workers) = self.tasks.upgrade() {
            let mut tasks = workers.lock().unwrap();
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    /// Register a short or dotted name for local access on this computer.
    pub fn add(&self, name: &str, port: u16) -> Result<()> {
        validate_name(name)?;
        let state = self.state()?;
        ensure!(
            port != 0 && !state.listeners.contains(&port),
            "expected a nonzero backend port distinct from the gateway"
        );
        let name = name.to_ascii_lowercase();
        let mut map = state.map.write().unwrap();
        ensure!(!map.contains_key(&name), "route already registered");
        let tls = state
            .ca
            .as_ref()
            .map(|ca| ca.server_config(&format!("{name}.{}", state.domain.as_str())))
            .transpose()?;
        map.insert(
            name,
            Entry {
                target: port,
                tls,
                shared: None,
            },
        );
        Ok(())
    }

    /// Advertise an existing route as NAME.local. Requires [Config::lan].
    pub fn share(&self, name: &str) -> Result<()> {
        let state = self.state()?;
        let lan = state.lan.as_ref().context("LAN sharing is disabled")?;
        let name = name.to_ascii_lowercase();
        let mut map = state.map.write().unwrap();
        let route = map.get_mut(&name).context("unknown route")?;
        if route.shared.is_none() {
            route.shared = Some(lan.register(&name)?);
        }
        Ok(())
    }

    /// Close this route's LAN sessions and withdraw its advertisement. Local access continues.
    pub fn unshare(&self, name: &str) -> Result<()> {
        self.withdraw(name, false)
    }

    /// Remove the route and any corresponding LAN advertisement.
    pub fn remove(&self, name: &str) -> Result<()> {
        self.withdraw(name, true)
    }

    fn withdraw(&self, name: &str, remove: bool) -> Result<()> {
        let state = self.state()?;
        let name = name.to_ascii_lowercase();
        let mut map = state.map.write().unwrap();
        let route = map.get_mut(&name).context("unknown route")?;
        if let Some(lan) = &state.lan
            && route.shared.is_some()
        {
            lan.mdns.unpublish(&name)?;
            route.shared = None;
        }
        if remove {
            map.remove(&name);
        }
        Ok(())
    }

    /// Return all registered names, or an empty map after shutdown.
    pub fn list(&self) -> BTreeMap<String, Route> {
        let Some(state) = self.state.upgrade() else {
            return BTreeMap::new();
        };
        state
            .map
            .read()
            .unwrap()
            .iter()
            .map(|(name, entry)| {
                (
                    name.clone(),
                    Route {
                        port: entry.target,
                        shared: entry.shared.is_some(),
                    },
                )
            })
            .collect()
    }
}

/// Bound listeners. Drop or cancel [Gateway::serve] to release them.
pub struct Gateway {
    http: TcpListener,
    secure: Option<(TcpListener, UdpSocket, Ipv4Addr)>,
    control: Option<UnixListener>,
    lan: Option<lan::Listeners>,
    state: Arc<State>,
    _lock: Option<fs::File>,
}

impl Gateway {
    /// Bind listeners and prepare any configured certificate authorities.
    pub async fn bind(config: Config) -> Result<Self> {
        validate_label(&config.product)?;
        config.domain.validate_gateway()?;
        let lock = if config.control_socket || config.https.is_some() || config.lan.is_some() {
            private_dir(&config.directory)?;
            let lock = fs::File::open(&config.directory)?;
            lock.try_lock()
                .context("gateway already running for this directory")?;
            Some(lock)
        } else {
            None
        };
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
            ca = Some(ca::Authority::load_or_create(
                &config.directory.join("ca"),
                &config.product,
                &config.domain,
            )?);
            redirect = Some(tls.public_port);
            Some((https, dns, tls.address))
        } else {
            None
        };
        let (lan, publisher) = if let Some(settings) = &config.lan {
            let (listeners, publisher) =
                lan::Publisher::bind(settings, &config.directory, &config.product).await?;
            (Some(listeners), Some(publisher))
        } else {
            (None, None)
        };
        let mut listeners = vec![http.local_addr()?.port()];
        if let Some((tls, _, _)) = &secure {
            listeners.push(tls.local_addr()?.port());
        }
        if let Some(publisher) = &publisher
            && publisher.mdns.https.ip().is_loopback()
        {
            listeners.extend([
                publisher.mdns.https.port(),
                publisher.certificate.address.port(),
            ]);
        }
        let control = config
            .control_socket
            .then(|| control::bind(&config.socket()))
            .transpose()?;
        Ok(Self {
            http,
            secure,
            control,
            lan,
            state: Arc::new(State {
                domain: config.domain,
                listeners,
                lan: publisher,
                map: Default::default(),
                ca,
                redirect,
                tasks: Default::default(),
            }),
            _lock: lock,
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

    /// Public LAN certificate download and QR codes, if sharing is enabled.
    pub fn certificate(&self) -> Option<&Certificate> {
        Some(&self.state.lan.as_ref()?.certificate)
    }

    pub fn lan_https_addr(&self) -> Option<SocketAddr> {
        Some(self.state.lan.as_ref()?.mdns.https)
    }

    /// Keep this handle to update routes after moving the gateway into [Self::serve].
    pub fn routes(&self) -> Routes {
        Routes {
            state: Arc::downgrade(&self.state),
            tasks: Arc::downgrade(&self.state.tasks),
        }
    }

    /// Run until cancelled. Dropping this future also stops active connections.
    pub async fn serve(self) -> Result<()> {
        use proxy::Endpoint;
        let routes = self.routes();
        let lan = async {
            let Some(listeners) = &self.lan else {
                return std::future::pending().await;
            };
            tokio::select! {
                result=proxy::listen(&listeners.http,&routes,Endpoint::LanHttp)=>result,
                result=proxy::listen(&listeners.https,&routes,Endpoint::LanHttps)=>result,
            }
        };
        let https = async {
            let Some((listener, dns, ip)) = &self.secure else {
                return std::future::pending().await;
            };
            tokio::select! {
                result=proxy::listen(listener,&routes,Endpoint::Https)=>result,
                result=serve_dns(dns,*ip,&self.state.domain)=>result
            }
        };
        tokio::select! {
            result=proxy::listen(&self.http,&routes,Endpoint::Http)=>result?,
            result=https=>result?,
            result=lan=>result?,
            result=control::run(self.control.as_ref(),&routes)=>result?,
        }
        Ok(())
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(listener) = &self.control
            && let Ok(addr) = listener.local_addr()
            && let Some(path) = addr.as_pathname()
        {
            let _ = fs::remove_file(path);
        }
    }
}
