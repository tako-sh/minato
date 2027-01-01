//! Local clients share a gateway using one JSON request per Unix connection.
use crate::{Route, Routes};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

type Listing = BTreeMap<String, Route>;
#[derive(Serialize, Deserialize)]
enum Request {
    List,
    Add(String, u16),
    Share(String),
    Unshare(String),
    Remove(String),
}
type Reply = Result<Listing, String>;

/// Manage another process's gateway. Enable [crate::Config::control_socket]
/// on the gateway and pass [crate::Config::socket] to [Client::new].
#[derive(Clone, Debug)]
pub struct Client {
    socket: PathBuf,
}
impl Client {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
    async fn send(&self, req: Request) -> Result<Listing> {
        timeout(Duration::from_secs(5), async {
            let mut stream = UnixStream::connect(&self.socket).await?;
            stream.write_all(&serde_json::to_vec(&req)?).await?;
            stream.shutdown().await?;
            let mut out = Vec::new();
            stream.take(1 << 20).read_to_end(&mut out).await?;
            match serde_json::from_slice::<Reply>(&out)? {
                Ok(v) => Ok(v),
                Err(e) => bail!("{e}"),
            }
        })
        .await?
    }
    pub async fn list(&self) -> Result<BTreeMap<String, Route>> {
        self.send(Request::List).await
    }
    pub async fn add(&self, name: &str, port: u16) -> Result<()> {
        self.send(Request::Add(name.into(), port)).await?;
        Ok(())
    }
    /// Advertise an existing route on the gateway's LAN interface.
    pub async fn share(&self, name: &str) -> Result<()> {
        self.send(Request::Share(name.into())).await?;
        Ok(())
    }
    /// Keep the local route while removing LAN access.
    pub async fn unshare(&self, name: &str) -> Result<()> {
        self.send(Request::Unshare(name.into())).await?;
        Ok(())
    }
    pub async fn remove(&self, name: &str) -> Result<()> {
        self.send(Request::Remove(name.into())).await?;
        Ok(())
    }
}

async fn handle(stream: &mut UnixStream, routes: &Routes) -> Result<Listing> {
    let mut data = Vec::new();
    stream.take(4097).read_to_end(&mut data).await?;
    ensure!(data.len() <= 4096, "request too large");
    match serde_json::from_slice(&data)? {
        Request::List => return Ok(routes.list()),
        Request::Add(name, port) => routes.add(&name, port)?,
        Request::Share(name) => routes.share(&name)?,
        Request::Unshare(name) => routes.unshare(&name)?,
        Request::Remove(name) => routes.remove(&name)?,
    }
    Ok(Listing::new())
}

pub(super) fn bind(socket: &Path) -> Result<UnixListener> {
    if let Ok(meta) = socket.symlink_metadata() {
        ensure!(meta.file_type().is_socket(), "unexpected control path");
        fs::remove_file(socket)?;
    }
    Ok(UnixListener::bind(socket)?)
}

pub(super) async fn run(listener: Option<&UnixListener>, routes: &Routes) -> io::Result<()> {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    loop {
        let (mut stream, _) = listener.accept().await?;
        let connection_routes = routes.clone();
        routes.spawn(async move {
            let _ = timeout(Duration::from_secs(5), async {
                let reply: Reply = handle(&mut stream, &connection_routes)
                    .await
                    .map_err(|e| e.to_string());
                stream.write_all(&serde_json::to_vec(&reply)?).await
            })
            .await;
        });
    }
}
