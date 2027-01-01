//! Local clients share a gateway using one JSON request per Unix connection.
use crate::Routes;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

type Listing = BTreeMap<String, u16>;
#[derive(Serialize, Deserialize)]
enum Request {
    List,
    Add(String, u16),
    Share(String, u16),
    Remove(String),
}
type Reply = Result<Listing, String>;

/// Client for a running gateway, including one hosted by another application.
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
    pub async fn list(&self) -> Result<BTreeMap<String, u16>> {
        self.send(Request::List).await
    }
    pub async fn add(&self, name: &str, port: u16) -> Result<()> {
        self.send(Request::Add(name.into(), port)).await?;
        Ok(())
    }
    /// Register a new route locally and on the gateway's selected LAN interface.
    pub async fn share(&self, name: &str, port: u16) -> Result<()> {
        self.send(Request::Share(name.into(), port)).await?;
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
        Request::Add(name, port) => routes.add(&name, port, false)?,
        Request::Share(name, port) => routes.add(&name, port, true)?,
        Request::Remove(name) => routes.remove(&name)?,
    }
    Ok(Listing::new())
}

pub(super) async fn run(listener: &UnixListener, routes: &Routes) -> io::Result<()> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let routes = routes.clone();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(5), async {
                let reply: Reply = handle(&mut stream, &routes)
                    .await
                    .map_err(|e| e.to_string());
                stream.write_all(&serde_json::to_vec(&reply)?).await
            })
            .await;
        });
    }
}
