//! Shared CLI entry point for binaries with a custom executable name.
use super::{Client, Config, Gateway, Https, private_dir, validate_label};
use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::{net::Ipv4Addr, path::PathBuf};

mod setup;

const DEV_IP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 2);
const DNS: u16 = 53536;
const TLS: u16 = 47833;
const HTTP: u16 = 47832;

#[derive(Parser)]
#[command(
    about = "Loopback domains and optional trusted HTTPS for local development",
    version
)]
struct Args {
    /// Directory containing the private control socket and optional CA
    #[arg(long, global = true)]
    directory: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Run the gateway in the foreground
    Serve {
        /// Override the HTTP listener in .localhost mode
        #[arg(long)]
        port: Option<u16>,
    },
    /// Register NAME.localhost and, after setup, NAME.test
    Add { name: String, port: u16 },
    /// Show registered names and backend ports
    Ls,
    /// Unregister a name
    Rm { name: String },
    /// Configure system DNS, certificate trust and ports 80 and 443 (requires sudo)
    Setup {
        /// Print the system changes without applying them
        #[arg(long)]
        dry_run: bool,
        /// Remove the system integration and keep the private CA
        #[arg(long)]
        remove: bool,
    },
    /// Check local configuration and the gateway connection
    Doctor,
}

/// Call from a product's own executable. Its name is used for help, storage,
/// service labels and CA identity. The process is the calling executable.
pub async fn run(product: &'static str) -> Result<()> {
    validate_label(product)?;
    let args = Args::from_arg_matches(&Args::command().name(product).get_matches())?;
    let dir = match args.directory {
        Some(path) => path,
        None => PathBuf::from(std::env::var_os("HOME").context("missing HOME")?)
            .join(format!(".{product}")),
    };
    let mut cfg = Config::new(product, dir);
    let marker = cfg.directory.join("https-enabled");
    let enabled = marker.try_exists()?;
    let client = Client::new(cfg.socket());
    match args.command {
        Action::Serve { port } => {
            if enabled {
                ensure!(port.is_none(), "setup manages the HTTP port");
                cfg.http_port = HTTP;
                cfg.https = Some(Https {
                    port: TLS,
                    dns_port: DNS,
                    address: DEV_IP,
                    public_port: 443,
                });
            } else if let Some(port) = port {
                cfg.http_port = port;
            }
            let gateway = Gateway::bind(cfg).await?;
            eprintln!("{product} listening on {}", gateway.http_addr()?);
            if enabled {
                eprintln!("HTTPS enabled for .test");
            }
            tokio::select! {v=gateway.serve()=>v?,v=tokio::signal::ctrl_c()=>v?}
        }
        Action::Add { name, port } => client
            .add(&name, port)
            .await
            .with_context(|| format!("registering {name} with {product}"))?,
        Action::Ls => {
            for (name, port) in client.list().await? {
                println!("{name}  127.0.0.1:{port}");
            }
        }
        Action::Rm { name } => client.remove(&name).await?,
        Action::Doctor => {
            println!("Directory  {}", cfg.directory.display());
            println!("HTTPS setup  {enabled}");
            println!(
                "Routes  {}",
                client
                    .list()
                    .await
                    .with_context(|| format!("start {product} serve"))?
                    .len()
            );
        }
        Action::Setup { dry_run, remove } => {
            if !dry_run {
                private_dir(&cfg.directory)?;
                let lock = std::fs::File::open(&cfg.directory)?;
                lock.try_lock()
                    .context("stop the gateway before changing host settings")?;
                setup::apply(&cfg, remove)?;
                if remove {
                    if marker.try_exists()? {
                        std::fs::remove_file(marker)?;
                    }
                } else {
                    std::fs::write(marker, b"")?;
                }
            } else {
                println!("{}", setup::script(&cfg, remove)?);
            }
        }
    }
    Ok(())
}
