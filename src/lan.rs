//! Explicit LAN sharing. The LAN issuer is separate from the workstation CA.
use crate::ca::Authority;
use anyhow::{Result, ensure};
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};
use qrcode::{
    QrCode,
    render::{svg, unicode::Dense1x2},
};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use tokio::net::TcpListener;
use tokio_rustls::rustls::{
    ServerConfig,
    pki_types::{CertificateDer, pem::PemObject},
};

/// Bind only this interface. Only routes registered with [crate::Routes::share]
/// or [crate::Client::share] will be reachable over the network.
#[derive(Clone, Debug)]
pub struct Lan {
    pub address: Ipv4Addr,
    pub http_port: u16,
    pub https_port: u16,
}

impl Lan {
    /// Defaults to HTTP 8080 and HTTPS 8443. Use zero for OS-selected ports.
    pub fn new(address: Ipv4Addr) -> Self {
        Self {
            address,
            http_port: 8080,
            https_port: 8443,
        }
    }
}

/// Public LAN CA download. Verify the fingerprint on the device before trusting it.
pub struct Certificate {
    pub(crate) address: SocketAddr,
    pub(crate) der: Vec<u8>,
}

impl Certificate {
    /// HTTP allows an unconfigured device to fetch the public CA before trusting it.
    pub fn url(&self) -> String {
        format!("http://{}/ca.crt", self.address)
    }

    /// SHA-256 over the exact DER bytes offered for download.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(&self.der);
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Compact Unicode QR code for a light terminal background.
    pub fn qr_code(&self) -> Result<String> {
        Ok(QrCode::new(self.url())?.render::<Dense1x2>().build())
    }

    /// A self-contained black-on-white QR code for graphical interfaces.
    pub fn qr_svg(&self) -> Result<String> {
        Ok(QrCode::new(self.url())?.render::<svg::Color>().build())
    }
}

pub(crate) struct Listeners {
    pub http: TcpListener,
    pub https: TcpListener,
}

pub(crate) struct Publisher {
    daemon: ServiceDaemon,
    ca: Authority,
    pub certificate: Certificate,
    pub https: SocketAddr,
}

impl Publisher {
    pub async fn bind(lan: &Lan, dir: &Path, product: &str) -> Result<(Listeners, Self)> {
        let ip = lan.address;
        ensure!(
            ip.is_private() || ip.is_link_local() || ip.is_loopback(),
            "select a private, link-local or loopback IPv4 address"
        );
        let http = TcpListener::bind((ip, lan.http_port)).await?;
        let https = TcpListener::bind((ip, lan.https_port)).await?;
        let ca = Authority::lan(&dir.join("lan-ca"), product)?;
        let certificate = Certificate {
            address: http.local_addr()?,
            der: CertificateDer::from_pem_slice(ca.certificate_pem().as_bytes())?.to_vec(),
        };
        let publisher = Self {
            daemon: ServiceDaemon::new()?,
            ca,
            certificate,
            https: https.local_addr()?,
        };
        publisher.daemon.disable_interface(IfKind::All)?;
        publisher.daemon.enable_interface(IfKind::Addr(ip.into()))?;
        Ok((Listeners { http, https }, publisher))
    }

    pub fn register(&self, name: &str) -> Result<Advertisement> {
        ensure!(name.len() <= 63, "mDNS service instance exceeds 63 bytes");
        let host = format!("{name}.local");
        let tls = self.ca.server_config(&host)?;
        let mut info = ServiceInfo::new(
            "_https._tcp.local.",
            name,
            &format!("{host}."),
            self.https.ip(),
            self.https.port(),
            None,
        )?;
        info.set_interfaces(vec![IfKind::Addr(self.https.ip())]);
        let fullname = info.get_fullname().to_owned();
        self.daemon.register(info)?;
        Ok(Advertisement {
            fullname,
            tls,
            tasks: Default::default(),
        })
    }

    pub fn unregister(&self, advertisement: &Advertisement) -> Result<()> {
        self.daemon.unregister(&advertisement.fullname)?;
        Ok(())
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        // The daemon sends goodbye packets for all remaining services.
        let _ = self.daemon.shutdown();
    }
}

pub(crate) struct Advertisement {
    fullname: String,
    pub tls: Arc<ServerConfig>,
    pub tasks: Arc<crate::Workers>,
}
