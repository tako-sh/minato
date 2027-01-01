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
        certificate_qr(&self.url())
    }

    /// A self-contained black-on-white QR code for graphical interfaces.
    pub fn qr_svg(&self) -> Result<String> {
        Ok(QrCode::new(self.url())?.render::<svg::Color>().build())
    }
}

/// Render an existing certificate download URL as a compact terminal QR code.
pub fn certificate_qr(url: &str) -> Result<String> {
    Ok(QrCode::new(url)?.render::<Dense1x2>().build())
}

pub(crate) struct Listeners {
    pub http: TcpListener,
    pub https: TcpListener,
}

pub(crate) struct Publisher {
    pub mdns: Mdns,
    ca: Authority,
    pub certificate: Certificate,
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
            mdns: Mdns::new(ip, https.local_addr()?.port())?,
            ca,
            certificate,
        };
        Ok((Listeners { http, https }, publisher))
    }

    pub fn register(&self, name: &str) -> Result<Advertisement> {
        let tls = self.ca.server_config(&format!("{name}.local"))?;
        self.mdns.publish(name)?;
        Ok(Advertisement {
            tls,
            tasks: Default::default(),
        })
    }
}

/// Advertise an existing HTTPS server on one IPv4 interface. Dropping this
/// publisher withdraws its names. It does not open any HTTP or TLS listeners.
pub struct Mdns {
    daemon: ServiceDaemon,
    pub(crate) https: SocketAddr,
}

impl Mdns {
    pub fn new(address: Ipv4Addr, port: u16) -> Result<Self> {
        ensure!(
            !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_broadcast()
                && port != 0,
            "expected an interface address and nonzero HTTPS port"
        );
        let publisher = Self {
            daemon: ServiceDaemon::new()?,
            https: (address, port).into(),
        };
        publisher.daemon.disable_interface(IfKind::All)?;
        publisher
            .daemon
            .enable_interface(IfKind::Addr(address.into()))?;
        Ok(publisher)
    }

    fn service(&self, name: &str) -> Result<ServiceInfo> {
        crate::validate_name(name)?;
        ensure!(name.len() <= 63, "mDNS service instance exceeds 63 bytes");
        let host = format!("{name}.local");
        let mut info = ServiceInfo::new(
            "_https._tcp.local.",
            name,
            &format!("{host}."),
            self.https.ip(),
            self.https.port(),
            None,
        )?;
        info.set_interfaces(vec![IfKind::Addr(self.https.ip())]);
        Ok(info)
    }

    /// Advertise a bare name such as `api.shop` as `api.shop.local`.
    pub fn publish(&self, name: &str) -> Result<()> {
        self.daemon.register(self.service(name)?)?;
        Ok(())
    }

    /// Withdraw a previously advertised bare name.
    pub fn unpublish(&self, name: &str) -> Result<()> {
        self.daemon.unregister(self.service(name)?.get_fullname())?;
        Ok(())
    }
}

impl Drop for Mdns {
    fn drop(&mut self) {
        // The daemon sends goodbye packets for all remaining services.
        let _ = self.daemon.shutdown();
    }
}

pub(crate) struct Advertisement {
    pub tls: Arc<ServerConfig>,
    pub tasks: Arc<crate::Workers>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_https_server_can_advertise_dotted_names_without_a_gateway() -> Result<()> {
        assert!(Mdns::new(Ipv4Addr::UNSPECIFIED, 443).is_err());
        let mdns = Mdns::new(Ipv4Addr::LOCALHOST, 443)?;
        assert!(mdns.publish("*.shop").is_err());
        let service = mdns.service("api.shop")?;
        assert_eq!(service.get_hostname(), "api.shop.local.");
        assert_eq!(service.get_port(), 443);
        mdns.publish("api.shop")?;
        mdns.unpublish("api.shop")?;
        assert!(certificate_qr("http://127.0.0.1/ca.pem")?.lines().count() > 10);
        Ok(())
    }
}
