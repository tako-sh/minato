//! Local development certificate authority.
//! Only the public certificate belongs in a trust store.
use crate::{Domain, private_dir, validate_label};
use anyhow::{Context, Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, PublicKeyData,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};

/// An issuer restricted to one development zone. Private keys never travel over the control socket.
pub struct Authority {
    cert: String,
    zone: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Authority {
    /// Create the CA only if both files are absent. Never replace an existing trust identity.
    pub fn load_or_create(dir: &Path, product: &str, zone: &Domain) -> Result<Self> {
        Self::load(dir, product, zone.as_str())
    }

    pub(crate) fn lan(dir: &Path, product: &str) -> Result<Self> {
        Self::load(dir, product, "local")
    }

    fn load(dir: &Path, product: &str, zone: &str) -> Result<Self> {
        validate_label(product)?;
        private_dir(dir)?;
        let lock = fs::File::open(dir)?;
        lock.lock()?;
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");
        let common = if zone == "local" {
            format!("{product} LAN Development CA")
        } else {
            format!("{product} Development CA")
        };
        if !cert_path.try_exists()? && !key_path.try_exists()? {
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, &common);
            dn.push(DnType::OrganizationName, product);
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: vec![GeneralSubtree::DnsName(zone.into())],
                excluded_subtrees: vec![],
            });
            let now = OffsetDateTime::now_utc();
            params.not_before = now - Duration::minutes(5);
            params.not_after = now + Duration::days(3650);
            let pair = KeyPair::generate()?;
            let cert = params.self_signed(&pair)?;
            let write = |path: &Path, mode: u32, contents: &str| -> Result<()> {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .open(path)?;
                file.write_all(contents.as_bytes())?;
                file.sync_all()?;
                Ok(())
            };
            write(&key_path, 0o600, &pair.serialize_pem())?;
            write(&cert_path, 0o644, &cert.pem())?;
        }
        let meta = key_path.symlink_metadata().context("missing CA key")?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "CA key must be a private file"
        );
        ensure!(
            cert_path.symlink_metadata()?.is_file(),
            "invalid CA certificate path"
        );
        let cert = fs::read_to_string(cert_path)?;
        let key = KeyPair::from_pem(&fs::read_to_string(key_path)?)?;
        let pem = Self::check_zone(&cert, zone)?;
        let parsed = pem.parse_x509()?;
        ensure!(
            parsed.public_key().raw == key.subject_public_key_info()
                && parsed.is_ca()
                && parsed.validity().is_valid(),
            "invalid, expired or mismatched CA pair"
        );
        ensure!(
            parsed
                .subject()
                .iter_common_name()
                .next()
                .and_then(|v| v.as_str().ok())
                == Some(common.as_str()),
            "CA belongs to another product"
        );
        let issuer = Issuer::from_ca_cert_pem(&cert, key)?;
        Ok(Self {
            cert,
            issuer,
            zone: zone.into(),
        })
    }

    // A state directory belongs to its original trust identity. Changing
    // the DNS suffix must never silently reuse or replace the trusted CA.
    pub(crate) fn check_zone(cert: &str, zone: &str) -> Result<x509_parser::pem::Pem> {
        use x509_parser::extensions::GeneralName;
        let (rest, pem) = x509_parser::pem::parse_x509_pem(cert.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid CA certificate"))?;
        ensure!(
            rest.iter().all(u8::is_ascii_whitespace),
            "expected one certificate"
        );
        let parsed = pem.parse_x509()?;
        let names = parsed
            .name_constraints()?
            .and_then(|c| c.value.permitted_subtrees.as_deref());
        ensure!(
            matches!(names, Some([name]) if name.base == GeneralName::DNSName(zone)),
            "CA belongs to a different DNS zone, use a separate state directory"
        );
        Ok(pem)
    }

    pub fn certificate_pem(&self) -> &str {
        &self.cert
    }

    /// Issue a single exact-name TLS identity in this CA's zone.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        ensure!(host.len() <= 253, "hostname too long");
        crate::validate_name(
            host.strip_suffix(self.zone.as_str())
                .and_then(|s| s.strip_suffix('.'))
                .context("host outside this CA's zone")?,
        )?;
        let mut params = CertificateParams::new(vec![host.into()])?;
        params.distinguished_name = DistinguishedName::new();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(365);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let server = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
        Ok(Arc::new(server))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_ca_is_reused_and_never_replaced_on_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("authority");
        let load = || Authority::load_or_create(&dir, "example-dev", &Domain::default());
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
        assert!(Authority::load_or_create(&dir, "other", &Domain::default()).is_err());
        assert!(
            Authority::load_or_create(&dir, "example-dev", &Domain::new("dev.example").unwrap())
                .is_err()
        );
        assert_eq!(ca.certificate_pem(), load().unwrap().certificate_pem());
        fs::write(dir.join("ca.key"), "broken").unwrap();
        assert!(load().is_err());
        assert_eq!(fs::read_to_string(dir.join("ca.key")).unwrap(), "broken");
    }
}
