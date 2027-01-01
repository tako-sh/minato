//! Opt-in OS integration. Elevate only a fixed installation plan and send
//! the public certificate over stdin. No user-controlled paths run as root.
use crate::{Config, Https, ca::Authority, private_dir};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    process::{Command, Stdio},
};

const DEV_IP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 2);
const DNS: u16 = 53536;
const TLS: u16 = 47833;
const HTTP: u16 = 47832;

impl Config {
    /// Use the loopback ports and DNS address managed by [Action].
    /// This changes only the configuration in memory.
    pub fn with_test_domains(mut self) -> Self {
        self.http_port = HTTP;
        self.https = Some(Https {
            port: TLS,
            dns_port: DNS,
            address: DEV_IP,
            public_port: 443,
        });
        self
    }
}

/// Explicit system integration for trusted .test domains on ports 80 and 443.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Remove,
}

impl Action {
    /// Preview the platform-specific shell script without modifying the host.
    pub fn script(self, config: &Config) -> Result<String> {
        plan(
            &config.product,
            self == Self::Remove,
            cfg!(target_os = "macos"),
        )
    }

    fn certificate(self, config: &Config) -> Result<String> {
        let dir = config.directory.join("ca");
        match self {
            Self::Install => Ok(Authority::load_or_create(&dir, &config.product)?
                .certificate_pem()
                .to_owned()),
            Self::Remove => {
                // The OS script compares the entire public certificate with the
                // installed copy. Expiry and loss of the signing key are irrelevant.
                let path = dir.join("ca.crt");
                ensure!(
                    dir.symlink_metadata()?.is_dir() && path.symlink_metadata()?.is_file(),
                    "invalid CA certificate path"
                );
                fs::read_to_string(path).context("cannot read local CA certificate")
            }
        }
    }

    /// Run the script with sudo. Call synchronously while the gateway is stopped.
    /// Removal leaves the private certificate authority in place.
    pub fn apply(self, config: &Config) -> Result<()> {
        let script = self.script(config)?;
        private_dir(&config.directory)?;
        let lock = std::fs::File::open(&config.directory)?;
        lock.try_lock()
            .context("stop the gateway before changing host settings")?;
        let cert = self.certificate(config)?;
        let mut child = Command::new("sudo")
            .args(["/bin/sh", "-eu", "-c", &script])
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child.stdin.take().unwrap().write_all(cert.as_bytes());
        ensure!(child.wait()?.success(), "system setup failed");
        sent?;
        Ok(())
    }
}

fn plan(product: &str, remove: bool, mac: bool) -> Result<String> {
    crate::validate_label(product)?;
    let template = if mac {
        include_str!("macos.sh")
    } else {
        include_str!("linux.sh")
    };
    Ok(template
        .replace("@PRODUCT@", product)
        .replace("@ACTION@", if remove { "remove" } else { "install" })
        .replace("@IP@", &DEV_IP.to_string())
        .replace("@DNS@", &DNS.to_string())
        .replace("@HTTP@", &HTTP.to_string())
        .replace("@TLS@", &TLS.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn removal_needs_only_the_installed_public_certificate() {
        let tmp = tempfile::tempdir().unwrap();
        let config = Config::new("demo", tmp.path());
        let cert = Action::Install.certificate(&config).unwrap();
        let key = config.directory.join("ca/ca.key");
        fs::write(&key, "damaged").unwrap();
        assert!(Action::Install.certificate(&config).is_err());
        assert_eq!(Action::Remove.certificate(&config).unwrap(), cert);
        fs::remove_file(&key).unwrap();
        assert_eq!(Action::Remove.certificate(&config).unwrap(), cert);
        assert!(!key.exists());
        fs::remove_file(config.directory.join("ca/ca.crt")).unwrap();
        assert!(Action::Remove.certificate(&config).is_err());
        assert!(!key.exists());
    }

    #[test]
    fn installation_plans_are_product_specific_and_shell_valid() {
        for mac in [true, false] {
            for remove in [true, false] {
                let s = plan("custom-dev", remove, mac).unwrap();
                assert!(s.contains("custom-dev"));
                if remove {
                    assert!(s.contains("cmp -s - \"$crt\""));
                }
                assert!(!s.contains('@') && !s.contains("ca.key"));
                assert!(
                    Command::new("sh")
                        .args(["-n", "-c", &s])
                        .status()
                        .unwrap()
                        .success()
                );
            }
        }
        assert!(plan("a;bad", false, true).is_err());
    }
}
