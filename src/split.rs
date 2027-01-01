//! Scoped OS DNS configuration for a dedicated, short-lived tunnel.
use crate::{Domain, validate_label};
use anyhow::{Result, ensure};
use std::net::IpAddr;

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;

/// Route only one DNS suffix to the nameservers behind a tunnel. This does
/// not start any listener, elevate privileges, or create a CA.
///
/// The caller owns the interface and must already have permission to update
/// the system resolver. Call [Self::cleanup] after removing the interface,
/// including during recovery from an interrupted connection.
#[derive(Debug)]
pub struct SplitDns {
    domain: Domain,
    #[cfg(any(target_os = "macos", test))]
    owner: String,
    #[cfg(any(target_os = "macos", test))]
    session: String,
}

impl SplitDns {
    /// Use a stable product name and an opaque connection or network ID.
    /// A different session of the same product can replace a stale resolver.
    pub fn new(domain: &str, owner: &str, session: &str) -> Result<Self> {
        ensure!(
            cfg!(any(target_os = "macos", target_os = "linux")),
            "split DNS requires macOS or Linux"
        );
        validate_label(owner)?;
        ensure!(
            !session.is_empty()
                && session.len() <= 255
                && session
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "invalid resolver session"
        );
        Ok(Self {
            domain: Domain::new(domain)?,
            #[cfg(any(target_os = "macos", test))]
            owner: owner.into(),
            #[cfg(any(target_os = "macos", test))]
            session: session.into(),
        })
    }

    /// Check that the host resolver is usable before starting a tunnel.
    pub fn preflight(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        linux::preflight()?;
        #[cfg(target_os = "macos")]
        self.check_resolver(std::path::Path::new("/etc/resolver"))?;
        Ok(())
    }

    /// Install or refresh the route. Use a dedicated interface. On Linux
    /// systemd-resolved binds its configuration to this link's lifetime.
    pub fn apply(&self, interface: &str, servers: &[IpAddr]) -> Result<()> {
        ensure!(!servers.is_empty(), "at least one DNS server is required");
        ensure!(
            !interface.is_empty()
                && !interface.starts_with('-')
                && interface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
            "invalid tunnel interface"
        );
        #[cfg(target_os = "linux")]
        linux::configure(&self.domain, interface, servers, linux::run)?;
        #[cfg(target_os = "macos")]
        self.update_resolver(std::path::Path::new("/etc/resolver"), Some(servers))?;
        Ok(())
    }

    /// Clear persistent settings after disconnect. Safe to repeat. Linux
    /// drops per-link DNS with the interface. Never revert a reused name.
    pub fn cleanup(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        self.update_resolver(std::path::Path::new("/etc/resolver"), None)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_routes_fail_before_touching_the_host() {
        assert!(SplitDns::new("../test", "App", "a").is_err());
        assert!(SplitDns::new("private", "App", "a\nb").is_err());
        let route = SplitDns::new("private", "App", "a").unwrap();
        assert!(route.apply("tun0", &[]).is_err());
        assert!(route.apply("--all", &["::1".parse().unwrap()]).is_err());
    }
}
