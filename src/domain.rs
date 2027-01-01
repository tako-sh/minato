//! A canonical DNS suffix shared by the local gateway and split DNS.
use crate::validate_label;
use anyhow::{Result, ensure};

/// An ASCII DNS zone, without leading or trailing dots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Domain(String);

impl Domain {
    /// Accept a suffix such as `.dev.example` or `dev.example.`.
    pub fn new(name: &str) -> Result<Self> {
        let name = name.strip_prefix('.').unwrap_or(name);
        let name = name.strip_suffix('.').unwrap_or(name);
        ensure!(name.len() <= 253, "DNS suffix too long");
        name.split('.').try_for_each(validate_label)?;
        ensure!(
            !name.bytes().all(|b| b == b'.' || b.is_ascii_digit()),
            "expected a DNS suffix, not an address"
        );
        Ok(Self(name.to_ascii_lowercase()))
    }

    pub(crate) fn validate_gateway(&self) -> Result<()> {
        ensure!(
            !matches!(self.0.rsplit('.').next(), Some("localhost" | "local")),
            "localhost and local have dedicated gateway listeners"
        );
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    // Inputs are already canonicalized by the HTTP and SNI readers.
    pub(crate) fn relative<'a>(&self, host: &'a str) -> Option<&'a str> {
        host.strip_suffix(self.as_str())?.strip_suffix('.')
    }
}

impl Default for Domain {
    fn default() -> Self {
        Self("test".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_suffix_has_a_label_boundary() {
        let zone = Domain::new(".Shop.Dev.").unwrap();
        assert_eq!(zone.as_str(), "shop.dev");
        assert_eq!(zone.relative("api.shop.dev"), Some("api"));
        assert_eq!(zone.relative("myshop.dev"), None);
        for bad in [
            "",
            ".",
            "..dev",
            "a..b",
            "a.b..",
            "bad/path",
            "x\ny",
            "*.dev",
            "a;rm",
            "-dev",
            "bad-",
            "127.0.0.1",
            "a:53",
            "~.",
        ] {
            assert!(Domain::new(bad).is_err(), "{bad:?}");
        }
        assert!(Domain::new(&"a".repeat(64)).is_err());
        assert!(Domain::new(&"a".repeat(63)).is_ok());
        assert!(Domain::new(&vec!["a".repeat(63); 4].join(".")).is_err());
    }
}
