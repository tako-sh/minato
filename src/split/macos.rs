use super::SplitDns;
use anyhow::{Result, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

fn check_owner(meta: &fs::Metadata) -> Result<()> {
    // SAFETY: geteuid has no preconditions. In /etc this is the system
    // administrator. Never follow a file or directory owned by another user.
    ensure!(
        meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "resolver settings must be owned exclusively by the caller"
    );
    Ok(())
}

fn open_resolver_dir(dir: &Path) -> Result<Option<fs::File>> {
    let directory = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
    {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_owner(&directory.metadata()?)?;
    Ok(Some(directory))
}

impl SplitDns {
    fn prefix(&self) -> String {
        format!("# Managed by {}: ", self.owner)
    }

    // Return the session only for a complete managed resolver. Leave
    // foreign files and hand-edited resolver settings alone.
    fn read_session(&self, path: &Path) -> Result<Option<String>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        check_owner(&meta)?;
        ensure!(meta.is_file() && meta.nlink() == 1, "invalid resolver file");
        let mut contents = String::new();
        file.take(65537).read_to_string(&mut contents)?;
        ensure!(contents.len() <= 65536, "resolver file exceeds 64 KiB");
        let body = contents
            .strip_prefix(&self.prefix())
            .and_then(|s| s.strip_suffix(&self.footer()))
            .and_then(|s| s.split_once('\n'));
        let Some((session, servers)) = body else {
            anyhow::bail!("{} is managed outside {}", path.display(), self.owner)
        };
        ensure!(
            !servers.is_empty()
                && servers.lines().all(|s| s
                    .strip_prefix("nameserver ")
                    .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())),
            "modified resolver file"
        );
        Ok(Some(session.into()))
    }

    fn footer(&self) -> String {
        format!("domain {}\ntimeout 2\n", self.domain.as_str())
    }

    pub(super) fn check_resolver(&self, dir: &Path) -> Result<()> {
        if let Some(_directory) = open_resolver_dir(dir)? {
            self.read_session(&dir.join(self.domain.as_str()))?;
        }
        Ok(())
    }

    pub(super) fn update_resolver(&self, dir: &Path, servers: Option<&[IpAddr]>) -> Result<()> {
        if servers.is_some() {
            match fs::DirBuilder::new().mode(0o755).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let Some(directory) = open_resolver_dir(dir)? else {
            ensure!(servers.is_none(), "resolver directory disappeared");
            return Ok(());
        };
        directory.lock()?;
        let path = dir.join(self.domain.as_str());
        let previous = self.read_session(&path)?;
        let Some(servers) = servers else {
            if previous.as_deref() == Some(&self.session) {
                fs::remove_file(path)?;
            }
            return Ok(());
        };
        let mut contents = format!("{}{}\n", self.prefix(), self.session);
        for ip in servers {
            contents.push_str(&format!("nameserver {ip}\n"));
        }
        contents.push_str(&self.footer());
        ensure!(contents.len() <= 65536, "resolver file exceeds 64 KiB");
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(contents.as_bytes())?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_is_idempotent_and_cannot_remove_a_newer_session_or_another_zone() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("resolver");
        let old = SplitDns::new("private", "demo", "one").unwrap();
        let new = SplitDns::new("private", "demo", "two").unwrap();
        let servers = ["fd42::1".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        old.check_resolver(&dir).unwrap();
        old.update_resolver(&dir, None).unwrap();
        assert!(!dir.exists());
        old.update_resolver(&dir, Some(&servers)).unwrap();
        fs::write(dir.join("test"), "local dev").unwrap();
        new.update_resolver(&dir, Some(&servers)).unwrap();
        old.update_resolver(&dir, None).unwrap();
        let path = dir.join("private");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# Managed by demo: two\nnameserver fd42::1\nnameserver 10.0.0.1\ndomain private\ntimeout 2\n"
        );
        new.update_resolver(&dir, Some(&servers[..1])).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("10.0.0.1"));
        new.update_resolver(&dir, None).unwrap();
        new.update_resolver(&dir, None).unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(dir.join("test")).unwrap(), "local dev");
    }

    #[test]
    fn never_claims_external_resolver_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let route = SplitDns::new("private", "demo", "one").unwrap();
        let path = dir.join("private");
        fs::write(&path, "nameserver 127.0.0.1\n").unwrap();
        let servers = ["::1".parse().unwrap()];
        assert!(route.check_resolver(dir).is_err());
        assert!(route.update_resolver(dir, Some(&servers)).is_err());
        assert!(route.update_resolver(dir, None).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "nameserver 127.0.0.1\n");
        fs::rename(&path, dir.join("other")).unwrap();
        std::os::unix::fs::symlink("other", &path).unwrap();
        assert!(route.update_resolver(dir, Some(&servers)).is_err());
        assert!(path.is_symlink());
    }
}
