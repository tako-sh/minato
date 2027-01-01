//! Opt-in OS integration. Elevate only a fixed installation plan and send
//! the public certificate over stdin. No user-controlled paths run as root.
use super::{DEV_IP, DNS, HTTP, TLS};
use crate::{Config, ca::Authority};
use anyhow::{Result, ensure};
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub(super) fn apply(config: &Config, remove: bool) -> Result<()> {
    let script = script(config, remove)?;
    let dir = config.directory.join("ca");
    if remove {
        ensure!(dir.join("ca.crt").is_file(), "no local CA to remove");
    }
    let ca = Authority::load_or_create(&dir, &config.product)?;
    eprintln!(
        "{} will {} system trust for its development CA, .test DNS and loopback port forwarding on {DEV_IP} using sudo.",
        config.product,
        if remove { "remove" } else { "install" }
    );
    let mut child = Command::new("sudo")
        .args(["/bin/sh", "-eu", "-c", &script])
        .stdin(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .unwrap()
        .write_all(ca.certificate_pem().as_bytes());
    ensure!(child.wait()?.success(), "system setup failed");
    sent?;
    Ok(())
}

pub(super) fn script(config: &Config, remove: bool) -> Result<String> {
    plan(&config.product, remove, cfg!(target_os = "macos"))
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
    fn installation_plans_are_product_specific_and_shell_valid() {
        for mac in [true, false] {
            for remove in [true, false] {
                let s = plan("custom-dev", remove, mac).unwrap();
                assert!(s.contains("custom-dev"));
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
