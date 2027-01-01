use crate::Domain;
use anyhow::Result;
use std::net::IpAddr;

#[cfg(target_os = "linux")]
pub(super) fn run(args: &[&str]) -> Result<()> {
    use anyhow::Context;
    let output = std::process::Command::new("resolvectl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .context("split DNS requires resolvectl and systemd-resolved")?;
    anyhow::ensure!(
        output.status.success(),
        "resolvectl {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn preflight() -> Result<()> {
    run(&["status"])?;
    anyhow::ensure!(
        uses_resolved(
            &std::fs::read_to_string("/etc/resolv.conf")?,
            &std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default(),
        ),
        "split DNS requires the systemd-resolved stub or nss-resolve"
    );
    Ok(())
}

fn uses_resolved(resolver: &str, nss: &str) -> bool {
    resolver.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("nameserver")
            && matches!(words.next(), Some("127.0.0.53" | "127.0.0.54"))
    }) || nss.lines().any(|line| {
        line.split('#')
            .next()
            .unwrap_or("")
            .trim_start()
            .strip_prefix("hosts:")
            .is_some_and(|hosts| hosts.split_whitespace().any(|word| word == "resolve"))
    })
}

pub(super) fn configure(
    zone: &Domain,
    link: &str,
    servers: &[IpAddr],
    mut invoke: impl FnMut(&[&str]) -> Result<()>,
) -> Result<()> {
    // Limit the scope before providing any servers. A partial setup must
    // never make the tunnel the default resolver for unrelated domains.
    invoke(&["default-route", link, "no"])?;
    invoke(&["domain", link, &format!("~{}", zone.as_str())])?;
    let addresses: Vec<_> = servers.iter().map(ToString::to_string).collect();
    let mut args = vec!["dns", link];
    args.extend(addresses.iter().map(String::as_str));
    invoke(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_accepts_only_active_resolver_entries() {
        assert!(uses_resolved("nameserver 127.0.0.53", ""));
        assert!(uses_resolved(" nameserver 127.0.0.54 # stub", ""));
        assert!(uses_resolved(
            "",
            "  hosts: files resolve [!UNAVAIL=return] dns"
        ));
        assert!(!uses_resolved(
            "nameserver 1.1.1.1",
            "hosts: files dns # resolve disabled"
        ));
        assert!(!uses_resolved(
            "# nameserver 127.0.0.53",
            "# hosts: files resolve"
        ));
    }

    #[test]
    fn configures_only_one_route_and_stops_on_error() {
        for fail in 0..=3 {
            let mut commands = vec![];
            let result = configure(
                &Domain::new("Corp.Example").unwrap(),
                "tun0",
                &["fd42::1".parse().unwrap(), "10.0.0.1".parse().unwrap()],
                |args| {
                    commands.push(args.join(" "));
                    anyhow::ensure!(commands.len() != fail, "unavailable");
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), fail == 0);
            let expected = [
                "default-route tun0 no",
                "domain tun0 ~corp.example",
                "dns tun0 fd42::1 10.0.0.1",
            ];
            assert_eq!(commands, expected[..if fail == 0 { 3 } else { fail }]);
        }
    }
}
