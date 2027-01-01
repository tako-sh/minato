# Local networking

Use `Config::new(product, directory)` with a private directory (0700) owned by the current user. The default gateway binds IPv4 loopback on port 8080. Browsers that resolve `.localhost` to loopback can use it directly. Set `config.http_port` to change the port.

Each route forwards to a port on 127.0.0.1. Names are exact and case insensitive. Use `Gateway::remove` before reusing a name. Routes last until the gateway stops. Other trusted processes can call `Client::new(config.socket())` to add, share, list and remove routes through the private Unix socket.

## Share over Wi-Fi

Choose an IPv4 address assigned to the intended network interface. Use a trusted network. Anyone who can reach the shared listener can access shared services. The certificate authenticates the server and does not restrict clients.

```rust
use minato::{Config, Gateway, Lan};

let mut config = Config::new("myapp", ".myapp");
config.lan = Some(Lan::new("192.168.1.42".parse()?));
let gateway = Gateway::bind(config).await?;
gateway.add("admin", 9000)?; // This computer only
gateway.share("shop", 3000)?;

if let Some(ca) = gateway.certificate() {
    println!("{}\n{}\n{}", ca.url(), ca.qr_code()?, ca.fingerprint());
}
gateway.serve().await?;
```

Use the computer's actual address in place of 192.168.1.42. The device needs multicast DNS on the same link. Choose a unique name. Minato advertises each shared name with an HTTPS service record. Removing the route withdraws it. A shared name can be up to 63 ASCII bytes including any dots.

1. Scan the QR code to download the public LAN CA from `http://192.168.1.42:8080/ca.crt`. Use `ca.qr_svg()?` for a graphical interface.
2. Compare the certificate's SHA-256 fingerprint with the value shown on the computer **before trusting it**. HTTP downloads can be replaced in transit. Install and enable trust on the device only if the values match. Remove trust when finished.
3. Open **https://shop.local:8443**. HTTP on port 8080 redirects to HTTPS. Set `Lan::http_port` and `Lan::https_port` to customize these ports.

LAN mode uses a separate CA under `lan-ca/` for `.local` names. Its private key stays on the computer. LAN sharing requires no system changes on the host.

## Trusted .test domains on this computer

Use `minato::setup::Action` to configure system trust, split DNS and loopback forwarding for ports 80 and 443. This is independent of LAN sharing. Run setup once as a normal user on a development machine you administer, with the gateway stopped. Review the script before applying it. The blocking `apply` call invokes sudo and affects all users.

```rust
use minato::{Config, setup::Action};

let config = Config::new("myapp", ".myapp").with_test_domains();
println!("{}", Action::Install.script(&config)?);
Action::Install.apply(&config)?;
```

Pass a config with `.with_test_domains()` to `Gateway::bind` on each startup. A route named `shop` will respond at **https://shop.test**. The `.localhost` listener moves to port 47832.

- Linux requires systemd-resolved, iptables and update-ca-certificates. The installer adds a DNS routing domain and a systemd unit for loopback redirects.
- macOS uses /etc/resolver/test and launchd to forward ports on a dedicated loopback alias.
- The gateway listens on 127.0.0.1 ports 47832 (HTTP), 47833 (HTTPS) and 53536 (UDP DNS). The .test zone points at 127.77.0.2. Use one such gateway per machine.
- To undo setup, stop the gateway and run `Action::Remove.apply(&config)?`. Keep `ca/ca.crt` and `ca/ca.key` until system trust has been removed. Removal keeps the files for later reuse.
