![Minato’s octopus mascot loading a shipping container](assets/readme-banner.webp)

# Minato

Your shop API runs on port 3000. The storefront is on 5173. A week from now, good luck remembering which is which.

Minato is a Rust library for dev tools that want to give local apps names you can remember. It runs on Linux and macOS and lets you open a service at an address like `api.shop.localhost:8080`. If you need HTTPS for a browser feature or want to try the app on your phone, it can handle those too.

You tell Minato which name belongs to which port. When a request comes in, Minato reads the hostname and forwards it to the right service. You can set up trusted HTTPS on a development domain, or share a specific route over mDNS so another device on your Wi-Fi can find it under `.local`.

## Quick start

```rust
use minato::{Config, Gateway};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let gateway = Gateway::bind(Config::new("myapp", ".myapp")).await?;
    let routes = gateway.routes();
    routes.add("api.shop", 3000)?;
    gateway.serve().await
}
```

Open **http://api.shop.localhost:8080**. For trusted `.test` domains, see `setup::Action` and `Config::with_test_domains`.

For `.local` over mDNS, set `config.lan = Some(Lan::new(ip))` and call `routes.share("api.shop")`. `gateway.certificate()` provides the download QR code and SHA-256 fingerprint. Verify the fingerprint before trusting the CA.

## Custom domains

Use `Config::new("myapp", ".myapp").with_domain("dev.example")?` to serve **https://api.shop.dev.example**. Choose a suffix you control and a separate state directory per suffix. The gateway reserves `.localhost` for HTTP and `.local` for mDNS.

Use `setup::Action::Install` and `Remove` with the same config for system DNS, port forwarding and CA trust. If your tool already runs a proxy, `serve_dns` can answer just the chosen zone on a loopback socket.

## Tunnel DNS

To route a private suffix to existing DNS servers, use `SplitDns` on its own. It opens no ports and needs no certificate. Run it from the process that already has permission to configure the tunnel.

```rust
let dns = minato::SplitDns::new("corp.example", "myapp", "session-42")?;
dns.preflight()?;
// Bring up a dedicated tunnel interface.
dns.apply("tun0", &["fd42::1".parse()?])?;
// On disconnect or setup failure, remove the interface and then call
dns.cleanup()?;
```

Linux uses a route-only domain on the link via systemd-resolved. macOS writes a scoped file in `/etc/resolver`. Keep the session ID for cleanup so a late disconnect cannot remove a newer session’s settings.

## License

[MIT](LICENSE)
