# Minato

A Rust library for local development domains, HTTPS and mDNS on Linux and macOS.

```rust
use minato::{Config, Gateway};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let gateway = Gateway::bind(Config::new("myapp", ".myapp")).await?;
    gateway.add("api.shop", 3000)?;
    gateway.serve().await
}
```

Open **http://api.shop.localhost:8080**. For trusted `.test` domains, see `setup::Action` and `Config::with_test_domains`.

For `.local` over mDNS, set `config.lan = Some(Lan::new(ip))` and call `gateway.share` for each service you want to expose. `gateway.certificate()` provides the download QR code and SHA-256 fingerprint. Verify the fingerprint before trusting the CA.

Run `mise install` and `mise run ci` to develop. [MIT](LICENSE).
