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

Open **http://api.shop.localhost:8080**. No system setup is required.

See [the setup guide](SETUP.md) for trusted `.test` domains, sharing `.local` services over Wi-Fi and certificate QR codes.

Run `mise install` and `mise run ci` to develop. [MIT](LICENSE).
