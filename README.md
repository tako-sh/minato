# Minato

Local domains and optional trusted HTTPS for Linux and macOS. Extracted from [Tako](https://github.com/tako-sh/tako).

```sh
cargo install --path .
minato serve
```

In another terminal, run `minato add api.shop 3000` and open **http://api.shop.localhost:8080**. Use `minato ls` and `minato rm api.shop` to manage routes. Routes live until the gateway stops.

For **https://api.shop.test**, stop the gateway, review `minato setup --dry-run`, run `minato setup`, then restart and add your routes. Setup uses sudo to configure .test DNS, trust a local CA and forward ports 80/443. Use `minato setup --remove` to undo it. See [platform requirements](SETUP.md).

## Embed in Rust

```rust
let client = minato::Client::new("/path/to/control.sock");
client.add("api.shop", 3000).await?;
```

Use `Gateway` in your own process, or [build a branded binary](examples/example-dev-proxy.rs). Disable default features for library-only use.

Run `mise install` and `mise run ci` to develop. [MIT](LICENSE).
