//! Set the Cargo binary name to choose the actual process name on both hosts.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    minato::cli::run("example-dev-proxy").await
}
