#[tokio::main]
async fn main() -> anyhow::Result<()> {
    minato::cli::run("minato").await
}
