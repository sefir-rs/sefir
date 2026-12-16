//! Runs the production-style example (PostgreSQL + Redis + security + observe).

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    let config = sefir_example_production::Config::from_env()?;
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_owned());
    let app = sefir_example_production::build_app(config).await?;
    app.serve(bind_addr.parse()?).await?;
    Ok(())
}
