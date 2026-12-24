//! Runs the field service example (PostgreSQL + sessions + the field service module).

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    let config = sefir_example_fieldservice::Config::from_env()?;
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_owned());
    let app = sefir_example_fieldservice::build_app(config).await?;
    app.serve(bind_addr.parse()?).await?;
    Ok(())
}
