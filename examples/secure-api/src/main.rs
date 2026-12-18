//! Runs the secure API example on <http://127.0.0.1:3000>.
//!
//! ```text
//! cargo run -p sefir-example-secure-api
//! ```
//!
//! Open <http://127.0.0.1:3000/docs> for the API reference. See the crate
//! README for a curl walkthrough of login, CSRF, todos, refresh rotation, and
//! logout.

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    let app = match std::env::var("REDIS_URL") {
        Ok(url) if !url.trim().is_empty() => {
            sefir_example_secure_api::app_with_redis(url.trim()).await?
        }
        _ => sefir_example_secure_api::app(),
    };
    app.serve("127.0.0.1:3000".parse()?).await?;
    Ok(())
}
