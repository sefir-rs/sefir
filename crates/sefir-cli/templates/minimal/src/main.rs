use sefir::prelude::*;
use serde::Deserialize;

/// Request body for creating a greeting.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateGreeting {
    /// Who the greeting is for.
    #[validate(length(min = 1, max = 50))]
    name: String,
}

#[post("/greetings", status = 201, tag = "greetings", summary = "Create a greeting")]
async fn create_greeting(
    Validated(Json(input)): Validated<Json<CreateGreeting>>,
) -> ApiResult<Json<String>> {
    Ok(Json(format!("Hello, {}!", input.name)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    let address = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_owned())
        .parse()?;
    App::new()
        .routes(routes![create_greeting])
        .openapi("__PROJECT_NAME__", "0.1.0")
        .docs("/docs")
        .serve(address)
        .await?;
    Ok(())
}
