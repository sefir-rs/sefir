//! The smallest Sefir service: typed input, validation, JSON output and docs.
//!
//! Run with:
//!
//! ```text
//! cargo run -p sefir-example-hello
//! ```
//!
//! Then open <http://127.0.0.1:3000/docs>.

use sefir::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct GreetRequest {
    /// Name to greet (1–50 characters).
    #[validate(length(min = 1, max = 50))]
    name: String,
}

#[derive(Debug, Serialize, Schema)]
struct Greeting {
    /// The rendered greeting message.
    message: String,
}

#[get("/", tag = "meta", summary = "Service information")]
async fn index() -> Json<Greeting> {
    Json(Greeting {
        message: "Sefir hello example".to_owned(),
    })
}

#[post(
    "/greet",
    status = 201,
    tag = "greetings",
    summary = "Create a greeting",
    description = "Validates the request body and returns a greeting."
)]
async fn greet(Validated(Json(input)): Validated<Json<GreetRequest>>) -> ApiResult<Json<Greeting>> {
    Ok(Json(Greeting {
        message: format!("Hello, {}!", input.name),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    App::new()
        .routes(routes![index, greet])
        .openapi("Sefir Hello", "0.1.0")
        .openapi_description("A minimal Sefir example with validation and OpenAPI docs.")
        .docs("/docs")
        .serve("127.0.0.1:3000".parse()?)
        .await?;
    Ok(())
}
