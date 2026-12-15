//! Runs the in-memory Todo API.
//!
//! ```text
//! cargo run -p sefir-example-todo
//! ```
//!
//! Then open <http://127.0.0.1:3000/docs>.

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    sefir_example_todo::app()
        .serve("127.0.0.1:3000".parse()?)
        .await?;
    Ok(())
}
