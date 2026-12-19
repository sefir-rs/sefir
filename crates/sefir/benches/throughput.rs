//! In-memory router baseline benchmarks.
//!
//! These measure the framework pipeline (routing, middleware, extraction,
//! validation, JSON serialization, response conversion) through the test
//! client. They do not measure kernel networking or TLS; see
//! `docs/benchmarks/v0.1-in-memory.md` for the baseline notes.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use sefir::prelude::*;
use sefir::test::TestClient;
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct EchoInput {
    #[validate(length(min = 1, max = 64))]
    name: String,
    #[validate(email)]
    email: String,
}

#[derive(Debug, Serialize, Schema)]
struct EchoOutput {
    message: String,
    email_len: usize,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    limit: Option<u32>,
}

#[get("/ping")]
async fn ping() -> Json<&'static str> {
    Json("pong")
}

#[post("/echo", tag = "bench")]
async fn echo(Validated(Json(input)): Validated<Json<EchoInput>>) -> Json<EchoOutput> {
    Json(EchoOutput {
        message: format!("hello {}", input.name),
        email_len: input.email.len(),
    })
}

#[get("/items/{id}", tag = "bench")]
async fn item(Path(id): Path<u32>, Query(query): Query<PageQuery>) -> Json<u32> {
    Json(id.saturating_add(query.limit.unwrap_or(10)))
}

fn app() -> App {
    App::new()
        .routes(routes![ping, echo, item])
        .openapi("Sefir Benchmarks", "0.1.0")
}

fn benchmarks(criterion: &mut Criterion) {
    let runtime = Runtime::new().expect("tokio runtime");
    let client = TestClient::new(app());
    let payload = serde_json::json!({
        "name": "Ada",
        "email": "ada@example.com"
    });

    let mut group = criterion.benchmark_group("in_memory_router");

    group.bench_function("get_ping", |bencher| {
        bencher.iter(|| {
            runtime.block_on(async {
                let response = client.get("/ping").send().await;
                black_box(response.status());
            });
        });
    });

    group.bench_function("post_validated_json", |bencher| {
        bencher.iter(|| {
            runtime.block_on(async {
                let response = client.post("/echo").json(&payload).send().await;
                black_box(response.status());
            });
        });
    });

    group.bench_function("get_path_and_query", |bencher| {
        bencher.iter(|| {
            runtime.block_on(async {
                let response = client.get("/items/42?limit=20").send().await;
                black_box(response.status());
            });
        });
    });

    group.finish();
}

criterion_group!(benches, benchmarks);
criterion_main!(benches);
