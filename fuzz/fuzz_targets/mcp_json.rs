#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use sefir::prelude::{App, McpConfig};
use sefir::test::TestClient;
use tokio::runtime::{Builder, Runtime};

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    // Keep inputs near real JSON-RPC payload sizes; oversized bodies are
    // covered by deterministic integration tests.
    if data.len() > 64 * 1024 {
        return;
    }
    let client = TestClient::new(App::new().mcp(
        McpConfig::new()
            .allow_hidden_routes(true)
            .server_name("fuzz"),
    ));
    let outcome = runtime().block_on(async move {
        tokio::time::timeout(
            Duration::from_secs(2),
            client
                .post("/mcp")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(data.to_vec())
                .send(),
        )
        .await
    });
    let response = outcome.expect("MCP request timed out");
    let status = response.status();
    assert!(
        matches!(status, 200 | 202 | 400 | 413),
        "unexpected MCP response status {status}"
    );
});
