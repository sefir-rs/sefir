#![no_main]

use libfuzzer_sys::fuzz_target;
use sefir_core::{Method, RouteSpec};

fuzz_target!(|data: &[u8]| {
    let Ok(path) = std::str::from_utf8(data) else {
        return;
    };
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "id": { "type": "string", "format": "uuid" },
            "limit": { "type": "integer" }
        },
        "required": ["id"]
    });
    let spec = RouteSpec::new(Method::Get, path, 200)
        .add_path_params(schema.clone())
        .add_query_params(schema);
    // Consume the result so the optimized build cannot remove the work.
    // Each path placeholder consumes at least one character of `path`, and
    // the schema contributes at most two query parameters.
    assert!(spec.params.len() <= path.len().saturating_add(2));
});
