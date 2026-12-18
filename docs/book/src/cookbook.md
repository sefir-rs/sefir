# Security cookbook

Recipes for common production tasks. Every snippet is compiled by `mdbook test`.

## Production preflight

Build the hardened configuration in code, then refuse to serve when
`validate_production()` reports issues. Debug-only switches live in
`DebugSettings` and are refused too.

```rust,no_run
# extern crate sefir;
use std::sync::Arc;
use std::time::Duration;
use sefir::prelude::*;

fn hardened_app() -> App {
    let sessions = SessionManager::in_memory(SessionConfig::default()).expect("session config");
    let auth = AuthService::new()
        .with_sessions(sessions)
        .with_audit_sink(Arc::new(MemoryAuditSink::new()));
    let security = Security::new()
        .allowed_hosts(["api.example.com"])
        .assume_https(true);
    App::new()
        .security(security)
        .auth(auth)
        .debug_settings(DebugSettings::new())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = hardened_app();
    if std::env::var("SEFIR_ENV").as_deref() == Ok("production") {
        app.validate_production()?;
    }
    Ok(())
}
```

## Redacting configuration dumps

`Secret<T>` redacts stored secrets; `redact_config_json` is a second safety net
for diagnostic JSON dumps.

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;
use sefir::serde_json::json;

let config = json!({
    "database_url": "postgres://user:pass@db/app",
    "auth": { "client_secret": "shh", "issuer": "https://id.example" }
});
let safe = redact_config_json(&config);
assert_eq!(safe["auth"]["client_secret"], "[REDACTED]");
assert_eq!(safe["auth"]["issuer"], "https://id.example");
```

## Spooled upload handler with validation

Stream files to disk, validate magic bytes/MIME, and persist only to a
server-generated destination.

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;

#[post("/files", status = 201, body_limit = 8388608, tag = "files")]
async fn upload(upload: SpooledMultipart) -> ApiResult<Json<String>> {
    let _ = upload;
    Ok(Json("ok".to_owned()))
}

fn main() {}
```

Replace the placeholder handler body with:

```rust,ignore
let file = upload.into_file("file").ok_or_else(|| ApiError::unprocessable_entity("missing file"))?;
let head = file.read_prefix(512).map_err(ApiError::internal_from)?;
let _kind = validate_upload_content(file.content_type(), &head, &[FileKind::Png, FileKind::Jpeg])?;
let safe_name = file.safe_file_name();
let destination = std::path::PathBuf::from("/srv/uploads").join(format!("{}-{safe_name}", uuid::Uuid::new_v4()));
file.persist(destination).map_err(ApiError::internal_from)?;
```

Reject `Content-Encoding` other than `identity` is automatic; do not add
compressed body handling unless you also enforce decompressed size/depth limits.

## OpenTelemetry and MCP

```rust,no_run
# extern crate sefir;
use std::time::Duration;
use sefir::prelude::*;

let observe = ObserveConfig::new()
    .try_otel(
        OtelConfig::new("https://collector.example:4318")
            .service_name("my-api")
            .export_interval(Duration::from_secs(15)),
    )
    .expect("valid OTEL config");
let _app = App::new().observe(observe);
```

Protect `/mcp` with API keys and RBAC:

```rust,no_run
# extern crate sefir;
use std::sync::Arc;
use sefir::prelude::*;

let keys = ApiKeyManager::in_memory();
let auth = AuthService::new().with_api_keys(keys);
let rbac = Rbac::new()
    .grant("reader", MCP_BASE_PERMISSION)
    .grant("reader", "mcp:tools:list")
    .grant("reader", "mcp:tool:list_routes")
    .grant("admin", MCP_HIDDEN_ROUTES_PERMISSION);
let mcp = McpConfig::new()
    .allow_in_production(true)
    .authorizer(McpRbacAuthorizer::new(auth.clone(), rbac));
let _app = App::new().auth(auth).mcp(mcp);
```

## Key rotation

Use `VersionedTotpCipher` with a `SecretKeyProvider`; load old+new keys with the
new version active, call `reencrypt` for every stored value in a transaction,
then retire the old key. Rotate audit HMAC keys with
`FileAuditSink::rotate_key` during a maintenance window and reopen sinks with
the new key.
