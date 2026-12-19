[package]
name = "__PROJECT_NAME__"
version = "0.1.0"
edition = "2024"

[dependencies]
axum = { version = "0.8", default-features = false, features = ["http1", "json", "query", "tokio"] }
http = "1"
sefir = { __SEFIR_DEP__, features = ["auth", "data", "observe", "postgres-auth", "redis", "redis-auth"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
tracing = "0.1"

[dev-dependencies]
tower = { version = "0.5", features = ["util"] }
