# Migrating from FastAPI and Axum

Sefir keeps FastAPI's typed-developer experience and Axum's explicit routing
model while adding validation/OpenAPI parity and secure defaults.

## FastAPI to Sefir

| FastAPI | Sefir |
|---|---|
| `@app.get("/items/{id}")` | `#[get("/items/{id}", tag = "items")]` + explicit `routes![handler]` |
| Pydantic request/response models | `#[derive(Serialize, Deserialize, Schema, Validate)]` DTOs |
| `HTTPException` / `ValidationError` | `ApiError` RFC 9457 Problem Details (`ApiResult<T>`) |
| `Depends(auth)` | `AuthUser`, `OptionalAuthUser`, `State<T>`, `Tx`, `ClientIp` extractors |
| `File` / `UploadFile` | `SpooledMultipart` (disk) or `Multipart` (memory) |
| `CORSMiddleware` | explicit `Security::new().cors(Cors::new().allow_origin(...))` |
| automatic docs | `App::openapi(...)` and opt-in `.docs("/docs")` (protected/disabled in production) |

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;

#[post("/items", status = 201, tag = "items")]
async fn create_item() -> ApiResult<Json<&'static str>> {
    Ok(Json("created"))
}

fn app() -> App {
    App::new().routes(routes![create_item]).openapi("Migrated API", "0.1.0")
}

fn main() {}
```

Derive `Serialize`, `Deserialize`, `Schema`, and `Validate` on separate input and
output DTO structs; `#[validate(length(min = 1, max = 80))]` on an input field is
enforced by `Validated<Json<CreateItem>>` and emitted into OpenAPI.

Key differences to plan for:

- **Validation and OpenAPI share one source:** derive both `Schema` and
  `Validate`; DTO input/output types should stay separate.
- **Explicit route registration:** macros define metadata, `routes![...]`
  registers handlers—there is no import-time global route table.
- **No hidden dependency injection:** register `State<T>`/`AuthService`/`Tx`
  explicitly on `App`.
- **Fail-closed security middleware is on by default:** body/URI/header limits,
  timeouts, CSP/headers, and panic catching are always present; opt into
  rate limits, host allowlist, CORS allowlist, HSTS/trusted proxies explicitly.
- **No request decompression:** non-identity `Content-Encoding` returns `415`.

## Axum to Sefir

Sefir is built on Axum/Tokio/Tower, so handlers stay familiar:

| Axum | Sefir |
|---|---|
| `Router::new().route("/items", get(list))` | `#[get("/items")]` + `App::new().routes(routes![list])` |
| `(StatusCode, Json<T>)` | `ApiResult<Json<T>>` or `(StatusCode, Json<T>)` |
| `axum::extract::Path<T>` | `sefir::Path<T>` (Problem Details on rejection) |
| `Json<T>` | `sefir::Json<T>` / `Validated<Json<T>>` |
| `IntoResponse` | `ApiError` Problem Details; standard Axum responses still work |
| `tower_http::TraceLayer` | built-in tracing + request IDs + `App::observe(...)` (optional OTel) |
| `middleware::from_fn` | `App::security`, `App::auth`, `App::idempotency`, or custom Axum layers |
| `axum::serve` | `App::serve_listener` (graceful shutdown) or `.into_router()` to embed in an existing router |

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;

#[get("/health")]
async fn health() -> Json<&'static str> {
    Json("ok")
}

fn app() -> App {
    App::new().routes(routes![health]).observe(ObserveConfig::new())
}

fn main() {}
```

The escape hatch `App::into_router()` returns a `Router<()>` with Sefir's
security/tracing/layers applied, so existing Axum middleware can wrap it without
giving up Problem Details extractors or MCP/OpenAPI metadata.
