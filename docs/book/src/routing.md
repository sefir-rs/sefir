# Routing and extractors

Routes use attribute macros and explicit registration:

```rust
# extern crate sefir;
use sefir::prelude::*;

#[get("/health", tag = "system")]
async fn health() -> Json<&'static str> {
    Json("ok")
}

fn main() {
    let app = App::new().routes(routes![health]);
    let _ = app;
}
```

Handler options include `status = 201`, `body_limit = 65_536`, `tag`,
`summary`, `description`, `operation_id`, `security`, `hidden`, `body`, and
`response`.

Extractors turn invalid input into Problem Details responses:

- `Json<T>` — JSON request body
- `Multipart` — bounded in-memory `multipart/form-data` uploads (use as the
  final handler argument; configure limits with
  `App::state(MultipartLimits { .. })`; raise the raw cap per route with
  `body_limit = <bytes>`)
- `SpooledMultipart` — disk-spooled file uploads for large files (configure
  directory/limits with `App::state(SpooledMultipartConfig { .. })`; temp files
  are removed on drop or moved with `SpooledFile::persist`; validate with
  `detect_file_kind`/`validate_upload_content` and sanitize names with
  `sanitize_file_name`)
- `Validated<Json<T>>` / `Validated<Query<T>>` — runs `Validate`
- `Query<T>`, `Path<T>`, `State<T>`
- `AuthUser`, `OptionalAuthUser` (feature `auth`)
- `ClientIp` — resolved client address honoring `trusted_proxies`
- `Preconditions` — `If-Match` / `If-None-Match` (feature `data`)
- `Tx` — per-request database transaction (feature `data`)

Example upload handler:

```rust
# extern crate sefir;
use sefir::prelude::*;

#[post("/files", status = 201, body_limit = 4194304, tag = "files")]
async fn upload(form: Multipart) -> ApiResult<Json<String>> {
    let title = form.text("title").unwrap_or("untitled");
    let file = form
        .file("file")
        .ok_or_else(|| ApiError::unprocessable_entity("A `file` part is required."))?;
    Ok(Json(format!("{title}: {} bytes", file.len())))
}

# fn main() {}
```

`Multipart` is easiest with `form: Multipart`; destructuring `Multipart(fields)`
gives the `Vec<MultipartField>`. Text fields decode with `MultipartField::text`
(422 on invalid UTF-8); `Debug` never prints field bytes. Defaults: 32 parts,
64 KiB text parts, 8 MiB file parts, 16 MiB decoded total; override with
`App::state(MultipartLimits { max_fields: 8, ..MultipartLimits::default() })`.
OpenAPI automatically documents the `multipart/form-data` request body for
both `Multipart` and `SpooledMultipart`. Request bodies with `Content-Encoding`
other than `identity` are rejected with `415 unsupported_content_encoding`.

`ClientIp` uses `Forwarded` (RFC 7239) when present, otherwise
`X-Forwarded-For`, only when the direct peer is in
`Security::trusted_proxies`. Malformed forwarding data falls back to the
direct peer address.
