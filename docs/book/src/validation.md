# Validation and OpenAPI

One derive carries both runtime validation and schema generation:

```rust
use sefir::prelude::*;
use serde::Deserialize;

#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateTodo {
    #[validate(length(min = 1, max = 140))]
    title: String,
}

#[post("/todos", status = 201, tag = "todos")]
async fn create(
    Validated(Json(input)): Validated<Json<CreateTodo>>,
) -> ApiResult<Json<String>> {
    Ok(Json(input.title))
}
```

Rules include `length(min, max)`, `range(min, max)`, `email`, and `skip`.
Validation failures return `422` with `application/problem+json` and a
field-level `errors` list.

Enable `openapi` (default) and `docs` (default) features to serve
`/openapi.json` and the Scalar docs page via `.openapi(...)` and
`.docs("/docs")`. Omit `.docs(...)` in production; `validate_production()`
flags enabled docs.
