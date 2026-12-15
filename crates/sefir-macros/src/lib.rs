//! Procedural macros for the Sefir framework.
//!
//! Do not depend on this crate directly. Import the macros from the `sefir`
//! facade crate (usually through `use sefir::prelude::*;`) so that generated
//! code resolves the runtime crate correctly.

use proc_macro::TokenStream;

mod common;
mod route;
mod schema;
mod validate;

/// Registers an async function as a `GET` route.
///
/// The first argument is the route path. Optional named arguments are
/// `status = 200`, `body_limit = 65536` (per-route request body limit in
/// bytes, overriding the global security limit for this route),
/// `tag = "name"`, `summary = "..."`, `description = "..."`,
/// `operation_id = "..."`, `security = "scheme"`, `response = Type`,
/// `body = Type`, and the flag `hidden`.
///
/// The macro generates a hidden module next to the handler. Register handlers
/// explicitly with [`routes!`](https://docs.rs/sefir) so there is no global
/// route registry.
///
/// ```ignore
/// use sefir::prelude::*;
///
/// #[get("/hello/{name}", tag = "greetings", summary = "Say hello")]
/// async fn hello(Path(name): Path<String>) -> Json<String> {
///     Json(format!("Hello, {name}!"))
/// }
///
/// let app = App::new().routes(routes![hello]).openapi("Hello", "0.1.0");
/// ```
#[proc_macro_attribute]
pub fn get(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Get, attr.into(), item.into()).into()
}

/// Registers an async function as a `POST` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn post(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Post, attr.into(), item.into()).into()
}

/// Registers an async function as a `PUT` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn put(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Put, attr.into(), item.into()).into()
}

/// Registers an async function as a `PATCH` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn patch(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Patch, attr.into(), item.into()).into()
}

/// Registers an async function as a `DELETE` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn delete(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Delete, attr.into(), item.into()).into()
}

/// Registers an async function as a `HEAD` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn head(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Head, attr.into(), item.into()).into()
}

/// Registers an async function as an `OPTIONS` route.
///
/// Supports the same options as [`get`].
#[proc_macro_attribute]
pub fn options(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(route::RouteMethod::Options, attr.into(), item.into()).into()
}

/// Derives runtime validation from `#[validate(...)]` field attributes.
///
/// Supported rules are `length(min = N, max = N)` for `String`, `Vec<T>` and
/// `Option` of those; `range(min = N, max = N)` for numeric types; `email` for
/// string types; and `skip` to exclude a field from validation. Nested named
/// structs, `Option<T>`, and `Vec<T>` fields are validated automatically.
///
/// Validation paths use the serialized field names, including
/// `#[serde(rename = "...")]` and `#[serde(rename_all = "...")]`.
#[proc_macro_derive(Validate, attributes(validate))]
pub fn derive_validate(input: TokenStream) -> TokenStream {
    validate::derive(input.into()).into()
}

/// Derives a JSON Schema from a struct and its `#[validate(...)]` rules.
///
/// The generated schema mirrors the same constraints consumed by `Validate`,
/// keeps runtime validation and OpenAPI documentation in sync, honours
/// `#[serde(rename = "...")]`, `#[serde(rename_all = "...")]`,
/// `#[serde(default)]`, `#[serde(skip)]`, and `#[serde(deny_unknown_fields)]`,
/// and uses doc comments as property descriptions.
#[proc_macro_derive(Schema, attributes(validate))]
pub fn derive_schema(input: TokenStream) -> TokenStream {
    schema::derive(input.into()).into()
}
