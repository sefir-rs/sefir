//! OpenAPI 3.1 document generation and documentation UI for Sefir.
//!
//! The facade crate wires this module into `App::openapi(...)` and
//! `App::docs(...)`; most users do not need to call it directly.

#![doc(html_root_url = "https://docs.rs/sefir-openapi/0.1.0")]

mod document;

use sefir_core::RouteSpec;

/// Configuration for the generated OpenAPI document and its docs page.
#[derive(Debug, Clone)]
pub struct OpenApiConfig {
    /// API title shown in the document and docs page.
    pub title: String,
    /// API version string.
    pub version: String,
    /// Optional API description.
    pub description: Option<String>,
    /// Path where the JSON document is served, for example `/openapi.json`.
    pub spec_path: String,
}

impl OpenApiConfig {
    /// Creates a configuration with the default spec path `/openapi.json`.
    #[must_use]
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            version: version.into(),
            description: None,
            spec_path: "/openapi.json".to_owned(),
        }
    }

    /// Sets the API description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the path where the JSON document is served.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty or does not start with `/`.
    #[must_use]
    pub fn spec_path(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        assert!(
            path.starts_with('/') && path.len() > 1,
            "OpenAPI spec path must start with `/` and contain a segment"
        );
        self.spec_path = path;
        self
    }
}

/// Builds an OpenAPI 3.1 document from registered route metadata.
///
/// Only operations whose `hidden` flag is not set are included. Security
/// requirements are declarative in v0.1; authentication enforcement is added
/// by the planned `sefir-auth` module.
#[must_use]
pub fn build_document(config: &OpenApiConfig, specs: &[RouteSpec]) -> serde_json::Value {
    document::build(config, specs)
}

/// Renders a pretty-printed OpenAPI JSON document.
#[must_use]
pub fn render_document(config: &OpenApiConfig, specs: &[RouteSpec]) -> String {
    let document = build_document(config, specs);
    serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_owned())
}

/// Returns the HTML page for the interactive API reference.
///
/// v0.1 loads the Scalar API reference bundle from jsDelivr. The docs route is
/// opt-in and should be disabled or self-hosted behind a strict Content
/// Security Policy in production.
#[must_use]
pub fn docs_html(config: &OpenApiConfig) -> String {
    let title = escape_html(&config.title);
    let spec_path = escape_html(&config.spec_path);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <title>{title} — API Reference</title>
</head>
<body>
  <div id="app"></div>
  <noscript>JavaScript is disabled. Read the <a href="{spec_path}">OpenAPI document</a> instead.</noscript>
  <script id="api-reference" data-url="{spec_path}"></script>
  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body>
</html>
"#
    )
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docs_page_escapes_title_and_spec_path() {
        let config = OpenApiConfig::new("A <script> & \"API\"", "1.0.0");
        let html = docs_html(&config);
        assert!(html.contains("A &lt;script&gt; &amp; &quot;API&quot;"));
        assert!(!html.contains("A <script>"));
        assert!(html.contains("data-url=\"/openapi.json\""));
    }
}
