use std::collections::BTreeSet;

use http::StatusCode;
use sefir_core::{ParamDoc, ParamLocation, RequestBodyDoc, ResponseDoc, RouteSpec};
use serde_json::{Map, Value, json};

use crate::OpenApiConfig;

pub(crate) fn build(config: &OpenApiConfig, specs: &[RouteSpec]) -> Value {
    let mut paths = Map::new();
    let mut schemes = BTreeSet::new();

    for spec in specs.iter().filter(|spec| !spec.hidden) {
        let path_item = paths
            .entry(spec.path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(object) = path_item.as_object_mut() {
            object.insert(
                spec.method.as_lower_str().to_owned(),
                Value::Object(operation(spec, &mut schemes)),
            );
        }
    }

    let mut schemas = Map::new();
    schemas.insert("ProblemDetails".to_owned(), problem_details_schema());
    schemas.insert("FieldError".to_owned(), field_error_schema());

    let mut components = Map::new();
    components.insert("schemas".to_owned(), Value::Object(schemas));

    if !schemes.is_empty() {
        let mut security_schemes = Map::new();
        for scheme in schemes {
            security_schemes.insert(scheme.clone(), security_scheme(&scheme));
        }
        components.insert(
            "securitySchemes".to_owned(),
            Value::Object(security_schemes),
        );
    }

    let mut info = Map::new();
    info.insert("title".to_owned(), json!(config.title));
    info.insert("version".to_owned(), json!(config.version));
    if let Some(description) = &config.description {
        info.insert("description".to_owned(), json!(description));
    }

    let mut root = Map::new();
    root.insert("openapi".to_owned(), json!("3.1.0"));
    root.insert("info".to_owned(), Value::Object(info));
    // Public endpoints are the default; operations opt into security explicitly.
    root.insert("security".to_owned(), Value::Array(Vec::new()));
    root.insert("paths".to_owned(), Value::Object(paths));
    root.insert("components".to_owned(), Value::Object(components));
    Value::Object(root)
}

fn operation(spec: &RouteSpec, schemes: &mut BTreeSet<String>) -> Map<String, Value> {
    let mut operation = Map::new();

    let operation_id = spec.operation_id.clone().unwrap_or_else(|| {
        format!(
            "{}_{}",
            spec.method.as_lower_str(),
            spec.path.trim_matches('/').replace(['/', '{', '}'], "_")
        )
    });
    operation.insert("operationId".to_owned(), json!(operation_id));

    if !spec.tags.is_empty() {
        operation.insert("tags".to_owned(), json!(spec.tags));
    }
    if let Some(summary) = &spec.summary {
        operation.insert("summary".to_owned(), json!(summary));
    }
    if let Some(description) = &spec.description {
        operation.insert("description".to_owned(), json!(description));
    }

    if !spec.params.is_empty() {
        let parameters: Vec<Value> = spec.params.iter().map(parameter).collect();
        operation.insert("parameters".to_owned(), Value::Array(parameters));
    }

    if let Some(body) = &spec.request_body {
        operation.insert("requestBody".to_owned(), request_body(body));
    }

    let mut responses = Map::new();
    match &spec.response {
        Some(response) => {
            responses.insert(response.status.to_string(), response_object(response));
        }
        None => {
            responses.insert(
                spec.status.to_string(),
                json!({ "description": status_description(spec.status) }),
            );
        }
    }
    responses.insert("default".to_owned(), error_response());
    operation.insert("responses".to_owned(), Value::Object(responses));

    if !spec.security.is_empty() {
        let mut security = Vec::new();
        for (scheme, scopes) in &spec.security {
            schemes.insert(scheme.clone());
            let mut requirement = Map::new();
            requirement.insert(scheme.clone(), json!(scopes));
            security.push(Value::Object(requirement));
        }
        operation.insert("security".to_owned(), Value::Array(security));
    }

    operation
}

fn parameter(param: &ParamDoc) -> Value {
    let mut object = Map::new();
    object.insert("name".to_owned(), json!(param.name));
    object.insert("in".to_owned(), json!(param.location.as_str()));
    object.insert(
        "required".to_owned(),
        json!(param.required || param.location == ParamLocation::Path),
    );
    object.insert("schema".to_owned(), param.schema.clone());
    if let Some(description) = &param.description {
        object.insert("description".to_owned(), json!(description));
    }
    Value::Object(object)
}

fn request_body(body: &RequestBodyDoc) -> Value {
    json!({
        "required": body.required,
        "content": {
            body.content_type.clone(): {
                "schema": body.schema
            }
        }
    })
}

fn response_object(response: &ResponseDoc) -> Value {
    let mut object = Map::new();
    let description = response
        .description
        .clone()
        .unwrap_or_else(|| status_description(response.status).to_owned());
    object.insert("description".to_owned(), json!(description));
    if let Some(schema) = &response.schema {
        object.insert(
            "content".to_owned(),
            json!({
                "application/json": {
                    "schema": schema
                }
            }),
        );
    }
    Value::Object(object)
}

fn error_response() -> Value {
    json!({
        "description": "Error response (RFC 9457 Problem Details)",
        "content": {
            "application/problem+json": {
                "schema": {
                    "$ref": "#/components/schemas/ProblemDetails"
                }
            }
        }
    })
}

fn security_scheme(name: &str) -> Value {
    match name {
        "bearer" => json!({
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT"
        }),
        "basic" => json!({
            "type": "http",
            "scheme": "basic"
        }),
        "api_key" => json!({
            "type": "apiKey",
            "in": "header",
            "name": "X-API-Key"
        }),
        other => json!({
            "type": "apiKey",
            "in": "header",
            "name": other
        }),
    }
}

fn status_description(status: u16) -> &'static str {
    StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Response")
}

fn problem_details_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "type": { "type": "string", "format": "uri" },
            "title": { "type": "string" },
            "status": { "type": "integer" },
            "detail": { "type": "string" },
            "code": { "type": "string" },
            "errors": {
                "type": "array",
                "items": { "$ref": "#/components/schemas/FieldError" }
            },
            "request_id": { "type": "string" }
        },
        "required": ["type", "title", "status", "code"]
    })
}

fn field_error_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "field": { "type": "string" },
            "code": { "type": "string" },
            "message": { "type": "string" }
        },
        "required": ["field", "code", "message"]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sefir_core::Method;

    #[test]
    fn builds_operations_responses_and_components() {
        let spec = RouteSpec::new(Method::Post, "/todos", 201)
            .tag("todos")
            .operation_id("create_todo")
            .security("bearer")
            .with_json_body(json!({ "type": "object" }))
            .with_json_response(201, json!({ "type": "object" }));

        let config = OpenApiConfig::new("Todos", "1.0.0");
        let document = build(&config, &[spec]);

        assert_eq!(document["openapi"], "3.1.0");
        assert_eq!(document["info"]["title"], "Todos");
        let operation = &document["paths"]["/todos"]["post"];
        assert_eq!(operation["operationId"], "create_todo");
        assert_eq!(operation["tags"][0], "todos");
        assert_eq!(operation["security"][0]["bearer"], json!([]));
        assert_eq!(
            operation["responses"]["201"]["content"]["application/json"]["schema"]["type"],
            "object"
        );
        assert!(
            operation["responses"]["default"]["content"]["application/problem+json"]["schema"]
                ["$ref"]
                .is_string()
        );
        assert_eq!(
            document["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
        assert!(document["components"]["schemas"]["ProblemDetails"].is_object());
    }

    #[test]
    fn hidden_operations_are_omitted() {
        let visible = RouteSpec::new(Method::Get, "/visible", 200).operation_id("visible");
        let hidden = RouteSpec::new(Method::Get, "/hidden", 200)
            .operation_id("hidden")
            .hidden(true);

        let config = OpenApiConfig::new("Test", "1.0.0");
        let document = build(&config, &[visible, hidden]);

        assert!(document["paths"]["/visible"]["get"].is_object());
        assert!(document["paths"].get("/hidden").is_none());
    }
}
