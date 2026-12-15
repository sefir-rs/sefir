//! JSON Schema generation shared by runtime validation and OpenAPI output.

use serde_json::{Value, json};
use uuid::Uuid;

/// A type that can describe itself as a JSON Schema document.
///
/// Derive this trait with `#[derive(Schema)]` from the `sefir` crate. The
/// derive reads the same `#[validate(...)]` attributes as the `Validate`
/// derive, so runtime rules and published schemas cannot drift apart.
pub trait Schema {
    /// Returns the JSON Schema describing values of this type.
    fn schema() -> Value;

    /// Returns `true` when values of this type may be omitted or `null`.
    ///
    /// Only `Option<T>` returns `true`; struct derives use this to decide
    /// which properties belong in the schema's `required` list.
    fn is_optional() -> bool {
        false
    }
}

impl Schema for String {
    fn schema() -> Value {
        json!({ "type": "string" })
    }
}

impl Schema for str {
    fn schema() -> Value {
        json!({ "type": "string" })
    }
}

impl Schema for bool {
    fn schema() -> Value {
        json!({ "type": "boolean" })
    }
}

macro_rules! impl_integer_schema {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Schema for $ty {
                fn schema() -> Value {
                    json!({ "type": "integer" })
                }
            }
        )*
    };
}

impl_integer_schema!(
    i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize
);

impl Schema for f32 {
    fn schema() -> Value {
        json!({ "type": "number", "format": "float" })
    }
}

impl Schema for f64 {
    fn schema() -> Value {
        json!({ "type": "number", "format": "double" })
    }
}

impl Schema for Uuid {
    fn schema() -> Value {
        json!({ "type": "string", "format": "uuid" })
    }
}

impl Schema for Value {
    fn schema() -> Value {
        json!({})
    }
}

impl<T: Schema> Schema for Option<T> {
    fn schema() -> Value {
        json!({
            "anyOf": [
                T::schema(),
                { "type": "null" }
            ]
        })
    }

    fn is_optional() -> bool {
        true
    }
}

impl<T: Schema> Schema for Vec<T> {
    fn schema() -> Value {
        json!({
            "type": "array",
            "items": T::schema()
        })
    }
}

impl<T: Schema + ?Sized> Schema for &T {
    fn schema() -> Value {
        T::schema()
    }

    fn is_optional() -> bool {
        T::is_optional()
    }
}

impl<T: Schema + ?Sized> Schema for Box<T> {
    fn schema() -> Value {
        T::schema()
    }

    fn is_optional() -> bool {
        T::is_optional()
    }
}

/// Returns the schema branch that carries constraints, unwrapping `Option`'s
/// `anyOf: [T, null]` wrapper when present.
fn constraint_target(schema: &mut Value) -> &mut Value {
    let has_branches = schema
        .get("anyOf")
        .and_then(Value::as_array)
        .is_some_and(|branches| !branches.is_empty());
    if has_branches {
        let Some(Value::Array(branches)) = schema.get_mut("anyOf") else {
            unreachable!("checked anyOf branches above");
        };
        let Some(first) = branches.first_mut() else {
            unreachable!("checked anyOf branches above");
        };
        return constraint_target(first);
    }
    schema
}

/// Adds `minLength` / `maxLength` constraints to a string schema.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn with_string_length(mut schema: Value, min: Option<usize>, max: Option<usize>) -> Value {
    let target = constraint_target(&mut schema);
    if let Some(object) = target.as_object_mut() {
        if let Some(min) = min {
            object.insert("minLength".to_owned(), json!(min));
        }
        if let Some(max) = max {
            object.insert("maxLength".to_owned(), json!(max));
        }
    }
    schema
}

/// Adds `minItems` / `maxItems` constraints to an array schema.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn with_item_length(mut schema: Value, min: Option<usize>, max: Option<usize>) -> Value {
    let target = constraint_target(&mut schema);
    if let Some(object) = target.as_object_mut() {
        if let Some(min) = min {
            object.insert("minItems".to_owned(), json!(min));
        }
        if let Some(max) = max {
            object.insert("maxItems".to_owned(), json!(max));
        }
    }
    schema
}

/// Adds `format: "email"` to a string schema.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn with_email_format(mut schema: Value) -> Value {
    let target = constraint_target(&mut schema);
    if let Some(object) = target.as_object_mut() {
        object.insert("format".to_owned(), json!("email"));
    }
    schema
}

/// Adds `minimum` / `maximum` constraints to a numeric schema.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn with_number_range(mut schema: Value, min: Option<f64>, max: Option<f64>) -> Value {
    let target = constraint_target(&mut schema);
    if let Some(object) = target.as_object_mut() {
        if let Some(min) = min.and_then(serde_json::Number::from_f64) {
            object.insert("minimum".to_owned(), Value::Number(min));
        }
        if let Some(max) = max.and_then(serde_json::Number::from_f64) {
            object.insert("maximum".to_owned(), Value::Number(max));
        }
    }
    schema
}

/// Adds a description to a schema.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn with_description(mut schema: Value, description: Option<&str>) -> Value {
    if let Some(description) = description
        && let Some(object) = schema.as_object_mut()
    {
        object.insert(
            "description".to_owned(),
            Value::String(description.to_owned()),
        );
    }
    schema
}

/// Builds an object schema from properties and a required list.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn object_schema(
    properties: impl IntoIterator<Item = (String, Value)>,
    required: Vec<String>,
    deny_unknown_fields: bool,
) -> Value {
    let mut map = serde_json::Map::new();
    for (name, schema) in properties {
        map.insert(name, schema);
    }
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("properties".to_owned(), Value::Object(map));
    if !required.is_empty() {
        schema.insert("required".to_owned(), json!(required));
    }
    if deny_unknown_fields {
        schema.insert("additionalProperties".to_owned(), json!(false));
    }
    Value::Object(schema)
}
