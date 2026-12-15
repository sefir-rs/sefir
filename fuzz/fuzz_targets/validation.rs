#![no_main]

use libfuzzer_sys::fuzz_target;
use sefir::prelude::*;
use serde::Deserialize;

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FuzzInput {
    #[validate(length(min = 1, max = 64))]
    name: String,
    #[validate(email)]
    email: Option<String>,
    #[validate(range(min = -100, max = 100))]
    score: Option<i64>,
    #[validate(length(min = 1, max = 4))]
    tags: Vec<Tag>,
    #[validate(length(min = 1, max = 8))]
    note: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Tag {
    #[validate(length(min = 1, max = 16))]
    label: String,
}

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = serde_json::from_slice::<FuzzInput>(data) {
        let mut errors = sefir::ValidationErrors::new();
        input.validate("", &mut errors);
        for error in errors.errors() {
            assert!(!error.field.is_empty());
            assert!(!error.code.is_empty());
            assert!(!error.message.is_empty());
        }
    }
});
