use sefir::prelude::*;
use serde::Deserialize;

#[derive(Deserialize, Validate)]
struct BadRule {
    #[validate(regex = "x")]
    name: String,
}

fn main() {}
