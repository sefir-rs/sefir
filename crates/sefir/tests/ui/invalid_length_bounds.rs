use sefir::prelude::*;
use serde::Deserialize;

#[derive(Deserialize, Validate)]
struct BadBounds {
    #[validate(length(min = 5, max = 2))]
    name: String,
}

fn main() {}
