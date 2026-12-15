use sefir::prelude::*;
use serde::Deserialize;

#[derive(Deserialize, Validate)]
struct BadRange {
    #[validate(range(min = 1, max = 5))]
    name: String,
}

fn main() {}
