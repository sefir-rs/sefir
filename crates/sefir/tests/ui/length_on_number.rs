use sefir::prelude::*;
use serde::Deserialize;

#[derive(Deserialize, Validate)]
struct BadLength {
    #[validate(length(min = 1))]
    age: u32,
}

fn main() {}
