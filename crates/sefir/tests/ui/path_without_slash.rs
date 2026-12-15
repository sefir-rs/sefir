use sefir::prelude::*;

#[get("users")]
async fn list_users() -> Json<&'static str> {
    Json("ok")
}

fn main() {}
