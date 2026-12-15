use sefir::prelude::*;

#[get("/sync")]
fn sync_handler() -> Json<&'static str> {
    Json("ok")
}

fn main() {}
