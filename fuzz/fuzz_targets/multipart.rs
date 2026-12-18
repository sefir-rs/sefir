#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use sefir::prelude::*;
use sefir::test::TestClient;
use tokio::runtime::{Builder, Runtime};

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio runtime")
    })
}

#[post("/upload")]
async fn upload(form: Multipart) -> String {
    format!("{}", form.len())
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let client = TestClient::new(App::new().routes(routes![upload]));
    let outcome = runtime().block_on(async move {
        tokio::time::timeout(
            Duration::from_secs(2),
            client
                .post("/upload")
                .multipart("fuzz-boundary", data.to_vec())
                .send(),
        )
        .await
    });
    let response = outcome.expect("multipart request timed out");
    let status = response.status();
    assert!(
        matches!(status, 200 | 400 | 413 | 415),
        "unexpected multipart response status {status}"
    );
});
