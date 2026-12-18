//! Integration tests for disk-spooled multipart uploads and upload validation.

use std::path::PathBuf;

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use serde_json::{Value, json};

const BOUNDARY: &str = "sefir-spooled-boundary";

struct Part<'a> {
    name: &'a str,
    filename: Option<&'a str>,
    content_type: Option<&'a str>,
    data: &'a [u8],
}

fn text<'a>(name: &'a str, data: &'a str) -> Part<'a> {
    Part {
        name,
        filename: None,
        content_type: None,
        data: data.as_bytes(),
    }
}

fn file<'a>(
    name: &'a str,
    filename: &'a str,
    content_type: Option<&'a str>,
    data: &'a [u8],
) -> Part<'a> {
    Part {
        name,
        filename: Some(filename),
        content_type,
        data,
    }
}

fn build_form(parts: &[Part<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{}\"", part.name).as_bytes(),
        );
        if let Some(filename) = part.filename {
            body.extend_from_slice(format!("; filename=\"{filename}\"").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        if let Some(content_type) = part.content_type {
            body.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(part.data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

fn temp_directory() -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("sefir-spooled-test-{}-{nonce}", std::process::id()))
}

fn png_bytes() -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    bytes.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    bytes
}

#[post("/upload", tag = "uploads")]
async fn upload_spooled(form: SpooledMultipart) -> ApiResult<Json<Value>> {
    let title = form.text("title").unwrap_or_default().to_owned();
    let file = form
        .file("file")
        .ok_or_else(|| ApiError::unprocessable_entity("A `file` part is required."))?;
    let head = file.read_prefix(64).map_err(ApiError::internal_from)?;
    let kind = validate_upload_content(file.content_type(), &head, &[FileKind::Png])?;
    Ok(Json(json!({
        "title": title,
        "fileName": file.file_name(),
        "safeFileName": file.safe_file_name(),
        "contentType": file.content_type(),
        "size": file.size(),
        "kind": kind.mime_type(),
        "temporaryPath": file.path().map(|path| path.to_string_lossy().into_owned()),
        "debug": format!("{form:?}"),
    })))
}

#[post("/persist", tag = "uploads")]
async fn persist_spooled(
    State(config): State<SpooledMultipartConfig>,
    form: SpooledMultipart,
) -> ApiResult<Json<Value>> {
    let file = form
        .into_file("file")
        .ok_or_else(|| ApiError::unprocessable_entity("A `file` part is required."))?;
    let destination = config.directory.join("persisted-upload.bin");
    let destination_text = destination.to_string_lossy().into_owned();
    file.persist(&destination)
        .map_err(ApiError::internal_from)?;
    Ok(Json(json!({ "destination": destination_text })))
}

fn app(config: SpooledMultipartConfig) -> App {
    let app = App::new()
        .state(config)
        .routes(routes![upload_spooled, persist_spooled]);
    #[cfg(feature = "openapi")]
    let app = app.openapi("Spooled Uploads Test API", "1.0.0");
    app
}

fn assert_problem(response: &TestResponse, status: u16, code: &str) {
    assert_eq!(response.status(), status, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(response.json::<Value>()["code"], code);
}

#[tokio::test]
async fn spooled_multipart_validates_cleans_up_and_redacts_debug() {
    let directory = temp_directory();
    let config = SpooledMultipartConfig {
        directory: directory.clone(),
        max_file_bytes: 128,
        max_total_bytes: 512,
        ..SpooledMultipartConfig::default()
    };
    let client = TestClient::new(app(config));
    let data = png_bytes();
    let response = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[
                text("title", "Profile picture"),
                file("file", "..\\..\\evil photo.png", Some("image/png"), &data),
            ]),
        )
        .send()
        .await;
    assert_eq!(response.status(), 200, "{}", response.text());
    let body = response.json::<Value>();
    assert_eq!(body["title"], "Profile picture");
    assert_eq!(body["fileName"], "..\\..\\evil photo.png");
    assert_eq!(body["safeFileName"], "evil photo.png");
    assert_eq!(body["size"], data.len());
    assert_eq!(body["kind"], "image/png");
    let temporary = PathBuf::from(body["temporaryPath"].as_str().expect("temporary path"));
    assert_eq!(temporary.parent(), Some(directory.as_path()));
    assert!(
        !temporary.exists(),
        "temporary upload must be removed on drop"
    );
    assert!(
        !body["debug"].as_str().expect("debug").contains("\\u{1}")
            && !format!("{body:?}").contains("1,2,3,4,5")
    );

    // Declared MIME type and magic bytes must agree.
    let mismatch = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[file("file", "photo.png", Some("image/jpeg"), &data)]),
        )
        .send()
        .await;
    assert_problem(&mismatch, 422, "content_type_mismatch");
    assert!(
        std::fs::read_dir(&directory)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(true),
        "failed upload must not leave temp files"
    );

    // Per-file limit rejects and cleans up.
    let mut oversized = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    oversized.resize(300, 0);
    let too_large = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[file("file", "big.png", Some("image/png"), &oversized)]),
        )
        .send()
        .await;
    assert_problem(&too_large, 413, "payload_too_large");
    assert!(
        std::fs::read_dir(&directory)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(true),
        "oversized upload must not leave temp files"
    );

    // Compressed request bodies are rejected before extraction.
    let compressed = client
        .post("/upload")
        .header("content-encoding", "gzip")
        .multipart(BOUNDARY, build_form(&[text("title", "x")]))
        .send()
        .await;
    assert_problem(&compressed, 415, "unsupported_content_encoding");

    // Persist moves the file and disarms cleanup.
    let persisted = client
        .post("/persist")
        .multipart(
            BOUNDARY,
            build_form(&[file("file", "keep.png", Some("image/png"), &data)]),
        )
        .send()
        .await;
    assert_eq!(persisted.status(), 200, "{}", persisted.text());
    let destination = PathBuf::from(
        persisted.json::<Value>()["destination"]
            .as_str()
            .expect("destination")
            .to_owned(),
    );
    assert_eq!(std::fs::read(&destination).expect("persisted file"), data);
    let openapi = client.get("/openapi.json").send().await;
    assert_eq!(openapi.status(), 200);
    let doc = openapi.json::<Value>();
    assert_eq!(
        doc["paths"]["/upload"]["post"]["requestBody"]["content"]["multipart/form-data"]["schema"]
            ["type"],
        "object"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test]
async fn spooled_multipart_limits_text_and_field_count() {
    let directory = temp_directory();
    let config = SpooledMultipartConfig {
        directory: directory.clone(),
        max_fields: 1,
        max_text_field_bytes: 4,
        ..SpooledMultipartConfig::default()
    };
    let client = TestClient::new(app(config));
    let too_many = client
        .post("/upload")
        .multipart(BOUNDARY, build_form(&[text("a", "1"), text("b", "2")]))
        .send()
        .await;
    assert_problem(&too_many, 413, "payload_too_large");
    assert!(too_many.text().contains("more than 1 fields"));

    let too_long = client
        .post("/upload")
        .multipart(BOUNDARY, build_form(&[text("note", "12345")]))
        .send()
        .await;
    assert_problem(&too_long, 413, "payload_too_large");
    assert!(too_long.text().contains("field `note`"));
    let _ = std::fs::remove_dir_all(&directory);
}
