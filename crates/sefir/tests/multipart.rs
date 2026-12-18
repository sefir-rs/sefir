//! Integration tests for bounded multipart/form-data extraction.

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use serde_json::{Value, json};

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

const BOUNDARY: &str = "sefir-test-boundary";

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

#[post(
    "/upload",
    tag = "uploads",
    summary = "Upload a titled file",
    body_limit = 2048
)]
async fn upload(form: Multipart) -> ApiResult<Json<Value>> {
    let title = form.text("title").unwrap_or_default();
    let file = form
        .file("file")
        .ok_or_else(|| ApiError::unprocessable_entity("A `file` part is required."))?;
    let record = form
        .get("record")
        .ok_or_else(|| ApiError::unprocessable_entity("A `record` part is required."))?;
    let tags: Vec<&str> = form
        .get_all("tag")
        .filter_map(|field| field.text().ok())
        .collect();
    Ok(Json(json!({
        "title": title,
        "file": {
            "name": file.name(),
            "fileName": file.file_name(),
            "contentType": file.content_type(),
            "size": file.len(),
            "text": file.text()?,
        },
        "record": record.text()?,
        "tags": tags,
        "fieldCount": form.len(),
        "debug": format!("{form:?}"),
    })))
}

#[post(
    "/upload-text",
    tag = "uploads",
    summary = "Require UTF-8 text",
    body_limit = 1024
)]
async fn upload_text(form: Multipart) -> ApiResult<Json<Value>> {
    let note = form
        .get("note")
        .ok_or_else(|| ApiError::unprocessable_entity("A `note` part is required."))?;
    Ok(Json(json!({ "note": note.text()? })))
}

fn app() -> App {
    let app = App::new().routes(routes![upload, upload_text]);
    #[cfg(feature = "openapi")]
    let app = app.openapi("Uploads Test API", "1.0.0");
    app
}

fn app_with_limits(limits: MultipartLimits) -> App {
    App::new()
        .state(limits)
        .routes(routes![upload, upload_text])
}

fn assert_problem(response: &TestResponse, status: u16, code: &str) {
    assert_eq!(response.status(), status, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    let body = response.json::<Value>();
    assert_eq!(body["code"], code, "body: {body}");
}

#[tokio::test]
async fn multipart_extracts_text_files_repeated_fields_and_documents_openapi() {
    let client = TestClient::new(app());
    let body = build_form(&[
        text("title", "Quarterly report"),
        file(
            "file",
            "report.txt",
            Some("text/plain"),
            b"confidential-body-marker",
        ),
        text("record", "rec-42"),
        text("tag", "finance"),
        text("tag", "q4"),
    ]);

    let response = client
        .post("/upload")
        .multipart(BOUNDARY, body)
        .send()
        .await;
    assert_eq!(response.status(), 200, "body: {}", response.text());
    let result = response.json::<Value>();
    assert_eq!(result["title"], "Quarterly report");
    assert_eq!(result["file"]["name"], "file");
    assert_eq!(result["file"]["fileName"], "report.txt");
    assert_eq!(result["file"]["contentType"], "text/plain");
    assert_eq!(result["file"]["size"], 24);
    assert_eq!(result["file"]["text"], "confidential-body-marker");
    assert_eq!(result["record"], "rec-42");
    assert_eq!(result["tags"], json!(["finance", "q4"]));
    assert_eq!(result["fieldCount"], 5);
    // Debug output lists metadata but never leaks field bytes.
    let debug = result["debug"].as_str().expect("debug string");
    assert!(debug.contains("Multipart"));
    assert!(debug.contains("title"));
    assert!(!debug.contains("confidential-body-marker"));
    assert!(!debug.contains("Quarterly report"));

    // OpenAPI documents a multipart/form-data request body.
    #[cfg(feature = "openapi")]
    {
        let openapi = client.get("/openapi.json").send().await.json::<Value>();
        let operation = &openapi["paths"]["/upload"]["post"];
        assert_eq!(operation["requestBody"]["required"], true);
        assert!(operation["requestBody"]["content"]["multipart/form-data"]["schema"].is_object());
        assert!(
            operation["requestBody"]["content"]
                .get("application/json")
                .is_none()
        );
        assert_eq!(operation["tags"], json!(["uploads"]));
        assert_eq!(
            openapi["paths"]["/upload"]["post"]["summary"],
            "Upload a titled file"
        );
    }

    // Missing required file part is an ordinary handler validation error.
    let no_file = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[text("title", "x"), text("record", "r")]),
        )
        .send()
        .await;
    assert_problem(&no_file, 422, "unprocessable_entity");

    // An empty form is accepted by the extractor and left to the handler.
    let empty = client
        .post("/upload-text")
        .multipart(BOUNDARY, build_form(&[]))
        .send()
        .await;
    assert_problem(&empty, 422, "unprocessable_entity");
}

#[tokio::test]
async fn multipart_rejects_non_multipart_and_malformed_bodies() {
    let client = TestClient::new(app());

    let json_body = client
        .post("/upload")
        .json(&json!({ "title": "wrong" }))
        .send()
        .await;
    assert_problem(&json_body, 415, "unsupported_media_type");
    assert_eq!(json_body.header("x-content-type-options"), Some("nosniff"));

    let missing_type = client.post("/upload").body("not multipart").send().await;
    assert_problem(&missing_type, 415, "unsupported_media_type");

    let malformed = client
        .post("/upload")
        .multipart(BOUNDARY, "garbage without boundary delimiters")
        .send()
        .await;
    assert_problem(&malformed, 400, "invalid_multipart");

    let truncated = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello"),
        )
        .send()
        .await;
    assert_problem(&truncated, 400, "invalid_multipart");
}

#[tokio::test]
async fn multipart_enforces_field_count_names_sizes_total_and_body_limit() {
    // Too many fields.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_fields: 2,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[text("a", "1"), text("b", "2"), text("c", "3")]),
        )
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("more than 2 fields"));

    // Field name length.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_field_name_bytes: 4,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload-text")
        .multipart(BOUNDARY, build_form(&[text("longname", "x")]))
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("field names"));

    // File name length.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_file_name_bytes: 4,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[
                text("record", "r"),
                file("file", "long-name.txt", None, b"x"),
            ]),
        )
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("file names"));

    // File size.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_file_bytes: 4,
        max_total_bytes: 1024,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload")
        .multipart(
            BOUNDARY,
            build_form(&[text("record", "r"), file("file", "a.bin", None, b"12345")]),
        )
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("field `file`"));

    // Text field size.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_text_field_bytes: 4,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload-text")
        .multipart(BOUNDARY, build_form(&[text("note", "12345")]))
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("field `note`"));

    // Aggregate size across parts.
    let client = TestClient::new(app_with_limits(MultipartLimits {
        max_text_field_bytes: 8,
        max_total_bytes: 12,
        ..MultipartLimits::default()
    }));
    let response = client
        .post("/upload-text")
        .multipart(
            BOUNDARY,
            build_form(&[text("note", "12345678"), text("other", "abcdefgh")]),
        )
        .send()
        .await;
    assert_problem(&response, 413, "payload_too_large");
    assert!(response.text().contains("total limit"));

    // Route body_limit still caps the raw body before extraction.
    let client = TestClient::new(app());
    let oversized = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{}\r\n--{BOUNDARY}--\r\n",
        "x".repeat(3000)
    );
    let response = client
        .post("/upload-text")
        .multipart(BOUNDARY, oversized)
        .send()
        .await;
    assert_eq!(response.status(), 413, "body: {}", response.text());

    // Invalid UTF-8 text is rejected on explicit decoding.
    let binary = build_form(&[Part {
        name: "note",
        filename: None,
        content_type: None,
        data: &[0xff, 0xfe, 0xfd],
    }]);
    let response = client
        .post("/upload-text")
        .multipart(BOUNDARY, binary)
        .send()
        .await;
    assert_problem(&response, 422, "invalid_field_encoding");
}
