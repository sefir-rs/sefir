//! `sefir routes`: discover route macro attributes in Rust source files.

use std::path::{Path, PathBuf};

const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteInfo {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) handler: String,
    pub(crate) file: String,
    pub(crate) line: usize,
}

pub(crate) fn list_routes(path: Option<&str>, json: bool) -> Result<(), String> {
    let root = PathBuf::from(path.unwrap_or("src"));
    if !root.exists() {
        return Err(format!("path `{}` does not exist", root.display()));
    }
    let mut files = Vec::new();
    collect_rust_files(&root, &mut files)?;
    files.sort();
    let mut routes = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("failed to read {}: {error}", file.display()))?;
        let display = file.display().to_string();
        routes.extend(parse_routes(&text, &display));
    }
    if json {
        let value = serde_json::Value::Array(
            routes
                .iter()
                .map(|route| {
                    serde_json::json!({
                        "method": route.method,
                        "path": route.path,
                        "handler": route.handler,
                        "file": route.file,
                        "line": route.line,
                    })
                })
                .collect(),
        );
        let rendered = serde_json::to_string_pretty(&value)
            .map_err(|error| format!("failed to serialize routes: {error}"))?;
        println!("{rendered}");
        return Ok(());
    }
    if routes.is_empty() {
        println!("No Sefir route attributes found.");
        return Ok(());
    }
    let method_width = routes
        .iter()
        .map(|r| r.method.len())
        .max()
        .unwrap_or(6)
        .max(6);
    let path_width = routes
        .iter()
        .map(|r| r.path.len())
        .max()
        .unwrap_or(4)
        .max(4);
    println!(
        "{:<method_width$}  {:<path_width$}  {:<28}  LOCATION",
        "METHOD", "PATH", "HANDLER"
    );
    for route in &routes {
        println!(
            "{:<method_width$}  {:<path_width$}  {:<28}  {}:{}",
            route.method, route.path, route.handler, route.file, route.line
        );
    }
    println!("\n{} route(s)", routes.len());
    Ok(())
}

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|error| format!("failed to read directory {}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("failed to read directory entry: {error}"))?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name.as_ref(), "target" | ".git" | "node_modules") {
                continue;
            }
            collect_rust_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

pub(crate) fn parse_routes(source: &str, file: &str) -> Vec<RouteInfo> {
    let bytes = source.as_bytes();
    let mut routes = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if source[index..].starts_with("//") {
            index += source[index..]
                .find('\n')
                .map_or(source.len() - index, |n| n + 1);
            continue;
        }
        if source[index..].starts_with("/*") {
            index += source[index..]
                .find("*/")
                .map_or(source.len() - index, |n| n + 4);
            continue;
        }
        if bytes[index] != b'#' || tokens_at(bytes, index) != Some(b"#[") {
            index += 1;
            continue;
        }
        let start = index;
        let Some((method, path, attr_end)) = parse_route_attr(source, index) else {
            index += 1;
            continue;
        };
        let line = 1 + source[..start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let handler = find_handler_name(source, attr_end).unwrap_or_else(|| "<unknown>".to_owned());
        routes.push(RouteInfo {
            method: method.to_ascii_uppercase(),
            path,
            handler,
            file: file.to_owned(),
            line,
        });
        index = attr_end;
    }
    routes
}

fn tokens_at(bytes: &[u8], index: usize) -> Option<&[u8]> {
    bytes.get(index..index + 2)
}

fn parse_route_attr(source: &str, start: usize) -> Option<(&'static str, String, usize)> {
    let rest = &source[start + 2..];
    let method: &'static str = METHODS.iter().copied().find(|method| {
        rest.strip_prefix(*method)
            .is_some_and(|tail| tail.trim_start().starts_with('('))
    })?;
    let open = start + 2 + method.len();
    let bytes = source.as_bytes();
    let mut index = open;
    while index < bytes.len() && bytes[index] != b'(' {
        index += 1;
    }
    index += 1;
    let path = parse_first_string(source, &mut index)?;
    // Find the matching closing parenthesis for this attribute (skipping strings).
    let mut depth = 1_i32;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((method, path, index));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_first_string(source: &str, index: &mut usize) -> Option<String> {
    let bytes = source.as_bytes();
    while *index < bytes.len() && bytes[*index] != b'"' {
        if bytes[*index] == b')' {
            return None;
        }
        *index += 1;
    }
    if *index >= bytes.len() {
        return None;
    }
    *index += 1;
    let start = *index;
    let mut escaped = false;
    while *index < bytes.len() {
        let byte = bytes[*index];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            let path = source[start..*index].to_owned();
            *index += 1;
            return Some(path);
        }
        *index += 1;
    }
    None
}

fn find_handler_name(source: &str, mut index: usize) -> Option<String> {
    let bytes = source.as_bytes();
    while index < bytes.len() {
        // Skip whitespace, line comments, block comments, and doc/attributes.
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if source[index..].starts_with("//") {
            index += source[index..]
                .find('\n')
                .map_or(source.len() - index, |n| n + 1);
            continue;
        }
        if source[index..].starts_with("/*") {
            index += source[index..]
                .find("*/")
                .map_or(source.len() - index, |n| n + 4);
            continue;
        }
        if source[index..].starts_with("#[") {
            let mut depth = 0_i32;
            let mut in_string = false;
            let mut escaped = false;
            while index < bytes.len() {
                let byte = bytes[index];
                index += 1;
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        in_string = false;
                    }
                    continue;
                }
                match byte {
                    b'"' => in_string = true,
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        break;
    }
    let rest = &source[index..];
    // Expect one or more visibility/qualifier/async tokens followed by `fn name`.
    for (pos, _) in rest.match_indices("fn") {
        let before_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_';
        let after = &rest[pos + 2..];
        if !before_ok || !after.starts_with(char::is_whitespace) {
            continue;
        }
        let name: String = after
            .trim_start()
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_multiline_route_attributes() {
        let source = r##"
use sefir::prelude::*;

/// List items.
#[get("/items", tag = "items", summary = "List")]
async fn list_items() {}

#[post(
    "/items",
    status = 201,
    description = "Create (see docs)"
)]
pub async fn create_item() {}

#[delete("/items/{id}", status = 204)]
async fn delete_item() {}

// #[get("/commented-out")]
async fn not_a_route() {}
"##;
        let routes = parse_routes(source, "src/lib.rs");
        assert_eq!(routes.len(), 3, "{routes:#?}");
        assert_eq!(routes[0].method, "GET");
        assert_eq!(routes[0].path, "/items");
        assert_eq!(routes[0].handler, "list_items");
        assert_eq!(routes[1].method, "POST");
        assert_eq!(routes[1].path, "/items");
        assert_eq!(routes[1].handler, "create_item");
        assert_eq!(routes[2].method, "DELETE");
        assert_eq!(routes[2].path, "/items/{id}");
        assert_eq!(routes[2].handler, "delete_item");
    }
}
