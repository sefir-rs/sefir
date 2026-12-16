//! `sefir doctor`: inspect a project for common configuration problems.

use std::path::Path;
use std::process::Command;

use crate::routes;

pub(crate) fn run(path: Option<&str>) -> Result<(), String> {
    let root = Path::new(path.unwrap_or("."));
    if !root.is_dir() {
        return Err(format!("`{}` is not a directory", root.display()));
    }
    let mut failures = 0_u32;
    let mut warnings = 0_u32;

    match rustc_version() {
        Some((major, minor)) if (major, minor) >= (1, 89) => {
            println!("ok    rustc {major}.{minor} (MSRV 1.89)");
        }
        Some((major, minor)) => {
            failures += 1;
            println!("fail  rustc {major}.{minor} is older than MSRV 1.89");
        }
        None => {
            failures += 1;
            println!("fail  could not determine rustc version");
        }
    }

    let manifest = root.join("Cargo.toml");
    match std::fs::read_to_string(&manifest) {
        Ok(manifest) => {
            if manifest.contains("sefir") {
                println!("ok    Cargo.toml declares sefir");
            } else {
                failures += 1;
                println!("fail  Cargo.toml does not mention a sefir dependency");
            }
        }
        Err(error) => {
            failures += 1;
            println!("fail  could not read {}: {error}", manifest.display());
        }
    }

    let src = root.join("src");
    if src.is_dir() {
        let mut files = Vec::new();
        collect(&src, &mut files);
        let mut source = String::new();
        for file in &files {
            if let Ok(text) = std::fs::read_to_string(file) {
                source.push_str(&text);
                source.push('\n');
            }
        }
        let routes = routes::parse_routes(&source, "src");
        if routes.is_empty() {
            warnings += 1;
            println!("warn  no route attributes found under src/");
        } else {
            println!("ok    {} route(s) discovered under src/", routes.len());
        }
        if source.contains("for_local_development(") {
            warnings += 1;
            println!(
                "warn  for_local_development() found; do not use local cookie settings in production"
            );
        }
        if source.contains(".allow_any_origin()") {
            warnings += 1;
            println!("warn  allow_any_origin() found; prefer an explicit CORS allowlist");
        }
        if !source.contains("validate_production") {
            warnings += 1;
            println!("warn  validate_production() is not called; guard production startup with it");
        }
    } else {
        failures += 1;
        println!("fail  src/ directory not found");
    }

    match std::env::var("SEFIR_ENV") {
        Ok(value) if value.eq_ignore_ascii_case("production") => {
            println!("ok    SEFIR_ENV=production");
        }
        Ok(value) => println!("info  SEFIR_ENV={value}"),
        Err(_) => println!("info  SEFIR_ENV is not set (set it to production in production)"),
    }

    if failures > 0 {
        return Err(format!(
            "doctor found {failures} failure(s) and {warnings} warning(s)"
        ));
    }
    println!("doctor finished with {warnings} warning(s)");
    Ok(())
}

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if entry.file_name() == "target" || entry.file_name() == "node_modules" {
                continue;
            }
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn rustc_version() -> Option<(u32, u32)> {
    let output = Command::new("rustc").arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text.split_whitespace().nth(1)?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}
