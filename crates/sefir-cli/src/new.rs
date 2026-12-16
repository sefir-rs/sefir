//! `sefir new`: scaffold a project from an embedded template.

use std::path::{Path, PathBuf};

use crate::templates::Template;

pub(crate) fn create_project(
    name: &str,
    template: &str,
    dir: Option<&str>,
    sefir_path: Option<&str>,
) -> Result<(), String> {
    validate_project_name(name)?;
    let template = Template::parse(template)?;
    let crate_ident = name.replace('-', "_");
    let target = dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(name));
    if target.exists() {
        let mut entries = std::fs::read_dir(&target)
            .map_err(|error| format!("failed to read {}: {error}", target.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "target directory `{}` already exists and is not empty",
                target.display()
            ));
        }
    } else {
        std::fs::create_dir_all(&target)
            .map_err(|error| format!("failed to create {}: {error}", target.display()))?;
    }

    let sefir_dep = match sefir_path {
        Some(path) => {
            let absolute = absolute_path(Path::new(path))?;
            format!("path = {:?}", absolute.display().to_string())
        }
        None => "version = \"0.1\"".to_owned(),
    };

    for (relative, contents) in template.files() {
        let rendered = contents
            .replace("__PROJECT_NAME__", name)
            .replace("__CRATE_IDENT__", &crate_ident)
            .replace("__SEFIR_DEP__", &sefir_dep);
        let path = target.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
        }
        std::fs::write(&path, rendered)
            .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
        println!("created {}", path.display());
    }

    println!("\nNext steps:");
    println!("  cd {}", target.display());
    println!("  cargo run");
    Ok(())
}

fn validate_project_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("project name must be between 1 and 64 characters".to_owned());
    }
    let mut chars = name.chars();
    let first = chars.next().expect("non-empty checked");
    if !first.is_ascii_alphabetic() {
        return Err("project name must start with an ASCII letter".to_owned());
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err("project name may contain only ASCII letters, digits, '-' and '_'".to_owned());
    }
    if matches!(name, "test" | "std" | "core" | "self" | "super" | "crate") {
        return Err(format!("`{name}` is reserved; choose another project name"));
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("failed to read current directory: {error}"))?
            .join(path)
    };
    Ok(std::fs::canonicalize(&joined).unwrap_or(joined))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_rest_template_with_replacements() {
        let dir = std::env::temp_dir().join(format!("sefir-cli-new-{}", uuid::Uuid::new_v4()));
        create_project("demo-app", "rest", Some(dir.to_str().expect("utf8")), None)
            .expect("create project");
        let cargo = std::fs::read_to_string(dir.join("Cargo.toml")).expect("cargo");
        assert!(cargo.contains("name = \"demo-app\""));
        assert!(cargo.contains("sefir = { version = \"0.1\" }"));
        let main = std::fs::read_to_string(dir.join("src/main.rs")).expect("main");
        assert!(main.contains("demo_app::app()"));
        let lib = std::fs::read_to_string(dir.join("src/lib.rs")).expect("lib");
        assert!(lib.contains("demo-app API"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn supports_local_path_dependency_and_production_files() {
        let dir = std::env::temp_dir().join(format!("sefir-cli-prod-{}", uuid::Uuid::new_v4()));
        create_project(
            "prod_app",
            "production",
            Some(dir.to_str().expect("utf8")),
            Some("crates/sefir"),
        )
        .expect("create project");
        let cargo = std::fs::read_to_string(dir.join("Cargo.toml")).expect("cargo");
        assert!(cargo.contains("path = "));
        assert!(dir.join("migrations/0001_init.sql").exists());
        assert!(dir.join("docker-compose.yml").exists());
        assert!(dir.join("src/lib.rs").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_non_empty_target_and_invalid_names() {
        let dir = std::env::temp_dir().join(format!("sefir-cli-bad-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("existing"), "x").expect("file");
        assert!(
            create_project("okname", "minimal", Some(dir.to_str().expect("utf8")), None).is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
        assert!(create_project("1bad", "minimal", None, None).is_err());
        assert!(create_project("bad name", "minimal", None, None).is_err());
    }
}
