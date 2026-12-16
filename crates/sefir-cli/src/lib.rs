//! Command-line tooling for the Sefir web framework.
//!
//! Subcommands: `new` (project scaffolding), `dev` (run the app),
//! `routes` (list route macros), `openapi` (fetch the generated document),
//! `doctor` (configuration checks), and `keygen` (generate secret material).

#![doc(html_root_url = "https://docs.rs/sefir-cli/0.1.0")]

mod doctor;
mod keygen;
mod new;
mod routes;
mod templates;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "sefir", version, about = "Sefir web framework CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new Sefir project from a template
    New {
        /// Project name (becomes the directory and crate name)
        name: String,
        /// Template to use: minimal, rest, or production
        #[arg(long, default_value = "rest")]
        template: String,
        /// Output directory (defaults to ./<name>)
        #[arg(long)]
        dir: Option<String>,
        /// Use a local path dependency for `sefir` instead of a version
        #[arg(long)]
        sefir_path: Option<String>,
    },
    /// Run the current project with `cargo run`
    Dev {
        /// Optional binary name to run
        #[arg(long)]
        bin: Option<String>,
        /// Extra arguments passed to the binary
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List route attributes discovered in Rust source files
    Routes {
        /// Directory to scan (defaults to ./src)
        #[arg(long)]
        path: Option<String>,
        /// Print JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Fetch the OpenAPI document from a running app
    Openapi {
        /// URL of the OpenAPI JSON endpoint
        #[arg(long, default_value = "http://127.0.0.1:3000/openapi.json")]
        url: String,
        /// Output file, or `-` for stdout
        #[arg(short, long, default_value = "openapi.json")]
        output: String,
    },
    /// Check the local project and toolchain for common problems
    Doctor {
        /// Directory to inspect (defaults to the current directory)
        #[arg(long)]
        path: Option<String>,
    },
    /// Generate random secret material
    Keygen {
        /// Number of random bytes (16-128)
        #[arg(long, default_value_t = 32)]
        bytes: usize,
        /// Output format: hex or base64 (URL-safe, unpadded)
        #[arg(long, default_value = "hex")]
        format: String,
    },
}

/// Runs the CLI with the given process arguments.
///
/// Errors are returned as human-readable messages; the binary prints them and
/// exits with status 1.
pub fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::New {
            name,
            template,
            dir,
            sefir_path,
        } => new::create_project(&name, &template, dir.as_deref(), sefir_path.as_deref()),
        Command::Dev { bin, args } => run_dev(bin.as_deref(), &args),
        Command::Routes { path, json } => routes::list_routes(path.as_deref(), json),
        Command::Openapi { url, output } => fetch_openapi(&url, &output),
        Command::Doctor { path } => doctor::run(path.as_deref()),
        Command::Keygen { bytes, format } => keygen::run(bytes, &format),
    }
}

fn run_dev(bin: Option<&str>, args: &[String]) -> Result<(), String> {
    let mut command = std::process::Command::new("cargo");
    command.arg("run");
    if let Some(bin) = bin {
        command.arg("--bin").arg(bin);
    }
    if !args.is_empty() {
        command.arg("--").args(args);
    }
    let status = command
        .status()
        .map_err(|error| format!("failed to run cargo: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo run exited with {status}"))
    }
}

fn fetch_openapi(url: &str, output: &str) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(30))
        .build();
    let response = agent
        .get(url)
        .call()
        .map_err(|error| format!("failed to fetch {url}: {error}"))?;
    let body = response
        .into_string()
        .map_err(|error| format!("failed to read response from {url}: {error}"))?;
    let value: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| format!("response from {url} is not JSON: {error}"))?;
    if !value.is_object() || value.get("openapi").is_none() {
        return Err(format!(
            "response from {url} does not look like an OpenAPI document (missing `openapi` field)"
        ));
    }
    let rendered = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("failed to format OpenAPI JSON: {error}"))?;
    if output == "-" {
        println!("{rendered}");
    } else {
        std::fs::write(output, format!("{rendered}\n"))
            .map_err(|error| format!("failed to write {output}: {error}"))?;
        println!("wrote {output}");
    }
    Ok(())
}
