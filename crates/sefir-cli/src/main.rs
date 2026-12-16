//! `sefir` command-line tool.

fn main() {
    if let Err(error) = sefir_cli::run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
