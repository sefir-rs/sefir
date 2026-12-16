//! `sefir keygen`: generate random secret material.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub(crate) fn run(bytes: usize, format: &str) -> Result<(), String> {
    if !(16..=128).contains(&bytes) {
        return Err("--bytes must be between 16 and 128".to_owned());
    }
    let mut buffer = vec![0_u8; bytes];
    getrandom::fill(&mut buffer).map_err(|error| format!("OS randomness failed: {error}"))?;
    let output = match format {
        "hex" => buffer.iter().map(|byte| format!("{byte:02x}")).collect(),
        "base64" => URL_SAFE_NO_PAD.encode(&buffer),
        other => return Err(format!("unsupported format `{other}` (use hex or base64)")),
    };
    println!("{output}");
    Ok(())
}
