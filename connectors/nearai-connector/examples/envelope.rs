//! The caller's side of the connector's two envelopes, from a shell: make a
//! reply key, seal a request to the enclave's key, open a receipt.
//!
//! ```text
//! cargo run --quiet --example envelope -- keygen [secret_file]
//! cargo run --quiet --example envelope -- seal <recipient_pubkey_hex>   # stdin: plaintext, stdout: base64
//! cargo run --quiet --example envelope -- open <secret_hex | @secret_file>   # stdin: base64, stdout: plaintext
//! ```
//!
//! `keygen` prints `secret <hex>` and `public <hex>` (compressed, 33 bytes);
//! given a file it writes the secret there, readable by its owner only, and
//! prints the `public` line alone. `open` takes the secret in hex, or `@path`
//! to read it from such a file, so it need not sit on a command line.
//!
//! The same ECIES over secp256k1 as `src/envelope.rs` and `eciesjs`. An
//! example is not part of the published wasm: `build.sh` builds the binary
//! only.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::io::{Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen"] => keygen(None),
        ["keygen", file] => keygen(Some(file)),
        ["seal", recipient] => seal(recipient),
        ["open", secret] => open(secret),
        _ => Err("usage: envelope keygen [secret_file] | seal <recipient_pubkey_hex> | open <secret_hex | @secret_file>".to_string()),
    };
    if let Err(e) = result {
        eprintln!("envelope: {e}");
        std::process::exit(1);
    }
}

fn keygen(file: Option<&str>) -> Result<(), String> {
    let (secret, public) = ecies::utils::generate_keypair();
    let secret_hex = hex::encode(secret.serialize());
    match file {
        Some(path) => write_private(path, &secret_hex)?,
        None => println!("secret {secret_hex}"),
    }
    println!("public {}", hex::encode(public.serialize_compressed()));
    Ok(())
}

/// A file only its owner reads, created here: an existing one is not reused.
fn write_private(path: &str, contents: &str) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    file.write_all(contents.as_bytes()).map_err(|e| format!("{path}: {e}"))
}

fn seal(recipient: &str) -> Result<(), String> {
    let key = hex::decode(recipient.trim().trim_start_matches("0x")).map_err(|_| "the recipient key is not hex".to_string())?;
    libsecp256k1::PublicKey::parse_slice(&key, None).map_err(|_| "the recipient key is not a secp256k1 public key".to_string())?;
    let sealed = ecies::encrypt(&key, &stdin()?).map_err(|e| format!("sealing failed: {e:?}"))?;
    println!("{}", BASE64.encode(sealed));
    Ok(())
}

fn open(secret: &str) -> Result<(), String> {
    let secret_hex = match secret.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
        None => secret.to_string(),
    };
    let secret = hex::decode(secret_hex.trim()).map_err(|_| "the secret is not hex".to_string())?;
    let text = String::from_utf8(stdin()?).map_err(|_| "the sealed input is not base64 text".to_string())?;
    let sealed = BASE64.decode(text.trim()).map_err(|_| "the sealed input is not base64".to_string())?;
    let plaintext = ecies::decrypt(&secret, &sealed).map_err(|_| "the envelope does not open with this secret".to_string())?;
    std::io::stdout().write_all(&plaintext).map_err(|e| format!("stdout: {e}"))
}

fn stdin() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).map_err(|e| format!("stdin: {e}"))?;
    Ok(bytes)
}
