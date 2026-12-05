//! One-time local Native authority bootstrap. Never prints secret key bytes.
use std::{env, fs, io::{self, Write}, path::Path};

use ring::{rand::{SecureRandom, SystemRandom}, signature::{Ed25519KeyPair, KeyPair}};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn hex(input: &[u8]) -> String {
    input.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn run() -> Result<(), String> {
    let mut arguments = env::args_os();
    let _binary = arguments.next();
    let directory = arguments.next().ok_or("usage: native_issuer_keygen <existing-private-directory>")?;
    if arguments.next().is_some() {
        return Err("usage: native_issuer_keygen <existing-private-directory>".into());
    }
    let directory = Path::new(&directory);
    let metadata = fs::symlink_metadata(directory).map_err(|_| "directory not available")?;
    if !metadata.file_type().is_dir() {
        return Err("directory must not be a symlink".into());
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("directory must have permissions 0700 or stricter".into());
    }
    let key = directory.join("issuer.ed25519.pk8");
    let pin = directory.join("issuer-public.hex");
    let audience = directory.join("audience.hex");
    if [key.as_path(), pin.as_path(), audience.as_path()].iter().any(|p| p.exists() || p.is_symlink()) {
        return Err("issuer already initialized or partially initialized; refusing overwrite".into());
    }
    let rng = SystemRandom::new();
    let secret = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "key generation failed")?;
    let signer = Ed25519KeyPair::from_pkcs8(secret.as_ref()).map_err(|_| "invalid generated signing key")?;
    let mut audience_bytes = [0u8; 32];
    rng.fill(&mut audience_bytes).map_err(|_| "audience generation failed")?;
    let pin_hex = hex(signer.public_key().as_ref());
    let audience_hex = hex(&audience_bytes);
    new_file(&key, secret.as_ref()).map_err(|_| "unable to create private signing key")?;
    new_file(&pin, format!("{pin_hex}\n").as_bytes()).map_err(|_| "unable to create public pin")?;
    new_file(&audience, format!("{audience_hex}\n").as_bytes()).map_err(|_| "unable to create audience")?;
    println!("Native issuer initialized: private key protected; public pin and audience written to private directory.");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("native_issuer_keygen: {error}");
        std::process::exit(1);
    }
}
