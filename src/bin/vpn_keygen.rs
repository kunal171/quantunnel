//! Provisions one long-term identity: an X25519 and an ML-KEM-768 key pair.

use rust_vpn::crypto::kem_identity::PrivateIdentity;
use std::{
    env,
    error::Error,
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "usage: vpn_keygen <private-key-file> <public-key-file>";

/// Returns one required path argument with a useful command-line error.
fn required_argument(
    arguments: &mut impl Iterator<Item = String>,
    name: &str,
) -> Result<String, Box<dyn Error>> {
    arguments
        .next()
        .ok_or_else(|| format!("missing {name}\n{USAGE}").into())
}

/// Creates rather than truncates a key file, with an explicit Unix mode.
fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;

    file.write_all(bytes)
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);

    let private_path = required_argument(&mut arguments, "private-key-file")?;
    let public_path = required_argument(&mut arguments, "public-key-file")?;

    if arguments.next().is_some() {
        return Err(format!("too many arguments\n{USAGE}").into());
    }

    let identity = PrivateIdentity::generate()?;

    // The encoded private identity erases itself when it goes out of scope,
    // including when creating or writing the file fails.
    write_new_file(Path::new(&private_path), &*identity.to_bytes(), 0o600)
        .map_err(|error| format!("could not create {private_path}: {error}"))?;
    write_new_file(
        Path::new(&public_path),
        &identity.public().to_bytes(),
        0o644,
    )
    .map_err(|error| format!("could not create {public_path}: {error}"))?;

    println!("Created private identity file {private_path} with mode 0600");
    println!("Created public identity file {public_path}");
    println!("Identity ID: {}", identity.public().id());

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
