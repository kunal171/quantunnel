//! Reads raw fixed-size key files.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Reads an exact-size raw key without first placing secret bytes in a heap vector.
///
/// A file that is shorter or longer than `LENGTH` bytes is rejected, so a
/// truncated or concatenated key can never be used silently.
pub fn read_fixed_key<const LENGTH: usize>(path: &Path, name: &str) -> io::Result<[u8; LENGTH]> {
    let mut file = File::open(path)?;
    let mut key = [0_u8; LENGTH];

    file.read_exact(&mut key).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} must contain exactly {LENGTH} bytes: {error}"),
        )
    })?;

    let mut extra = [0_u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} must contain exactly {LENGTH} bytes"),
        ));
    }

    Ok(key)
}
