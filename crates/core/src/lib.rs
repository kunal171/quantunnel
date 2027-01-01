//! Shared identity identifiers and protocol v2 field sizes.
#![no_std]
#![warn(missing_docs)]
use core::fmt;

/// Length of the identifier derived from a public identity.
pub const IDENTITY_ID_LENGTH: usize = 32;

/// Short, public name for an identity: the hash of its public keys.
///
/// Peers compare identifiers to check they hold the same public key.
/// It is stable across sessions, so logging it can link connections.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityId([u8; IDENTITY_ID_LENGTH]);

impl IdentityId {
    /// Wraps an ID received from a peer.
    pub const fn from_bytes(bytes: [u8; IDENTITY_ID_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Borrows the ID for the wire or the handshake transcript.
    pub const fn as_bytes(&self) -> &[u8; IDENTITY_ID_LENGTH] {
        &self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }

        Ok(())
    }
}

impl fmt::Debug for IdentityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "IdentityId({self})")
    }
}

/// Serialized length of an X25519 public key or secret scalar.
pub const X25519_KEY_LENGTH: usize = 32;
/// Serialized length of an ML-KEM-768 encapsulation (public) key.
pub const MLKEM_ENCAPSULATION_KEY_LENGTH: usize = 1184;
/// Serialized length of an ML-KEM-768 ciphertext.
pub const MLKEM_CIPHERTEXT_LENGTH: usize = 1088;
/// Extra bytes appended by ChaCha20-Poly1305 to authenticate a ciphertext.
pub const AUTHENTICATION_TAG_LENGTH: usize = 16;
