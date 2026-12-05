//! Long-term hybrid identities for the v2 handshake.
//!
//! A v2 identity is an X25519 key pair plus an ML-KEM-768 key pair. A peer
//! proves who it is by deriving secrets that only the holder of both private
//! keys can compute; nothing is signed. Impersonating a peer therefore means
//! breaking X25519 *and* ML-KEM.
//!
//! ```text
//! private identity (96 bytes):   X25519 secret (32) || ML-KEM-768 seed (64)
//! public identity (1216 bytes):  X25519 public (32) || ML-KEM-768 encapsulation key (1184)
//! identity ID (32 bytes):        SHA-256("rust_vpn v2 identity" || public identity)
//! ```
//!
//! The v1 Ed25519 identities in [`super::identity`] remain until the tunnel
//! switches to the v2 handshake.

use std::{error::Error, fmt};

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::kem::{
    KemError, MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, MLKEM_SEED_LENGTH,
    MlKemPublicKey, MlKemSecretKey, SharedSecret, X25519_KEY_LENGTH, X25519Secret,
};

/// Serialized length of a public identity.
pub const PUBLIC_IDENTITY_LENGTH: usize = X25519_KEY_LENGTH + MLKEM_ENCAPSULATION_KEY_LENGTH;
/// Serialized length of a private identity.
pub const PRIVATE_IDENTITY_LENGTH: usize = X25519_KEY_LENGTH + MLKEM_SEED_LENGTH;
/// Length of the identifier derived from a public identity.
pub const IDENTITY_ID_LENGTH: usize = 32;

/// Separates identity IDs from every other SHA-256 use in the protocol.
const IDENTITY_ID_DOMAIN: &[u8] = b"rust_vpn v2 identity";

/// Failure while decoding a public identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemIdentityError {
    /// The ML-KEM half of the public identity failed validation.
    InvalidPublicKey(KemError),
}

impl fmt::Display for KemIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey(error) => write!(formatter, "invalid public identity: {error}"),
        }
    }
}

impl Error for KemIdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPublicKey(error) => Some(error),
        }
    }
}

/// Short, public name for an identity: the hash of its public keys.
///
/// It is safe to log, is what a client sends to say who it is, and is what
/// two people compare to check they hold the same key.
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

/// The public half of an identity, pinned in a peer's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    x25519: [u8; X25519_KEY_LENGTH],
    mlkem: MlKemPublicKey,
    id: IdentityId,
}

impl PublicIdentity {
    fn new(x25519: [u8; X25519_KEY_LENGTH], mlkem: MlKemPublicKey) -> Self {
        let mut hasher = Sha256::new();

        hasher.update(IDENTITY_ID_DOMAIN);
        hasher.update(x25519);
        hasher.update(mlkem.to_bytes());

        Self {
            x25519,
            mlkem,
            id: IdentityId(hasher.finalize().into()),
        }
    }

    /// Decodes and validates the contents of a public identity file.
    pub fn from_bytes(bytes: &[u8; PUBLIC_IDENTITY_LENGTH]) -> Result<Self, KemIdentityError> {
        let (x25519, mlkem) = bytes.split_at(X25519_KEY_LENGTH);

        let x25519 = x25519
            .try_into()
            .expect("split leaves exactly one X25519 key");
        let mlkem = mlkem
            .try_into()
            .expect("split leaves exactly one ML-KEM encapsulation key");
        let mlkem =
            MlKemPublicKey::from_bytes(mlkem).map_err(KemIdentityError::InvalidPublicKey)?;

        Ok(Self::new(x25519, mlkem))
    }

    /// Encodes the identity for a public identity file.
    pub fn to_bytes(&self) -> [u8; PUBLIC_IDENTITY_LENGTH] {
        let mut bytes = [0_u8; PUBLIC_IDENTITY_LENGTH];

        bytes[..X25519_KEY_LENGTH].copy_from_slice(&self.x25519);
        bytes[X25519_KEY_LENGTH..].copy_from_slice(&self.mlkem.to_bytes());

        bytes
    }

    /// Returns the identifier derived from both public keys.
    pub const fn id(&self) -> IdentityId {
        self.id
    }

    /// Returns the X25519 public key used for classical authentication.
    pub const fn x25519_public_key(&self) -> &[u8; X25519_KEY_LENGTH] {
        &self.x25519
    }

    /// Creates a secret and a ciphertext that only this identity can open.
    pub fn encapsulate(&self) -> ([u8; MLKEM_CIPHERTEXT_LENGTH], SharedSecret) {
        self.mlkem.encapsulate()
    }
}

/// A peer's long-term private keys.
///
/// `Debug` and `Clone` are intentionally omitted. Both private keys are
/// erased when the value is dropped.
pub struct PrivateIdentity {
    x25519: X25519Secret,
    mlkem: MlKemSecretKey,
    public: PublicIdentity,
}

impl PrivateIdentity {
    fn new(x25519: X25519Secret, mlkem: MlKemSecretKey) -> Self {
        let public = PublicIdentity::new(x25519.public_key(), mlkem.public_key());

        Self {
            x25519,
            mlkem,
            public,
        }
    }

    /// Generates an identity during peer provisioning.
    pub fn generate() -> Result<Self, getrandom::Error> {
        Ok(Self::new(
            X25519Secret::generate(),
            MlKemSecretKey::generate()?,
        ))
    }

    /// Rebuilds an identity from a private identity file and erases the
    /// caller's copy of its contents.
    ///
    /// Every 96-byte value is a valid private identity, so this cannot fail.
    pub fn from_bytes(bytes: &mut [u8; PRIVATE_IDENTITY_LENGTH]) -> Self {
        let (x25519, mlkem) = bytes.split_at_mut(X25519_KEY_LENGTH);

        let x25519: &mut [u8; X25519_KEY_LENGTH] = x25519
            .try_into()
            .expect("split leaves exactly one X25519 secret");
        let mlkem: &mut [u8; MLKEM_SEED_LENGTH] = mlkem
            .try_into()
            .expect("split leaves exactly one ML-KEM seed");

        let identity = Self::new(
            X25519Secret::from_bytes(x25519),
            MlKemSecretKey::from_seed(mlkem),
        );
        bytes.zeroize();

        identity
    }

    /// Encodes the private keys for storage. The wrapper erases them on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_IDENTITY_LENGTH]> {
        let mut bytes = Zeroizing::new([0_u8; PRIVATE_IDENTITY_LENGTH]);

        bytes[..X25519_KEY_LENGTH].copy_from_slice(&*self.x25519.to_bytes());
        bytes[X25519_KEY_LENGTH..].copy_from_slice(&*self.mlkem.to_seed());

        bytes
    }

    /// Returns the public identity that peers pin.
    pub const fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// Combines the static X25519 key with a peer's ephemeral public key.
    pub fn diffie_hellman(
        &self,
        peer_public_key: &[u8; X25519_KEY_LENGTH],
    ) -> Result<SharedSecret, KemError> {
        self.x25519.diffie_hellman(peer_public_key)
    }

    /// Opens a ciphertext that a peer encapsulated to this identity.
    pub fn decapsulate(&self, ciphertext: &[u8; MLKEM_CIPHERTEXT_LENGTH]) -> SharedSecret {
        self.mlkem.decapsulate(ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IdentityId, KemIdentityError, PRIVATE_IDENTITY_LENGTH, PUBLIC_IDENTITY_LENGTH,
        PrivateIdentity, PublicIdentity,
    };
    use crate::crypto::kem::{KemError, X25519_KEY_LENGTH, X25519Secret};

    #[test]
    fn serialized_lengths_match_the_design() {
        assert_eq!(PUBLIC_IDENTITY_LENGTH, 1216);
        assert_eq!(PRIVATE_IDENTITY_LENGTH, 96);
    }

    #[test]
    fn private_identity_round_trips_and_erases_the_input() {
        let original = PrivateIdentity::generate().unwrap();
        let mut stored = *original.to_bytes();

        let restored = PrivateIdentity::from_bytes(&mut stored);

        assert_eq!(stored, [0_u8; PRIVATE_IDENTITY_LENGTH]);
        assert_eq!(restored.public(), original.public());
        assert_eq!(restored.public().id(), original.public().id());
    }

    #[test]
    fn public_identity_round_trips() {
        let identity = PrivateIdentity::generate().unwrap();
        let bytes = identity.public().to_bytes();

        let decoded = PublicIdentity::from_bytes(&bytes).unwrap();

        assert_eq!(&decoded, identity.public());
        assert_eq!(decoded.id(), identity.public().id());
    }

    #[test]
    fn rejects_a_public_identity_with_an_invalid_mlkem_key() {
        let bytes = [0xff_u8; PUBLIC_IDENTITY_LENGTH];

        assert_eq!(
            PublicIdentity::from_bytes(&bytes),
            Err(KemIdentityError::InvalidPublicKey(
                KemError::InvalidEncapsulationKey
            ))
        );
    }

    #[test]
    fn different_identities_have_different_ids() {
        let first = PrivateIdentity::generate().unwrap();
        let second = PrivateIdentity::generate().unwrap();

        assert_ne!(first.public().id(), second.public().id());
    }

    #[test]
    fn id_depends_on_both_public_keys() {
        let identity = PrivateIdentity::generate().unwrap();
        let mut bytes = identity.public().to_bytes();

        // Change only the X25519 half; the ML-KEM half stays valid.
        bytes[0] ^= 1;
        let changed = PublicIdentity::from_bytes(&bytes).unwrap();

        assert_ne!(changed.id(), identity.public().id());
    }

    #[test]
    fn id_is_stable_for_fixed_private_keys() {
        let first = PrivateIdentity::from_bytes(&mut [0x42; PRIVATE_IDENTITY_LENGTH]);
        let second = PrivateIdentity::from_bytes(&mut [0x42; PRIVATE_IDENTITY_LENGTH]);

        assert_eq!(first.public().id(), second.public().id());
    }

    #[test]
    fn id_displays_as_lowercase_hex() {
        let mut bytes = [0_u8; 32];
        bytes[0] = 0xab;
        bytes[31] = 0x01;

        let text = IdentityId::from_bytes(bytes).to_string();

        assert_eq!(text.len(), 64);
        assert!(text.starts_with("ab00"));
        assert!(text.ends_with("0001"));
    }

    #[test]
    fn owner_opens_a_secret_encapsulated_to_its_public_identity() {
        let identity = PrivateIdentity::generate().unwrap();

        let (ciphertext, sent) = identity.public().encapsulate();

        assert_eq!(
            sent.as_bytes(),
            identity.decapsulate(&ciphertext).as_bytes()
        );
    }

    #[test]
    fn static_and_ephemeral_x25519_keys_agree() {
        let identity = PrivateIdentity::generate().unwrap();
        let ephemeral = X25519Secret::generate();

        let from_static = identity.diffie_hellman(&ephemeral.public_key()).unwrap();
        let from_ephemeral = ephemeral
            .diffie_hellman(identity.public().x25519_public_key())
            .unwrap();

        assert_eq!(from_static.as_bytes(), from_ephemeral.as_bytes());
    }

    #[test]
    fn static_exchange_rejects_a_non_contributory_key() {
        let identity = PrivateIdentity::generate().unwrap();

        assert!(matches!(
            identity.diffie_hellman(&[0_u8; X25519_KEY_LENGTH]),
            Err(KemError::NonContributoryPublicKey)
        ));
    }
}
