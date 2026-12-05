//! Key-agreement primitives for the v2 hybrid handshake.
//!
//! Every v2 secret combines a classical X25519 exchange with a post-quantum
//! ML-KEM-768 encapsulation, so the result stays secret if either primitive
//! holds. This module wraps both behind fixed-size byte arrays and makes
//! every secret zeroize on drop. It contains no protocol logic: combining
//! the secrets is the job of the key schedule.

use std::{error::Error, fmt};

use ml_kem::{
    Decapsulate, Encapsulate, KeyExport,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Serialized length of an X25519 public key or secret scalar.
pub const X25519_KEY_LENGTH: usize = 32;
/// Serialized length of an ML-KEM-768 encapsulation (public) key.
pub const MLKEM_ENCAPSULATION_KEY_LENGTH: usize = 1184;
/// Serialized length of an ML-KEM-768 ciphertext.
pub const MLKEM_CIPHERTEXT_LENGTH: usize = 1088;
/// Length of the seed from which an ML-KEM-768 decapsulation key is rebuilt.
pub const MLKEM_SEED_LENGTH: usize = 64;
/// Length of the secret produced by either primitive.
pub const SHARED_SECRET_LENGTH: usize = 32;

/// Failure while turning peer-controlled bytes into key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// The X25519 peer key produced the all-zero shared secret.
    NonContributoryPublicKey,
    /// The bytes are not a valid ML-KEM-768 encapsulation key.
    InvalidEncapsulationKey,
}

impl fmt::Display for KemError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonContributoryPublicKey => {
                formatter.write_str("X25519 peer key produced an invalid shared secret")
            }
            Self::InvalidEncapsulationKey => {
                formatter.write_str("invalid ML-KEM-768 encapsulation key")
            }
        }
    }
}

impl Error for KemError {}

/// A 32-byte secret produced by X25519 or ML-KEM.
///
/// `Debug` and `Clone` are intentionally omitted, and the bytes are erased
/// when the value is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; SHARED_SECRET_LENGTH]);

impl SharedSecret {
    /// Wraps secret bytes, for example a fixed test vector.
    pub const fn from_bytes(bytes: [u8; SHARED_SECRET_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Borrows the secret for key derivation.
    pub const fn as_bytes(&self) -> &[u8; SHARED_SECRET_LENGTH] {
        &self.0
    }
}

/// An X25519 secret that may take part in more than one exchange.
///
/// The v2 handshake uses each ephemeral secret twice (once with the peer's
/// ephemeral key and once with its static key), so a single-use type would
/// not fit. The scalar is erased on drop.
pub struct X25519Secret(StaticSecret);

impl X25519Secret {
    /// Generates a secret from operating-system randomness.
    pub fn generate() -> Self {
        Self(StaticSecret::random())
    }

    /// Rebuilds a stored secret and erases the caller's copy.
    pub fn from_bytes(bytes: &mut [u8; X25519_KEY_LENGTH]) -> Self {
        let secret = StaticSecret::from(*bytes);
        bytes.zeroize();

        Self(secret)
    }

    /// Copies the scalar for storage. The wrapper erases it on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; X25519_KEY_LENGTH]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// Returns the public key that may be sent to or pinned by a peer.
    pub fn public_key(&self) -> [u8; X25519_KEY_LENGTH] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Combines this secret with a peer public key.
    ///
    /// A peer key that forces the all-zero output contributes nothing to the
    /// result and is rejected.
    pub fn diffie_hellman(
        &self,
        peer_public_key: &[u8; X25519_KEY_LENGTH],
    ) -> Result<SharedSecret, KemError> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*peer_public_key));

        if !shared.was_contributory() {
            return Err(KemError::NonContributoryPublicKey);
        }

        Ok(SharedSecret(shared.to_bytes()))
    }
}

/// A validated ML-KEM-768 encapsulation (public) key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKemPublicKey(EncapsulationKey);

impl MlKemPublicKey {
    /// Validates peer-supplied bytes as an encapsulation key.
    ///
    /// FIPS 203 requires this check before the key is used.
    pub fn from_bytes(bytes: &[u8; MLKEM_ENCAPSULATION_KEY_LENGTH]) -> Result<Self, KemError> {
        EncapsulationKey::new(&(*bytes).into())
            .map(Self)
            .map_err(|_| KemError::InvalidEncapsulationKey)
    }

    /// Serializes the key for the wire or a public key file.
    pub fn to_bytes(&self) -> [u8; MLKEM_ENCAPSULATION_KEY_LENGTH] {
        self.0.to_bytes().into()
    }

    /// Creates a fresh secret and the ciphertext only the key's owner can open.
    pub fn encapsulate(&self) -> ([u8; MLKEM_CIPHERTEXT_LENGTH], SharedSecret) {
        let (ciphertext, mut shared) = self.0.encapsulate();
        let secret = SharedSecret(shared.into());
        shared.zeroize();

        (ciphertext.into(), secret)
    }
}

impl fmt::Debug for MlKemPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKemPublicKey(..)")
    }
}

/// An ML-KEM-768 decapsulation (private) key, erased on drop.
pub struct MlKemSecretKey(DecapsulationKey);

impl MlKemSecretKey {
    /// Generates a key pair from operating-system randomness.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut seed = [0_u8; MLKEM_SEED_LENGTH];
        getrandom::fill(&mut seed)?;

        Ok(Self::from_seed(&mut seed))
    }

    /// Rebuilds a key pair from its seed and erases the caller's copy.
    ///
    /// The seed is the preferred private-key encoding: it is 64 bytes for
    /// every parameter set and cannot describe an inconsistent key.
    pub fn from_seed(seed: &mut [u8; MLKEM_SEED_LENGTH]) -> Self {
        let key = DecapsulationKey::from_seed((*seed).into());
        seed.zeroize();

        Self(key)
    }

    /// Copies the seed for storage. The wrapper erases it on drop.
    pub fn to_seed(&self) -> Zeroizing<[u8; MLKEM_SEED_LENGTH]> {
        let mut seed = self.0.to_bytes();
        let bytes = Zeroizing::new(seed.into());
        seed.zeroize();

        bytes
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> MlKemPublicKey {
        MlKemPublicKey(self.0.encapsulation_key().clone())
    }

    /// Recovers the secret inside a ciphertext.
    ///
    /// ML-KEM never reports failure here. A ciphertext that was not made for
    /// this key yields an unrelated pseudorandom secret, so the mismatch only
    /// shows up when a later authenticated message fails to verify.
    pub fn decapsulate(&self, ciphertext: &[u8; MLKEM_CIPHERTEXT_LENGTH]) -> SharedSecret {
        let ciphertext: Ciphertext = (*ciphertext).into();
        let mut shared = self.0.decapsulate(&ciphertext);
        let secret = SharedSecret(shared.into());
        shared.zeroize();

        secret
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KemError, MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, MLKEM_SEED_LENGTH,
        MlKemPublicKey, MlKemSecretKey, X25519_KEY_LENGTH, X25519Secret,
    };

    #[test]
    fn x25519_peers_agree_on_a_shared_secret() {
        let alice = X25519Secret::generate();
        let bob = X25519Secret::generate();

        let alice_shared = alice.diffie_hellman(&bob.public_key()).unwrap();
        let bob_shared = bob.diffie_hellman(&alice.public_key()).unwrap();

        assert_eq!(alice_shared.as_bytes(), bob_shared.as_bytes());
    }

    #[test]
    fn x25519_secret_can_be_used_for_two_exchanges() {
        let ephemeral = X25519Secret::generate();
        let first_peer = X25519Secret::generate();
        let second_peer = X25519Secret::generate();

        let first = ephemeral.diffie_hellman(&first_peer.public_key()).unwrap();
        let second = ephemeral.diffie_hellman(&second_peer.public_key()).unwrap();

        assert_ne!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn x25519_rejects_a_non_contributory_public_key() {
        let secret = X25519Secret::generate();

        let result = secret.diffie_hellman(&[0_u8; X25519_KEY_LENGTH]);

        assert!(matches!(result, Err(KemError::NonContributoryPublicKey)));
    }

    #[test]
    fn x25519_secret_round_trips_and_erases_the_input() {
        let original = X25519Secret::generate();
        let mut stored = *original.to_bytes();

        let restored = X25519Secret::from_bytes(&mut stored);

        assert_eq!(stored, [0_u8; X25519_KEY_LENGTH]);
        assert_eq!(restored.public_key(), original.public_key());
    }

    #[test]
    fn mlkem_owner_recovers_the_encapsulated_secret() {
        let secret_key = MlKemSecretKey::generate().unwrap();

        let (ciphertext, sent) = secret_key.public_key().encapsulate();
        let received = secret_key.decapsulate(&ciphertext);

        assert_eq!(sent.as_bytes(), received.as_bytes());
    }

    #[test]
    fn mlkem_encapsulation_is_randomized() {
        let public_key = MlKemSecretKey::generate().unwrap().public_key();

        let (first_ciphertext, first) = public_key.encapsulate();
        let (second_ciphertext, second) = public_key.encapsulate();

        assert_ne!(first_ciphertext, second_ciphertext);
        assert_ne!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn mlkem_wrong_key_yields_a_different_secret() {
        let intended = MlKemSecretKey::generate().unwrap();
        let other = MlKemSecretKey::generate().unwrap();

        let (ciphertext, sent) = intended.public_key().encapsulate();
        let received = other.decapsulate(&ciphertext);

        assert_ne!(sent.as_bytes(), received.as_bytes());
    }

    #[test]
    fn mlkem_modified_ciphertext_yields_a_different_secret() {
        let secret_key = MlKemSecretKey::generate().unwrap();
        let (mut ciphertext, sent) = secret_key.public_key().encapsulate();

        ciphertext[MLKEM_CIPHERTEXT_LENGTH - 1] ^= 1;

        assert_ne!(
            sent.as_bytes(),
            secret_key.decapsulate(&ciphertext).as_bytes()
        );
    }

    #[test]
    fn mlkem_public_key_round_trips() {
        let public_key = MlKemSecretKey::generate().unwrap().public_key();
        let bytes = public_key.to_bytes();

        assert_eq!(bytes.len(), MLKEM_ENCAPSULATION_KEY_LENGTH);
        assert_eq!(MlKemPublicKey::from_bytes(&bytes).unwrap(), public_key);
    }

    #[test]
    fn mlkem_rejects_an_invalid_encapsulation_key() {
        // Every coefficient is encoded as 0xfff, which is above the modulus.
        let bytes = [0xff_u8; MLKEM_ENCAPSULATION_KEY_LENGTH];

        assert_eq!(
            MlKemPublicKey::from_bytes(&bytes),
            Err(KemError::InvalidEncapsulationKey)
        );
    }

    #[test]
    fn mlkem_seed_rebuilds_the_same_key_pair_and_erases_the_input() {
        let original = MlKemSecretKey::generate().unwrap();
        let mut seed = *original.to_seed();

        let restored = MlKemSecretKey::from_seed(&mut seed);

        assert_eq!(seed, [0_u8; MLKEM_SEED_LENGTH]);
        assert_eq!(restored.public_key(), original.public_key());

        let (ciphertext, sent) = original.public_key().encapsulate();
        assert_eq!(
            sent.as_bytes(),
            restored.decapsulate(&ciphertext).as_bytes()
        );
    }

    #[test]
    fn mlkem_key_generation_is_deterministic_in_the_seed() {
        let first = MlKemSecretKey::from_seed(&mut [7_u8; MLKEM_SEED_LENGTH]);
        let second = MlKemSecretKey::from_seed(&mut [7_u8; MLKEM_SEED_LENGTH]);
        let different = MlKemSecretKey::from_seed(&mut [8_u8; MLKEM_SEED_LENGTH]);

        assert_eq!(first.public_key(), second.public_key());
        assert_ne!(first.public_key(), different.public_key());
    }
}
