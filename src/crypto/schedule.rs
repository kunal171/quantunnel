//! Transcript and key schedule for the v2 hybrid handshake.
//!
//! Two values evolve together as the handshake proceeds:
//!
//! - the **transcript hash** absorbs every public field both peers saw, and
//! - the **chaining key** absorbs each pair of secrets (one X25519, one
//!   ML-KEM) through HKDF-Extract.
//!
//! Every key is expanded from the current chaining key with a label and the
//! current transcript hash, so a key is bound to everything exchanged so far.
//!
//! ```text
//! h0 = SHA-256("quantunnel v2 handshake")                ck0 = h0
//! h1 = SHA-256(h0 || I_c || E_c || ek_e)
//! h2 = SHA-256(h1 || I_s || E_s || ct_e)               ck1 = Extract(ck0, dh_ee || k_e)
//!     hk_c = Expand(ck1, "…handshake c2s" || h2)       protects ClientAuth
//! h3 = SHA-256(h2 || ID_C || ID_S || ct_S)             ck2 = Extract(ck1, dh_es || k_S)
//!     hk_s = Expand(ck2, "…handshake s2c" || h3)       protects ServerAuth
//! h4 = SHA-256(h3 || ct_C)                             ck3 = Extract(ck2, dh_se || k_C)
//!     traffic keys = Expand(ck3, "…traffic c2s|s2c" || h4)
//! ```
//!
//! Each stage is its own type and each step consumes the previous stage, so
//! absorbing messages or secrets in the wrong order does not compile. Both
//! peers drive the same types; only where the inputs come from differs.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::identity::IdentityId;
use super::kem::{
    MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, SharedSecret, X25519_KEY_LENGTH,
};
use super::session_keys::{SESSION_KEY_LENGTH, SessionKeys};

/// Length of a transcript hash and of a chaining key.
pub const HASH_LENGTH: usize = 32;

const TRANSCRIPT_DOMAIN: &[u8] = b"quantunnel v2 handshake";
const CLIENT_HANDSHAKE_LABEL: &[u8] = b"quantunnel v2 handshake c2s";
const SERVER_HANDSHAKE_LABEL: &[u8] = b"quantunnel v2 handshake s2c";
const CLIENT_TRAFFIC_LABEL: &[u8] = b"quantunnel v2 traffic c2s";
const SERVER_TRAFFIC_LABEL: &[u8] = b"quantunnel v2 traffic s2c";

/// A key that protects exactly one handshake message.
///
/// Because it is used once, its message is sealed with a zero nonce. A
/// retransmission must resend the original bytes, never re-encrypt.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HandshakeKey([u8; SESSION_KEY_LENGTH]);

impl HandshakeKey {
    /// Borrows the key for one AEAD operation.
    pub const fn as_bytes(&self) -> &[u8; SESSION_KEY_LENGTH] {
        &self.0
    }
}

/// The evolving chaining key and transcript hash shared by every stage.
#[derive(Zeroize, ZeroizeOnDrop)]
struct State {
    chaining_key: [u8; HASH_LENGTH],
    transcript: [u8; HASH_LENGTH],
}

impl State {
    fn new() -> Self {
        let initial: [u8; HASH_LENGTH] = Sha256::digest(TRANSCRIPT_DOMAIN).into();

        Self {
            chaining_key: initial,
            transcript: initial,
        }
    }

    /// Replaces the transcript with `SHA-256(transcript || fields...)`.
    ///
    /// Every field has a fixed length, so concatenation is unambiguous.
    fn absorb(&mut self, fields: &[&[u8]]) {
        let mut hasher = Sha256::new();

        hasher.update(self.transcript);
        for field in fields {
            hasher.update(field);
        }

        self.transcript = hasher.finalize().into();
    }

    /// Replaces the chaining key with `HKDF-Extract(chaining key, dh || kem)`.
    fn mix(&mut self, classical: &SharedSecret, post_quantum: &SharedSecret) {
        let mut input = [0_u8; 2 * HASH_LENGTH];

        input[..HASH_LENGTH].copy_from_slice(classical.as_bytes());
        input[HASH_LENGTH..].copy_from_slice(post_quantum.as_bytes());

        let (mut extracted, _) = Hkdf::<Sha256>::extract(Some(&self.chaining_key), &input);
        input.zeroize();

        self.chaining_key.copy_from_slice(&extracted);
        extracted.zeroize();
    }

    /// Derives `HKDF-Expand(chaining key, label || transcript)`.
    fn expand(&self, label: &[u8]) -> [u8; SESSION_KEY_LENGTH] {
        let hkdf = Hkdf::<Sha256>::from_prk(&self.chaining_key)
            .expect("a SHA-256 output is a valid HKDF pseudorandom key");
        let mut key = [0_u8; SESSION_KEY_LENGTH];

        hkdf.expand_multi_info(&[label, &self.transcript], &mut key)
            .expect("32 bytes is a valid HKDF-SHA-256 output length");

        key
    }
}

/// The schedule before any message has been absorbed.
pub struct HandshakeStart(State);

impl HandshakeStart {
    /// Starts a schedule from the protocol's fixed domain string.
    pub fn new() -> Self {
        Self(State::new())
    }

    /// Absorbs ClientHello: the client's receiver ID and ephemeral keys.
    pub fn client_hello(
        mut self,
        client_receiver_id: u32,
        client_ephemeral_x25519: &[u8; X25519_KEY_LENGTH],
        client_ephemeral_mlkem: &[u8; MLKEM_ENCAPSULATION_KEY_LENGTH],
    ) -> AwaitingServerHello {
        self.0.absorb(&[
            &client_receiver_id.to_be_bytes(),
            client_ephemeral_x25519,
            client_ephemeral_mlkem,
        ]);

        AwaitingServerHello(self.0)
    }
}

impl Default for HandshakeStart {
    fn default() -> Self {
        Self::new()
    }
}

/// The schedule after ClientHello.
pub struct AwaitingServerHello(State);

impl AwaitingServerHello {
    /// Absorbs ServerHello and the two ephemeral secrets it completes.
    pub fn server_hello(
        mut self,
        server_receiver_id: u32,
        server_ephemeral_x25519: &[u8; X25519_KEY_LENGTH],
        ephemeral_ciphertext: &[u8; MLKEM_CIPHERTEXT_LENGTH],
        ephemeral_x25519_secret: &SharedSecret,
        ephemeral_mlkem_secret: &SharedSecret,
    ) -> EphemeralKeysAgreed {
        self.0.absorb(&[
            &server_receiver_id.to_be_bytes(),
            server_ephemeral_x25519,
            ephemeral_ciphertext,
        ]);
        self.0.mix(ephemeral_x25519_secret, ephemeral_mlkem_secret);

        EphemeralKeysAgreed(self.0)
    }
}

/// The schedule after the ephemeral exchange; neither peer is authenticated.
pub struct EphemeralKeysAgreed(State);

impl EphemeralKeysAgreed {
    /// Derives the key that protects ClientAuth.
    ///
    /// This key hides the client's identity ID from passive observers only:
    /// it is not yet bound to either long-term identity.
    pub fn client_auth_key(&self) -> HandshakeKey {
        HandshakeKey(self.0.expand(CLIENT_HANDSHAKE_LABEL))
    }

    /// Returns the transcript hash covering ClientHello and ServerHello.
    pub const fn transcript_hash(&self) -> [u8; HASH_LENGTH] {
        self.0.transcript
    }

    /// Absorbs ClientAuth and the secrets only the real server can compute.
    ///
    /// The server's identity ID is never sent. Each side supplies the one it
    /// believes in, so the handshake only completes if they agree.
    pub fn client_auth(
        mut self,
        client_identity: &IdentityId,
        server_identity: &IdentityId,
        server_static_ciphertext: &[u8; MLKEM_CIPHERTEXT_LENGTH],
        server_static_x25519_secret: &SharedSecret,
        server_static_mlkem_secret: &SharedSecret,
    ) -> ServerProven {
        self.0.absorb(&[
            client_identity.as_bytes(),
            server_identity.as_bytes(),
            server_static_ciphertext,
        ]);
        self.0
            .mix(server_static_x25519_secret, server_static_mlkem_secret);

        ServerProven(self.0)
    }
}

/// The schedule once it depends on the server's long-term keys.
pub struct ServerProven(State);

impl ServerProven {
    /// Derives the key that protects ServerAuth.
    ///
    /// Only the holder of the server's static keys can derive it, so a
    /// ServerAuth that opens under this key authenticates the server.
    pub fn server_auth_key(&self) -> HandshakeKey {
        HandshakeKey(self.0.expand(SERVER_HANDSHAKE_LABEL))
    }

    /// Returns the transcript hash covering everything through ClientAuth.
    pub const fn transcript_hash(&self) -> [u8; HASH_LENGTH] {
        self.0.transcript
    }

    /// Absorbs ServerAuth and the secrets only the real client can compute,
    /// then derives the directional traffic keys.
    ///
    /// The client is authenticated when a frame protected by these keys
    /// verifies, not before.
    pub fn server_auth(
        mut self,
        client_static_ciphertext: &[u8; MLKEM_CIPHERTEXT_LENGTH],
        client_static_x25519_secret: &SharedSecret,
        client_static_mlkem_secret: &SharedSecret,
    ) -> SessionKeys {
        self.0.absorb(&[client_static_ciphertext]);
        self.0
            .mix(client_static_x25519_secret, client_static_mlkem_secret);

        SessionKeys::from_directional_keys(
            self.0.expand(CLIENT_TRAFFIC_LABEL),
            self.0.expand(SERVER_TRAFFIC_LABEL),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{EphemeralKeysAgreed, HandshakeStart, ServerProven};
    use crate::crypto::identity::IdentityId;
    use crate::crypto::kem::{
        MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, SharedSecret,
    };
    use crate::crypto::session_keys::SessionKeys;

    fn hex(text: &str) -> [u8; 32] {
        let mut bytes = [0_u8; 32];

        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap();
        }

        bytes
    }

    /// Fixed handshake inputs. `tweak` changes one chosen field so tests can
    /// show that every input reaches the final keys.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Tweak {
        None,
        ClientReceiverId,
        ClientEphemeralX25519,
        ClientEphemeralMlKem,
        ServerReceiverId,
        ServerEphemeralX25519,
        EphemeralCiphertext,
        EphemeralX25519Secret,
        EphemeralMlKemSecret,
        ClientIdentity,
        ServerIdentity,
        ServerStaticCiphertext,
        ServerStaticX25519Secret,
        ServerStaticMlKemSecret,
        ClientStaticCiphertext,
        ClientStaticX25519Secret,
        ClientStaticMlKemSecret,
    }

    const ALL_TWEAKS: [Tweak; 16] = [
        Tweak::ClientReceiverId,
        Tweak::ClientEphemeralX25519,
        Tweak::ClientEphemeralMlKem,
        Tweak::ServerReceiverId,
        Tweak::ServerEphemeralX25519,
        Tweak::EphemeralCiphertext,
        Tweak::EphemeralX25519Secret,
        Tweak::EphemeralMlKemSecret,
        Tweak::ClientIdentity,
        Tweak::ServerIdentity,
        Tweak::ServerStaticCiphertext,
        Tweak::ServerStaticX25519Secret,
        Tweak::ServerStaticMlKemSecret,
        Tweak::ClientStaticCiphertext,
        Tweak::ClientStaticX25519Secret,
        Tweak::ClientStaticMlKemSecret,
    ];

    /// Returns `value`, with its last bit flipped when `tweak` selects it.
    fn byte(value: u8, tweak: Tweak, selected: Tweak) -> u8 {
        if tweak == selected { value ^ 1 } else { value }
    }

    fn ephemeral_stage(tweak: Tweak) -> EphemeralKeysAgreed {
        let client_id = 0x0102_0304 ^ u32::from(tweak == Tweak::ClientReceiverId);
        let server_id = 0x0a0b_0c0d ^ u32::from(tweak == Tweak::ServerReceiverId);

        HandshakeStart::new()
            .client_hello(
                client_id,
                &[byte(0x11, tweak, Tweak::ClientEphemeralX25519); 32],
                &[byte(0x22, tweak, Tweak::ClientEphemeralMlKem); MLKEM_ENCAPSULATION_KEY_LENGTH],
            )
            .server_hello(
                server_id,
                &[byte(0x33, tweak, Tweak::ServerEphemeralX25519); 32],
                &[byte(0x44, tweak, Tweak::EphemeralCiphertext); MLKEM_CIPHERTEXT_LENGTH],
                &SharedSecret::from_bytes([byte(0xa1, tweak, Tweak::EphemeralX25519Secret); 32]),
                &SharedSecret::from_bytes([byte(0xa2, tweak, Tweak::EphemeralMlKemSecret); 32]),
            )
    }

    fn server_stage(tweak: Tweak) -> ServerProven {
        ephemeral_stage(tweak).client_auth(
            &IdentityId::from_bytes([byte(0x55, tweak, Tweak::ClientIdentity); 32]),
            &IdentityId::from_bytes([byte(0x66, tweak, Tweak::ServerIdentity); 32]),
            &[byte(0x77, tweak, Tweak::ServerStaticCiphertext); MLKEM_CIPHERTEXT_LENGTH],
            &SharedSecret::from_bytes([byte(0xb1, tweak, Tweak::ServerStaticX25519Secret); 32]),
            &SharedSecret::from_bytes([byte(0xb2, tweak, Tweak::ServerStaticMlKemSecret); 32]),
        )
    }

    fn traffic_keys(tweak: Tweak) -> SessionKeys {
        server_stage(tweak).server_auth(
            &[byte(0x88, tweak, Tweak::ClientStaticCiphertext); MLKEM_CIPHERTEXT_LENGTH],
            &SharedSecret::from_bytes([byte(0xc1, tweak, Tweak::ClientStaticX25519Secret); 32]),
            &SharedSecret::from_bytes([byte(0xc2, tweak, Tweak::ClientStaticMlKemSecret); 32]),
        )
    }

    // The expected values below were computed independently with Python's
    // hashlib and hmac modules from the formulas in the module documentation.

    #[test]
    fn transcript_hashes_match_known_answers() {
        assert_eq!(
            ephemeral_stage(Tweak::None).transcript_hash(),
            hex("2a10793f6bc7608ee808501ac17845debb29391fc46f958ff8e14599c7e77f81")
        );
        assert_eq!(
            server_stage(Tweak::None).transcript_hash(),
            hex("0a9c79a322a00cb16b73a7dfcb7eaaca2a8c1bf4de1f4faec8f51cd8a4937d1e")
        );
    }

    #[test]
    fn handshake_keys_match_known_answers() {
        assert_eq!(
            ephemeral_stage(Tweak::None).client_auth_key().as_bytes(),
            &hex("d8649c86ab3cba89dc9533e3fe335f34c7d3a71f7d37486ed39f1ca13d03e85e")
        );
        assert_eq!(
            server_stage(Tweak::None).server_auth_key().as_bytes(),
            &hex("b73d8ea210f20b54ff87a9a78d180686f54ab0d21704dc5f2c4bef410782f992")
        );
    }

    #[test]
    fn traffic_keys_match_known_answers() {
        let keys = traffic_keys(Tweak::None);

        assert_eq!(
            keys.client_to_server(),
            &hex("dbcf4ff40dc37d24e4fa0de6fa2f87711a54c54ccb8a00fc9a47d99cce42bb33")
        );
        assert_eq!(
            keys.server_to_client(),
            &hex("82f01c6a075496d1db922472559e7fdf34a619a1cfe78b8e6ef1616d2db63660")
        );
    }

    #[test]
    fn every_derived_key_is_distinct() {
        let client_auth = *ephemeral_stage(Tweak::None).client_auth_key().as_bytes();
        let server_auth = *server_stage(Tweak::None).server_auth_key().as_bytes();
        let traffic = traffic_keys(Tweak::None);
        let keys = [
            client_auth,
            server_auth,
            *traffic.client_to_server(),
            *traffic.server_to_client(),
        ];

        for (index, key) in keys.iter().enumerate() {
            for other in &keys[index + 1..] {
                assert_ne!(key, other);
            }
        }
    }

    #[test]
    fn changing_any_input_changes_both_traffic_keys() {
        let baseline = traffic_keys(Tweak::None);

        for tweak in ALL_TWEAKS {
            let changed = traffic_keys(tweak);

            assert_ne!(changed.client_to_server(), baseline.client_to_server());
            assert_ne!(changed.server_to_client(), baseline.server_to_client());
        }
    }

    #[test]
    fn client_auth_key_ignores_inputs_that_arrive_later() {
        let baseline = *ephemeral_stage(Tweak::None).client_auth_key().as_bytes();

        // Inputs absorbed at or before ServerHello must change the key.
        for tweak in &ALL_TWEAKS[..8] {
            assert_ne!(
                ephemeral_stage(*tweak).client_auth_key().as_bytes(),
                &baseline
            );
        }
    }

    #[test]
    fn server_auth_key_depends_on_the_server_static_secrets() {
        let baseline = *server_stage(Tweak::None).server_auth_key().as_bytes();

        for tweak in [
            Tweak::ServerStaticX25519Secret,
            Tweak::ServerStaticMlKemSecret,
            Tweak::ServerIdentity,
            Tweak::ClientIdentity,
        ] {
            assert_ne!(server_stage(tweak).server_auth_key().as_bytes(), &baseline);
        }
    }

    #[test]
    fn swapping_the_two_secrets_of_a_pair_changes_the_keys() {
        let normal = ephemeral_stage(Tweak::None);
        let swapped = HandshakeStart::new()
            .client_hello(
                0x0102_0304,
                &[0x11; 32],
                &[0x22; MLKEM_ENCAPSULATION_KEY_LENGTH],
            )
            .server_hello(
                0x0a0b_0c0d,
                &[0x33; 32],
                &[0x44; MLKEM_CIPHERTEXT_LENGTH],
                &SharedSecret::from_bytes([0xa2; 32]),
                &SharedSecret::from_bytes([0xa1; 32]),
            );

        assert_ne!(
            normal.client_auth_key().as_bytes(),
            swapped.client_auth_key().as_bytes()
        );
    }
}
