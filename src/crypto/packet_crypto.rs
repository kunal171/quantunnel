//! Authenticated encryption for one datagram payload.
//!
//! The datagram header stays visible so a receiver can route a packet, but it
//! is supplied as associated data and therefore cannot be modified without
//! authentication failing. Only the payload is encrypted.
//!
//! Each key requires a unique nonce for every packet. This module derives
//! that nonce from the packet counter; callers guarantee a counter is never
//! reused under the same key.

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};

/// Nonce size required by ChaCha20-Poly1305.
pub const NONCE_LENGTH: usize = 12;
/// Extra bytes appended by ChaCha20-Poly1305 to authenticate a ciphertext.
pub const AUTHENTICATION_TAG_LENGTH: usize = 16;

/// Maps a 64-bit packet counter into the 96-bit ChaCha20-Poly1305 nonce format.
///
/// Layout: `four zero bytes || counter in network byte order`. A counter must
/// never repeat under the same key; a reset is safe only after installing a new
/// directional key.
pub fn nonce_from_counter(counter: u64) -> [u8; NONCE_LENGTH] {
    let mut nonce = [0_u8; NONCE_LENGTH];

    nonce[4..].copy_from_slice(&counter.to_be_bytes());

    nonce
}

/// Encrypts bytes with ChaCha20-Poly1305 and authenticates `associated_data`.
pub fn encrypt_packet(
    key_bytes: &[u8; 32],
    counter: u64,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let key = Key::from(*key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce = Nonce::from(nonce_from_counter(counter));

    cipher.encrypt(
        &nonce,
        Payload {
            msg: plaintext,
            aad: associated_data,
        },
    )
}

/// Authenticates and decrypts bytes produced by [`encrypt_packet`].
pub fn decrypt_packet(
    key_bytes: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let key = Key::from(*key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);

    let nonce = Nonce::from(nonce_from_counter(counter));

    cipher.decrypt(
        &nonce,
        Payload {
            msg: ciphertext,
            aad: associated_data,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{AUTHENTICATION_TAG_LENGTH, decrypt_packet, encrypt_packet, nonce_from_counter};

    #[test]
    fn counter_is_stored_in_network_byte_order() {
        assert_eq!(nonce_from_counter(1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],);
    }

    #[test]
    fn different_counters_create_different_nonces() {
        assert_ne!(nonce_from_counter(1), nonce_from_counter(2));
    }

    #[test]
    fn encrypted_packet_round_trips() {
        let key = [7_u8; 32];
        let plaintext = b"inner IPv4 packet";
        let aad = b"packet-header";

        let ciphertext = encrypt_packet(&key, 1, plaintext, aad).unwrap();

        assert_ne!(ciphertext, plaintext);
        assert_eq!(
            ciphertext.len(),
            plaintext.len() + AUTHENTICATION_TAG_LENGTH,
        );

        let decrypted = decrypt_packet(&key, 1, &ciphertext, aad).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let key = [7_u8; 32];
        let aad = b"packet-header";

        let mut ciphertext = encrypt_packet(&key, 1, b"inner packet", aad).unwrap();

        ciphertext[0] ^= 1;

        assert!(decrypt_packet(&key, 1, &ciphertext, aad).is_err());
    }

    #[test]
    fn rejects_the_wrong_counter() {
        let key = [7_u8; 32];
        let aad = b"packet-header";

        let ciphertext = encrypt_packet(&key, 1, b"inner packet", aad).unwrap();

        assert!(decrypt_packet(&key, 2, &ciphertext, aad).is_err());
    }

    #[test]
    fn rejects_the_wrong_key() {
        let sending_key = [7_u8; 32];
        let wrong_key = [8_u8; 32];
        let aad = b"packet-header";

        let ciphertext = encrypt_packet(&sending_key, 1, b"inner packet", aad).unwrap();

        assert!(decrypt_packet(&wrong_key, 1, &ciphertext, aad).is_err());
    }

    #[test]
    fn rejects_modified_associated_data() {
        let key = [7_u8; 32];

        let ciphertext = encrypt_packet(&key, 1, b"inner packet", b"original-header").unwrap();

        assert!(decrypt_packet(&key, 1, &ciphertext, b"modified-header",).is_err());
    }
}
