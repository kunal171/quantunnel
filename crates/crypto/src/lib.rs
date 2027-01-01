#![warn(missing_docs)]
//! Cryptography used by the tunnel.
//!
//! Primitives come from established crates: X25519 from the Dalek project,
//! ML-KEM-768, HKDF, SHA-256, and ChaCha20-Poly1305 from RustCrypto. This
//! module composes them into identities, a key schedule, and traffic
//! protection. The composition has not received an independent security
//! review.

/// Long-term X25519 plus ML-KEM-768 identities.
pub mod identity;
/// X25519 and ML-KEM-768 wrappers for the hybrid handshake.
pub mod kem;
/// ChaCha20-Poly1305 with a counter nonce and the header as associated data.
pub mod packet_crypto;
/// Detects duplicate and excessively old authenticated packets.
pub mod replay_window;
/// Transcript and chained key schedule for the hybrid handshake.
pub mod schedule;
/// Allocates unique packet counters for one sending key.
pub mod send_counter;
/// The pair of directional traffic keys and the roles that use them.
pub mod session_keys;
/// Sending and receiving halves of an established session.
pub mod traffic;
