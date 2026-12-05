//! Cryptography used by the real tunnel.
//!
//! Primitives come from established crates: X25519 and Ed25519 from the Dalek
//! project, HKDF, SHA-256, and ChaCha20-Poly1305 from RustCrypto. This module
//! composes them into identities, directional keys, and a stateful session.
//! The composition has not received an independent security review.

/// Long-term Ed25519 identities used to authenticate peers.
pub mod identity;
/// X25519 and ML-KEM-768 wrappers for the v2 hybrid handshake.
pub mod kem;
/// Long-term X25519 plus ML-KEM-768 identities for the v2 handshake.
pub mod kem_identity;
/// Turns one shared secret into separate client-to-server and server-to-client keys.
pub mod key_derivation;
/// Ephemeral X25519 key agreement for creating fresh session secrets.
pub mod key_exchange;
/// Encrypts frame payloads and authenticates both payloads and visible headers.
pub mod packet_crypto;
/// Detects duplicate and excessively old authenticated packets.
pub mod replay_window;
/// Transcript and chained key schedule for the v2 hybrid handshake.
pub mod schedule;
/// Allocates unique packet counters for one sending key.
pub mod send_counter;
/// Combines keys, send counters, and replay state into a session API.
pub mod session;
/// Sending and receiving halves of an established v2 session.
pub mod traffic;
