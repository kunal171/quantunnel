#![warn(missing_docs)]
//! The bytes exchanged between peers.
//!
//! Every datagram starts with a fixed 16-byte header. The header carries a
//! receiver ID: each side chooses its own identifier and the sender writes
//! the *recipient's* ID, so a receiver finds the session for any datagram
//! with one lookup of a value it generated itself.

/// The fixed 16-byte header, message types, and datagram framing.
pub mod header;
/// Fixed-size handshake payloads.
pub mod messages;
