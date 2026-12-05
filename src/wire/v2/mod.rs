//! Wire format for protocol v2.
//!
//! Version 2 keeps the 16-byte header but replaces the single server-chosen
//! session ID with a receiver ID: each side chooses its own identifier and
//! the sender writes the *recipient's* ID. A server can then find the session
//! for any datagram with one lookup of a value it generated itself.
//!
//! This module is additive. The tunnel still speaks version 1 from
//! [`super::frame`] until the runtime switches over.

/// The fixed 16-byte header, message types, and datagram framing.
pub mod header;
/// Fixed-size handshake payloads.
pub mod messages;
