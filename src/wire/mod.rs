//! The bytes exchanged between VPN peers.
//!
//! Everything here is pure encoding and validation. No keys, sockets, or
//! session state live in this module.

/// Fixed frame header, message types, and whole-frame encoding and decoding.
pub mod frame;
/// Version 2 header and handshake payloads, added beside version 1.
pub mod v2;
