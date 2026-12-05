//! Teaching-only cryptographic mathematics from the Phase 8 exercises.
//!
//! These modules use tiny integers and are not constant-time. They exist to
//! explain the ideas behind Diffie-Hellman and are never used by the tunnel.

/// Toy Diffie-Hellman key agreement. Never use it for real secrets.
pub mod diffie_hellman;
/// Modular arithmetic for the toy Diffie-Hellman experiments. Not for real secrets.
pub mod modular;
