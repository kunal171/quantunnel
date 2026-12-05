//! The authenticated handshake that turns two pinned identities into a session.
//!
//! The layers are kept separate so each can be tested alone: typed messages,
//! in-memory state transitions, mapping onto protocol frames, and finally the
//! exchange over a real UDP socket.

/// Encoding and validation of handshake messages carried in protocol frames.
pub mod framing;
/// Typed handshake messages and the canonical transcript both peers hash.
pub mod messages;
/// In-memory client and server state transitions; performs no I/O.
pub mod state;
/// Runs the handshake over a connected UDP socket with bounded retransmission.
pub mod udp;
/// The v2 hybrid post-quantum handshake state machines, added beside v1.
pub mod v2;
