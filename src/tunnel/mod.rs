//! Tunnel behaviour that needs no sockets, threads, or clocks.
//!
//! `ClientTunnel` and `ServerTunnel` are complete tunnel endpoints written as
//! state machines. The caller owns the UDP socket, the network device, and
//! the clock: it passes in datagrams, inner packets, and the current time,
//! and carries out the [`Action`]s that come back. That makes every decision
//! deterministic and testable, and lets the same logic run on any I/O
//! system. `crate::runtime` drives them with `tokio`.

use std::fmt;
use std::time::Instant;

use crate::crypto::kem_identity::IdentityId;

/// The client end of a tunnel.
pub mod client;
/// Semantic validation for authenticated keepalive control frames.
pub mod keepalive;
/// Explicit state transitions for the tunnel connection lifecycle.
pub mod lifecycle;
mod link;
/// Bounded tracking of unanswered keepalive probes.
pub mod liveness;
/// Owned messages sent to the single cryptographic sender.
pub mod outbound;
/// The server end of a tunnel with one configured peer.
pub mod server;
mod sessions;
/// Durations and limits that shape a tunnel's behaviour over time.
pub mod timers;

pub use client::ClientTunnel;
pub use lifecycle::TunnelState;
pub use server::ServerTunnel;
pub use timers::Timers;

/// Something that happened to a tunnel, for logs and status displays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A first session with the peer is in place; traffic can flow.
    Established {
        /// The authenticated identity of the other side.
        peer: IdentityId,
    },
    /// A new session replaced the previous one without interruption.
    Rekeyed,
    /// The peer left every keepalive unanswered; its sessions were dropped.
    PeerUnreachable,
    /// The session reached its hard expiry before it could be replaced.
    SessionExpired,
    /// A handshake attempt ran out of time; a client starts another.
    HandshakeTimedOut,
}

impl fmt::Display for Event {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Established { peer } => write!(formatter, "session established with {peer}"),
            Self::Rekeyed => write!(formatter, "session rekeyed"),
            Self::PeerUnreachable => write!(formatter, "peer unreachable; session dropped"),
            Self::SessionExpired => write!(formatter, "session expired before it was replaced"),
            Self::HandshakeTimedOut => write!(formatter, "handshake attempt timed out"),
        }
    }
}

/// One thing the caller must do on behalf of a tunnel endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this datagram to the peer over UDP.
    SendDatagram(Vec<u8>),
    /// Hand this authenticated inner IP packet to the local network device.
    DeliverPacket(Vec<u8>),
    /// Report this event; it requires no I/O.
    Event(Event),
}

/// A tunnel endpoint that performs no I/O of its own.
///
/// Call the method that matches what happened, then carry out the returned
/// actions in order. After any call, [`Endpoint::next_timeout`] tells when
/// [`Endpoint::handle_timeout`] must next be called if nothing else happens.
pub trait Endpoint {
    /// Processes one datagram received from the peer's UDP address.
    fn handle_datagram(&mut self, datagram: &[u8], now: Instant) -> Vec<Action>;

    /// Processes one inner IP packet read from the local network device.
    fn handle_inner_packet(&mut self, packet: &[u8], now: Instant) -> Vec<Action>;

    /// Performs whatever became due: retransmissions, keepalives, rekeys,
    /// and expiry. Calling it early is harmless.
    fn handle_timeout(&mut self, now: Instant) -> Vec<Action>;

    /// Returns when [`Endpoint::handle_timeout`] next has work to do.
    fn next_timeout(&self) -> Option<Instant>;

    /// Returns the endpoint's place in the tunnel lifecycle.
    fn state(&self) -> TunnelState;
}

#[cfg(test)]
mod tests;
