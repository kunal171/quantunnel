//! Shared library code used by the VPN binaries.
//!
//! The crate is organised by responsibility, from the wire inward:
//!
//! - [`wire`] defines the bytes exchanged between peers.
//! - [`crypto`] protects frames and holds identities, keys, and session state.
//! - [`handshake`] authenticates a peer and produces a session.
//! - [`net`] understands inner IPv4 packets, networks, and transport constants.
//! - [`tunnel`] holds I/O-free tunnel logic: keepalives, liveness, lifecycle.
//! - [`platform`] changes operating-system state such as routes and DNS.
//! - [`runtime`] wires everything to sockets, threads, and the TUN device.
//! - [`learning`] is teaching-only mathematics that never protects traffic.

#![warn(missing_docs)]

/// Session cryptography: identities, key agreement, packet protection, replay state.
pub mod crypto;
/// Authenticated handshake: messages, state transitions, framing, and UDP exchange.
pub mod handshake;
/// Hand-written cryptographic math for learning. Never use it for real secrets.
pub mod learning;
/// Inner IPv4 packets, CIDR networks, route planning, and UDP transport constants.
pub mod net;
/// Operating-system integration that changes routes and resolver policy.
pub mod platform;
/// Threads, sockets, and the supervisor that run an established tunnel.
pub mod runtime;
/// I/O-free tunnel logic: keepalive semantics, liveness, lifecycle, outbound messages.
pub mod tunnel;
/// Binary frame definitions and validation for data received from the network.
pub mod wire;

/// Identifies which side of the client-server example is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppRole {
    /// The process that initiates a datagram exchange with the server.
    Client,
    /// The process that listens for datagrams and sends responses.
    Server,
}

impl AppRole {
    /// Returns a human-readable name without allocating a new `String`.
    ///
    /// The returned reference is valid for the whole program because string
    /// literals are stored in the program binary.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AppRole;

    // This locks down the user-facing labels independently of socket behavior.
    #[test]
    fn returns_expected_role_labels() {
        assert_eq!(AppRole::Client.label(), "client");
        assert_eq!(AppRole::Server.label(), "server");
    }
}
