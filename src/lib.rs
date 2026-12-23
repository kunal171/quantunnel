//! A post-quantum VPN tunnel as a library.
//!
//! The crate is organised by responsibility, from the wire inward. Everything
//! up to and including [`tunnel`] performs no I/O, so it can be embedded in
//! any program and tested in memory; [`runtime`] and [`platform`] connect it
//! to `tokio`, UDP, and Linux.
//!
//! - [`config`] describes what one tunnel process should do.
//! - [`wire`] defines the bytes exchanged between peers.
//! - [`crypto`] holds identities, the key schedule, and traffic protection.
//! - [`handshake`] authenticates a peer and produces a session.
//! - [`net`] understands inner IPv4 packets, networks, and route plans.
//! - [`tunnel`] is a complete client or server endpoint as a state machine.
//! - [`runtime`] drives an endpoint with a UDP socket, a packet device, and
//!   timers.
//! - [`platform`] changes operating-system state: the TUN interface, routes,
//!   and DNS.
//! - [`invite`] enrols a device with one file instead of hand-written
//!   configuration.
//! - [`setup`] creates a server's configuration and keys in one step.
//! - [`daemon`] is a privileged service that runs tunnels on request, so the
//!   program a person uses needs no privileges.
//! - [`learning`] is teaching-only mathematics that never protects traffic.

#![warn(missing_docs)]

/// The configuration of one tunnel process, as a value or from a TOML file.
pub mod config;
/// Identities, key agreement, the key schedule, and traffic protection.
pub mod crypto;
/// A privileged service that connects this device to its networks on request.
pub mod daemon;
/// Judges a server from what its machine says about it: what is wrong, and what to run.
pub mod doctor;
/// The hybrid post-quantum handshake as two I/O-free state machines.
pub mod handshake;
/// Enrolling a device with one invite file.
pub mod invite;
/// Hand-written cryptographic math for learning. Never use it for real secrets.
pub mod learning;
/// Inner IPv4 packets, CIDR networks, and route planning.
pub mod net;
mod persistence;
/// Operating-system integration: the TUN interface, routes, and resolver policy.
pub mod platform;
/// The event loop and the complete Linux tunnel built on it.
pub mod runtime;
/// Creating a server's configuration and keys in one step.
pub mod setup;
/// I/O-free client and server tunnel endpoints.
pub mod tunnel;
/// Datagram header and handshake payload codecs.
pub mod wire;
