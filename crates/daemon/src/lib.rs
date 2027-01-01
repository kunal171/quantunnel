//! Linux tunnel supervision, configuration, enrollment and daemon control.
#![warn(missing_docs)]
pub use quantunnel_platform_linux as platform;
pub use quantunnel_tunnel::{crypto, net, tunnel};
/// The configuration of one tunnel process, as a value or from a TOML file.
pub mod config;
/// A privileged service that connects this device to its networks on request.
pub mod daemon;
/// Judges a server from what its machine says about it: what is wrong, and what to run.
pub mod doctor;
/// Enrolling a device with one invite file.
pub mod invite;
mod persistence;
/// The event loop and the complete Linux tunnel built on it.
pub mod runtime;
/// Creating a server's configuration and keys in one step.
pub mod setup;
