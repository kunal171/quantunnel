//! Quantunnel SDK. The protocol and tunnel engine need no runtime.
//!
//! Enable `runtime` for Tokio UDP drivers or `linux` for host integration,
//! configuration and daemon control. The default `cli` includes both.
#![warn(missing_docs)]

pub use quantunnel_core as core;
pub use quantunnel_tunnel::{crypto, handshake, net, tunnel, wire};

#[cfg(feature = "linux")]
pub use quantunnel_daemon::{config, daemon, doctor, invite, platform, runtime, setup};
#[cfg(all(feature = "runtime", not(feature = "linux")))]
pub use quantunnel_runtime as runtime;

/// Teaching-only mathematics. Never use it for real secrets.
pub mod learning;
