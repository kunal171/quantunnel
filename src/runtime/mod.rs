//! Runs an authenticated tunnel: threads, sockets, the TUN device, and the
//! supervisor that replaces an expired session.
//!
//! A TUN-reader thread queues inner packets, one sender thread protects all
//! outbound messages, and the calling thread authenticates inbound frames
//! before writing Data packets to TUN or handling control messages. The
//! calling thread also owns lifecycle transitions and installs fresh sessions
//! after a peer timeout.

/// Exact-size key-file loading.
pub mod key_files;
/// Command-line configuration for one tunnel process.
pub mod options;
mod receive_loop;
/// Startup, the reconnect supervisor, and orderly shutdown.
pub mod supervisor;
mod workers;

pub use options::{TunnelConfig, TunnelOptions};
pub use supervisor::run;
