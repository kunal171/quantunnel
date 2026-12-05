//! Runs a tunnel endpoint on real I/O with `tokio`.
//!
//! There are two levels:
//!
//! - [`drive`] connects any [`crate::tunnel::Endpoint`] to a UDP socket and a
//!   [`PacketDevice`]. It makes no system changes, so a program embedding the
//!   tunnel can supply its own socket and device.
//! - [`run`] is the complete Linux tunnel: it loads key files, creates the
//!   TUN interface, installs routes and DNS policy, calls [`drive`], and
//!   cleans up.
//!
//! All tunnel state is owned by the one task that calls [`drive`]; there are
//! no worker threads, locks, or shared counters.

/// The network device abstraction the event loop reads and writes.
pub mod device;
/// The event loop itself.
pub mod event_loop;
/// Exact-size key-file loading.
pub mod key_files;
/// Command-line configuration for one tunnel process.
pub mod options;
/// Shutdown signals.
pub mod shutdown;
/// Linux startup, the running tunnel, and orderly cleanup.
pub mod supervisor;

pub use device::PacketDevice;
pub use event_loop::drive;
pub use options::{TunnelConfig, TunnelOptions};
pub use supervisor::{RunError, run};
