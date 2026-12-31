//! Runs a tunnel endpoint on real I/O with `tokio`.
//!
//! There are two levels:
//!
//! - `drive` connects a `crate::tunnel::Endpoint`, such as a client, to a
//!   connected UDP socket and a `PacketDevice`. `serve` does the same for a
//!   `crate::tunnel::ServerTunnel` on an unconnected socket. Neither makes
//!   system changes, so a program embedding the tunnel can supply its own
//!   socket and device.
//! - `run` is the complete Linux tunnel: it takes a `Config`, loads key files, creates the
//!   TUN interface, installs routes and DNS policy, calls `drive`, and
//!   cleans up.
//!
//! All tunnel state is owned by the one task that calls `drive` or `serve`;
//! there are no worker threads, locks, or shared counters.

/// The network device abstraction the event loop reads and writes.
pub mod device;
/// The event loop itself.
pub mod event_loop;
/// Reading and writing identity key files.
pub mod key_files;
pub(crate) mod listener;
/// Readiness and status notifications for a service manager such as `systemd`.
pub mod notify;
/// Questions for a running tunnel, answered inside its event loop.
pub mod queries;
/// Looking up a server's host name.
pub mod resolve;
/// Shutdown and reload signals.
pub mod shutdown;
/// What a running tunnel reports about itself, and the socket it reports on.
pub mod status;
/// Linux startup, the running tunnel, and orderly cleanup.
pub mod supervisor;

pub use device::PacketDevice;
pub use event_loop::{drive, drive_with_queries, drive_with_renewal, serve, serve_with_queries};
pub use notify::Notifier;
pub use queries::{Queries, QueryHandle};
pub use status::{StatusReport, StatusSocket};
pub use supervisor::{
    LoadedKeys, LoadedPeer, RunError, load_keys, run, run_embedded, run_with_reloads,
};
