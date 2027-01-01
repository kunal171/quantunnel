//! Tokio UDP event loops for Quantunnel and user-supplied packet devices.
#![warn(missing_docs)]
use quantunnel_tunnel::{crypto, tunnel, wire};
/// The network device abstraction the event loop reads and writes.
pub mod device;
/// The event loop itself.
pub mod event_loop;
/// Questions for a running tunnel, answered inside its event loop.
pub mod queries;
pub use device::PacketDevice;
pub use event_loop::{
    RenewalStats, drive, drive_with_queries, drive_with_renewal, drive_with_renewal_observed,
    drive_with_renewal_queries, serve, serve_with_queries,
};
pub use queries::{Queries, QueryHandle};
