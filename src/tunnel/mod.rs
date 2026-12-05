//! Tunnel behaviour that needs no sockets, threads, or clocks.
//!
//! Keeping these decisions pure makes every transition deterministic and
//! unit-testable; [`crate::runtime`] supplies the events.

/// Semantic validation for authenticated keepalive control frames.
pub mod keepalive;
/// Explicit state transitions for the tunnel connection lifecycle.
pub mod lifecycle;
/// Bounded tracking of unanswered keepalive probes.
pub mod liveness;
/// Owned messages sent to the single cryptographic sender.
pub mod outbound;
