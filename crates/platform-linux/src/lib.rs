#![warn(missing_docs)]
//! Operating-system integration.
//!
//! Only code under this module runs external commands or changes host
//! networking state. Supporting another operating system means adding a
//! sibling of `linux`, not editing the protocol or tunnel logic.

/// Linux routing and `systemd-resolved` integration.
pub mod linux;

use quantunnel_tunnel::net;
