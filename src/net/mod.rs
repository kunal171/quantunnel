//! Networking concepts that do not change operating-system state.

/// IPv4 networks in CIDR notation, used as a peer's allowed source addresses.
pub mod cidr;
/// Pure route planning for an IPv4 full-tunnel client.
pub mod full_tunnel;
/// IPv4 header decoding, the Internet checksum, and ICMP echo replies.
pub mod ipv4;
/// UDP addresses, buffer sizes, timeouts, and shared transport constants.
pub mod transport;
