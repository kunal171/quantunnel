//! Networking concepts that do not change operating-system state.

/// Networks in CIDR notation, used as a peer's allowed source addresses.
pub mod cidr;
/// Pure route planning for an IPv4 full-tunnel client.
pub mod full_tunnel;
/// IPv4 header decoding, the Internet checksum, and ICMP echo replies.
pub mod ipv4;
/// IPv6 header decoding.
pub mod ipv6;
/// The addresses of an inner packet of either IP version.
pub mod packet;
/// Longest-prefix lookup from an inner address to the peer that owns it.
pub mod routing;
/// Where a server is reached: an address, or a host name.
pub mod server_address;
