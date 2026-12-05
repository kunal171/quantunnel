//! Linux-specific routing and DNS management through `ip` and `resolvectl`.

/// Per-link DNS configuration and cleanup through `systemd-resolved`.
pub mod dns;
/// Physical-route discovery for preserving the VPN transport path.
pub mod route_discovery;
/// Safe installation and cleanup of full-tunnel routes.
pub mod routes;
/// The TUN interface that carries inner packets.
pub mod tun;
