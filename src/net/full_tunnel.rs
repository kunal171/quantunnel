//! Builds the route policy required by a full-tunnel client: for IPv4
//! always, and for IPv6 when the tunnel carries it.
//!
//! This module only describes routes. Applying or removing privileged Linux
//! routes belongs to a separate runtime layer.

use crate::net::cidr::{Ipv4Cidr, Ipv6Cidr};
use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr},
};

/// Routes needed to capture IPv4 traffic without capturing the VPN transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullTunnelPlan {
    peer_bypass: Ipv4Addr,
    tunnel_routes: [Ipv4Cidr; 2],
    ipv6_routes: Option<[Ipv6Cidr; 2]>,
}

/// Failure while creating an IPv4 full-tunnel route plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullTunnelError {
    /// Only an IPv4 UDP peer is supported.
    Ipv6PeerUnsupported,
}

impl fmt::Display for FullTunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv6PeerUnsupported => {
                formatter.write_str("full-tunnel routing currently requires an IPv4 peer")
            }
        }
    }
}

impl Error for FullTunnelError {}

impl FullTunnelPlan {
    /// Creates a peer bypass and two routes covering the complete IPv4 space.
    pub fn new(peer: IpAddr) -> Result<Self, FullTunnelError> {
        let IpAddr::V4(peer_bypass) = peer else {
            return Err(FullTunnelError::Ipv6PeerUnsupported);
        };

        let lower_half = "0.0.0.0/1"
            .parse()
            .expect("0.0.0.0/1 is a valid canonical CIDR");

        let upper_half = "128.0.0.0/1"
            .parse()
            .expect("128.0.0.0/1 is a valid canonical CIDR");

        Ok(Self {
            peer_bypass,
            tunnel_routes: [lower_half, upper_half],
            ipv6_routes: None,
        })
    }

    /// Adds two routes covering the complete IPv6 space, for a tunnel that
    /// carries IPv6 to everywhere. The transport is IPv4, so no IPv6 route
    /// has to go around the tunnel.
    #[must_use]
    pub fn with_ipv6(mut self) -> Self {
        let lower_half = "::/1".parse().expect("::/1 is a valid canonical CIDR");
        let upper_half = "8000::/1"
            .parse()
            .expect("8000::/1 is a valid canonical CIDR");

        self.ipv6_routes = Some([lower_half, upper_half]);
        self
    }

    /// Returns the two routes that capture the complete IPv6 address space,
    /// if the tunnel carries IPv6 to everywhere.
    pub const fn ipv6_routes(&self) -> Option<&[Ipv6Cidr; 2]> {
        self.ipv6_routes.as_ref()
    }

    /// Returns the VPN server address that must bypass the tunnel.
    pub const fn peer_bypass(&self) -> Ipv4Addr {
        self.peer_bypass
    }

    /// Returns the two routes that capture the complete IPv4 address space.
    pub const fn tunnel_routes(&self) -> &[Ipv4Cidr; 2] {
        &self.tunnel_routes
    }
}

#[cfg(test)]
mod tests {
    use super::{FullTunnelError, FullTunnelPlan};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn creates_peer_bypass_and_split_default_routes() {
        let peer = Ipv4Addr::new(203, 0, 113, 10);

        let plan = FullTunnelPlan::new(IpAddr::V4(peer)).unwrap();

        assert_eq!(plan.peer_bypass(), peer);
        assert_eq!(plan.tunnel_routes()[0].to_string(), "0.0.0.0/1");
        assert_eq!(plan.tunnel_routes()[1].to_string(), "128.0.0.0/1");
    }

    #[test]
    fn split_routes_cover_both_ipv4_halves() {
        let plan = FullTunnelPlan::new(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();

        assert!(plan.tunnel_routes()[0].contains(Ipv4Addr::new(127, 255, 255, 255)));

        assert!(plan.tunnel_routes()[1].contains(Ipv4Addr::new(128, 0, 0, 0)));

        assert!(plan.tunnel_routes()[1].contains(Ipv4Addr::new(255, 255, 255, 255)));
    }

    #[test]
    fn ipv6_is_captured_only_when_asked_for_and_then_whole() {
        let plan = FullTunnelPlan::new(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();

        assert_eq!(plan.ipv6_routes(), None);

        let plan = plan.with_ipv6();
        let routes = plan.ipv6_routes().unwrap();

        assert_eq!(routes[0].to_string(), "::/1");
        assert_eq!(routes[1].to_string(), "8000::/1");
        assert!(routes[0].contains("2001:db8::1".parse().unwrap()));
        assert!(routes[0].contains(Ipv6Addr::LOCALHOST));
        assert!(routes[1].contains("fd00:210::1".parse().unwrap()));
        assert!(routes[1].contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!routes[0].overlaps(&routes[1]));
        // The IPv4 routes are the same with it.
        assert_eq!(plan.tunnel_routes()[0].to_string(), "0.0.0.0/1");
    }

    #[test]
    fn rejects_an_ipv6_transport_peer() {
        let result = FullTunnelPlan::new(IpAddr::V6(Ipv6Addr::LOCALHOST));

        assert_eq!(result, Err(FullTunnelError::Ipv6PeerUnsupported));
    }
}
