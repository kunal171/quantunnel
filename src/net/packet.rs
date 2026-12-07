//! The two addresses of an inner packet, whichever IP version it is.
//!
//! The tunnel decides everything about an inner packet from these: a packet
//! from a peer is accepted only if its source is one of the peer's allowed
//! addresses, and a server sends a packet to the peer that owns its
//! destination.

use std::fmt;
use std::net::IpAddr;

use super::ipv4::{Ipv4Error, decode_ipv4_header};
use super::ipv6::{Ipv6Error, decode_ipv6_header};

/// Where an inner packet comes from and where it is going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    /// Address of the host that created the packet.
    pub source: IpAddr,
    /// Address the packet is routed to.
    pub destination: IpAddr,
}

/// Describes why bytes are not a packet the tunnel carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// There are no bytes at all.
    Empty,
    /// The version field is neither 4 nor 6.
    UnsupportedVersion {
        /// The version the packet claims.
        version: u8,
    },
    /// It claims to be IPv4 and is not a valid IPv4 packet.
    Ipv4(Ipv4Error),
    /// It claims to be IPv6 and is not a valid IPv6 packet.
    Ipv6(Ipv6Error),
}

impl fmt::Display for PacketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "packet is empty"),
            Self::UnsupportedVersion { version } => {
                write!(formatter, "IP version {version} is neither 4 nor 6")
            }
            Self::Ipv4(error) => error.fmt(formatter),
            Self::Ipv6(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PacketError {}

/// Validates the header of an inner packet and returns its addresses.
pub fn addresses(packet: &[u8]) -> Result<Addresses, PacketError> {
    match packet.first().map(|first| first >> 4) {
        None => Err(PacketError::Empty),
        Some(4) => decode_ipv4_header(packet)
            .map(|header| Addresses {
                source: header.source().into(),
                destination: header.destination().into(),
            })
            .map_err(PacketError::Ipv4),
        Some(6) => decode_ipv6_header(packet)
            .map(|header| Addresses {
                source: header.source.into(),
                destination: header.destination.into(),
            })
            .map_err(PacketError::Ipv6),
        Some(version) => Err(PacketError::UnsupportedVersion { version }),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{Addresses, PacketError, addresses};
    use crate::net::ipv6::Ipv6Error;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_ipv4_packet_gives_its_addresses() {
        let mut packet = vec![0_u8; 20];

        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 210, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 210, 0, 1]);

        assert_eq!(
            addresses(&packet),
            Ok(Addresses {
                source: address("10.210.0.2"),
                destination: address("10.210.0.1"),
            })
        );
    }

    #[test]
    fn an_ipv6_packet_gives_its_addresses() {
        let mut packet = vec![0_u8; 40];

        packet[0] = 0x60;
        packet[23] = 2;
        packet[39] = 1;

        assert_eq!(
            addresses(&packet),
            Ok(Addresses {
                source: address("::2"),
                destination: address("::1"),
            })
        );
    }

    #[test]
    fn anything_else_is_refused_by_what_it_claims_to_be() {
        assert_eq!(addresses(&[]), Err(PacketError::Empty));
        assert_eq!(
            addresses(&[0x50; 60]),
            Err(PacketError::UnsupportedVersion { version: 5 })
        );
        assert_eq!(
            addresses(&[0x60; 10]),
            Err(PacketError::Ipv6(Ipv6Error::PacketTooShort { actual: 10 }))
        );
        assert!(matches!(addresses(&[0x45; 10]), Err(PacketError::Ipv4(_))));
        assert_eq!(
            PacketError::UnsupportedVersion { version: 5 }.to_string(),
            "IP version 5 is neither 4 nor 6"
        );
    }
}
