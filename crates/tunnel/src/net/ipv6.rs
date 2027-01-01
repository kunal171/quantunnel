//! Reads the fixed header of IPv6 packets from the TUN interface.
//!
//! ```text
//!  0      version (4 bits) | traffic class, flow label
//!  4..6   payload length: everything after these 40 bytes
//!  6      next header
//!  7      hop limit
//!  8..24  source address
//! 24..40  destination address
//! ```
//!
//! The header is always 40 bytes; whatever extends it comes after and is
//! not looked at here. The tunnel needs only the two addresses.

use std::fmt;
use std::net::Ipv6Addr;

/// Size of the IPv6 header.
pub const IPV6_HEADER_LENGTH: usize = 40;

/// The IPv6 header fields this project needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Address of the host that created the inner packet.
    pub source: Ipv6Addr,
    /// Address to which the inner packet is routed.
    pub destination: Ipv6Addr,
    /// Size in bytes of everything after the header.
    pub payload_length: usize,
    /// Identifies what follows the header, for example 58 for ICMPv6.
    pub next_header: u8,
    /// Remaining hops before routers discard the packet.
    pub hop_limit: u8,
}

impl Ipv6Header {
    /// Size of the whole packet in bytes: header plus payload.
    pub const fn total_length(&self) -> usize {
        IPV6_HEADER_LENGTH + self.payload_length
    }
}

/// Describes why packet bytes could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Error {
    /// The buffer cannot hold the header.
    PacketTooShort {
        /// Bytes supplied by the caller.
        actual: usize,
    },
    /// The version field is not 6.
    UnsupportedVersion {
        /// The version the packet claims.
        version: u8,
    },
    /// The payload length claims more bytes than the buffer contains.
    InvalidPayloadLength {
        /// Payload size declared in the header.
        payload_length: usize,
        /// Bytes available in the buffer.
        packet_length: usize,
    },
}

impl fmt::Display for Ipv6Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooShort { actual } => write!(
                formatter,
                "packet is {actual} bytes, shorter than the {IPV6_HEADER_LENGTH}-byte IPv6 header"
            ),
            Self::UnsupportedVersion { version } => {
                write!(formatter, "IP version {version} is not IPv6")
            }
            Self::InvalidPayloadLength {
                payload_length,
                packet_length,
            } => write!(
                formatter,
                "IPv6 payload length {payload_length} does not fit a packet of {packet_length} \
                 bytes"
            ),
        }
    }
}

impl std::error::Error for Ipv6Error {}

/// Validates and decodes the IPv6 header at the start of `packet`.
///
/// The buffer may be longer than the header says the packet is; the extra
/// bytes are ignored.
pub fn decode_ipv6_header(packet: &[u8]) -> Result<Ipv6Header, Ipv6Error> {
    // Checking for 40 bytes first makes every fixed-offset read below safe.
    let Some(header) = packet.first_chunk::<IPV6_HEADER_LENGTH>() else {
        return Err(Ipv6Error::PacketTooShort {
            actual: packet.len(),
        });
    };

    let version = header[0] >> 4;

    if version != 6 {
        return Err(Ipv6Error::UnsupportedVersion { version });
    }

    let payload_length = usize::from(u16::from_be_bytes([header[4], header[5]]));

    if IPV6_HEADER_LENGTH + payload_length > packet.len() {
        return Err(Ipv6Error::InvalidPayloadLength {
            payload_length,
            packet_length: packet.len(),
        });
    }

    let address = |start: usize| {
        let mut bytes = [0_u8; 16];

        bytes.copy_from_slice(&header[start..start + 16]);
        Ipv6Addr::from(bytes)
    };

    Ok(Ipv6Header {
        source: address(8),
        destination: address(24),
        payload_length,
        next_header: header[6],
        hop_limit: header[7],
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::{IPV6_HEADER_LENGTH, Ipv6Error, decode_ipv6_header};

    /// A header from `fd00::2` to `fd00::1` followed by `payload` bytes.
    fn packet(payload: usize) -> Vec<u8> {
        let mut packet = vec![0_u8; IPV6_HEADER_LENGTH + payload];

        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&u16::try_from(payload).unwrap().to_be_bytes());
        packet[6] = 58;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());

        packet
    }

    #[test]
    fn decodes_the_addresses_and_lengths() {
        let header = decode_ipv6_header(&packet(8)).unwrap();

        assert_eq!(header.source, "fd00::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!(header.destination, "fd00::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(header.payload_length, 8);
        assert_eq!(header.total_length(), 48);
        assert_eq!(header.next_header, 58);
        assert_eq!(header.hop_limit, 64);
    }

    #[test]
    fn a_header_with_nothing_after_it_is_a_packet() {
        assert_eq!(decode_ipv6_header(&packet(0)).unwrap().payload_length, 0);
    }

    #[test]
    fn bytes_after_the_packet_are_ignored() {
        let mut bytes = packet(8);

        bytes.extend_from_slice(&[0xaa; 5]);

        assert_eq!(decode_ipv6_header(&bytes).unwrap().total_length(), 48);
    }

    #[test]
    fn every_shorter_buffer_is_refused_without_reading_past_it() {
        let whole = packet(0);

        for length in 0..IPV6_HEADER_LENGTH {
            assert_eq!(
                decode_ipv6_header(&whole[..length]),
                Err(Ipv6Error::PacketTooShort { actual: length })
            );
        }
    }

    #[test]
    fn another_version_is_refused() {
        let mut bytes = packet(0);

        bytes[0] = 0x45;

        assert_eq!(
            decode_ipv6_header(&bytes),
            Err(Ipv6Error::UnsupportedVersion { version: 4 })
        );
    }

    #[test]
    fn a_payload_longer_than_the_buffer_is_refused() {
        let mut bytes = packet(8);

        bytes.truncate(IPV6_HEADER_LENGTH + 7);

        assert_eq!(
            decode_ipv6_header(&bytes),
            Err(Ipv6Error::InvalidPayloadLength {
                payload_length: 8,
                packet_length: 47,
            })
        );
    }

    #[test]
    fn the_errors_read_as_sentences() {
        assert_eq!(
            Ipv6Error::PacketTooShort { actual: 3 }.to_string(),
            "packet is 3 bytes, shorter than the 40-byte IPv6 header"
        );
        assert_eq!(
            Ipv6Error::UnsupportedVersion { version: 4 }.to_string(),
            "IP version 4 is not IPv6"
        );
    }
}
