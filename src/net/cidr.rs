//! Networks written in CIDR notation, such as `10.210.0.0/24` or
//! `fd00:210::/64`.
//!
//! The tunnel uses these as a peer's allowed source addresses: an inner
//! packet from the peer is accepted only if its source falls inside one.
//! `IpCidr` is a network of either family, which is what a peer's list
//! holds. `Ipv4Interface` is the related notion of one host address together
//! with the network it sits in, such as `10.210.0.2/24`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IPv4 network: a base address and how many leading bits are fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_length: u8,
}

/// Describes why text could not be parsed as a CIDR network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrError {
    /// The text has no `/prefix` part.
    MissingPrefix,
    /// The part before `/` is not an IPv4 address.
    InvalidAddress(String),
    /// The part after `/` is not a number from 0 to 32.
    InvalidPrefix(String),
    /// The part before `/` is not an IPv6 address.
    InvalidAddress6(String),
    /// The part after `/` of an IPv6 network is not a number from 0 to 128.
    InvalidPrefix6(String),
    /// The address has bits set beyond the prefix, such as `10.0.0.7/24`.
    HostBitsSet {
        /// Address containing the unexpected host bits.
        address: IpAddr,
        /// Network prefix that defines where host bits begin.
        prefix_length: u8,
    },
}

impl fmt::Display for CidrError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => write!(formatter, "missing /prefix, as in 10.210.0.0/24"),
            Self::InvalidAddress(text) => write!(formatter, "{text:?} is not an IPv4 address"),
            Self::InvalidPrefix(text) => {
                write!(formatter, "{text:?} is not a prefix length from 0 to 32")
            }
            Self::InvalidAddress6(text) => write!(formatter, "{text:?} is not an IPv6 address"),
            Self::InvalidPrefix6(text) => {
                write!(formatter, "{text:?} is not a prefix length from 0 to 128")
            }
            Self::HostBitsSet {
                address,
                prefix_length,
            } => write!(
                formatter,
                "{address}/{prefix_length} has host bits set; use the network address"
            ),
        }
    }
}

impl std::error::Error for CidrError {}

/// Returns a 32-bit mask with the first `prefix_length` bits set.
fn mask(prefix_length: u8) -> u32 {
    // `u32::MAX << 32` would overflow, so /0 is handled by `checked_shl`.
    u32::MAX
        .checked_shl(32 - u32::from(prefix_length))
        .unwrap_or(0)
}

impl Ipv4Cidr {
    /// Returns true when `address` lies inside this network.
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let mask = mask(self.prefix_length);
        u32::from(address) & mask == u32::from(self.network)
    }

    /// Returns the network's base address.
    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Returns how many leading bits identify the network.
    pub const fn prefix_length(&self) -> u8 {
        self.prefix_length
    }

    /// Returns true when the two networks share at least one address.
    ///
    /// Two CIDR networks either do not touch or one lies wholly inside the
    /// other, so it is enough to test each base address against the other.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}

/// One host address and the size of the network it belongs to, as assigned
/// to a network interface: `10.210.0.2/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Interface {
    address: Ipv4Addr,
    prefix_length: u8,
}

impl Ipv4Interface {
    /// Returns the host address.
    pub const fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Returns how many leading bits identify the network.
    pub const fn prefix_length(&self) -> u8 {
        self.prefix_length
    }

    /// Returns the dotted netmask, such as `255.255.255.0` for a `/24`.
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask(self.prefix_length))
    }

    /// Returns the network the address belongs to.
    pub fn network(&self) -> Ipv4Cidr {
        Ipv4Cidr {
            network: Ipv4Addr::from(u32::from(self.address) & mask(self.prefix_length)),
            prefix_length: self.prefix_length,
        }
    }

    /// Reports whether the address is one a host may use in its network.
    ///
    /// In networks of `/30` and larger the first address names the network
    /// and the last is the broadcast address; neither can be assigned.
    pub fn is_usable_host(&self) -> bool {
        if self.prefix_length >= 31 {
            return true;
        }

        let host_bits = u32::from(self.address) & !mask(self.prefix_length);

        host_bits != 0 && host_bits != !mask(self.prefix_length)
    }
}

impl FromStr for Ipv4Interface {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address_text, prefix_text) = text.split_once('/').ok_or(CidrError::MissingPrefix)?;

        let address: Ipv4Addr = address_text
            .parse()
            .map_err(|_| CidrError::InvalidAddress(address_text.to_owned()))?;

        let prefix_length: u8 = prefix_text
            .parse()
            .ok()
            .filter(|length| !prefix_text.starts_with('+') && *length <= 32)
            .ok_or_else(|| CidrError::InvalidPrefix(prefix_text.to_owned()))?;

        Ok(Self {
            address,
            prefix_length,
        })
    }
}

impl fmt::Display for Ipv4Interface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix_length)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address_text, prefix_text) = text.split_once('/').ok_or(CidrError::MissingPrefix)?;

        let network: Ipv4Addr = address_text
            .parse()
            .map_err(|_| CidrError::InvalidAddress(address_text.to_owned()))?;

        let prefix_length: u8 = prefix_text
            .parse()
            .ok()
            .filter(|length| !prefix_text.starts_with('+') && *length <= 32)
            .ok_or_else(|| CidrError::InvalidPrefix(prefix_text.to_owned()))?;

        if u32::from(network) & !mask(prefix_length) != 0 {
            return Err(CidrError::HostBitsSet {
                address: network.into(),
                prefix_length,
            });
        }

        Ok(Self {
            network,
            prefix_length,
        })
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix_length)
    }
}

/// An IPv6 network: a base address and how many leading bits are fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_length: u8,
}

/// Returns a 128-bit mask with the first `prefix_length` bits set.
fn mask6(prefix_length: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix_length))
        .unwrap_or(0)
}

impl Ipv6Cidr {
    /// Returns true when `address` lies inside this network.
    pub fn contains(&self, address: Ipv6Addr) -> bool {
        address.to_bits() & mask6(self.prefix_length) == self.network.to_bits()
    }

    /// Returns the network's base address.
    pub const fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// Returns how many leading bits identify the network.
    pub const fn prefix_length(&self) -> u8 {
        self.prefix_length
    }

    /// Returns true when the two networks share at least one address.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}

impl FromStr for Ipv6Cidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address_text, prefix_text) = text.split_once('/').ok_or(CidrError::MissingPrefix)?;

        let network: Ipv6Addr = address_text
            .parse()
            .map_err(|_| CidrError::InvalidAddress6(address_text.to_owned()))?;

        let prefix_length: u8 = prefix_text
            .parse()
            .ok()
            .filter(|length| !prefix_text.starts_with('+') && *length <= 128)
            .ok_or_else(|| CidrError::InvalidPrefix6(prefix_text.to_owned()))?;

        if network.to_bits() & !mask6(prefix_length) != 0 {
            return Err(CidrError::HostBitsSet {
                address: network.into(),
                prefix_length,
            });
        }

        Ok(Self {
            network,
            prefix_length,
        })
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix_length)
    }
}

/// One IPv6 host address and the size of the network it belongs to, as
/// assigned to a network interface: `fd00:210::2/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Interface {
    address: Ipv6Addr,
    prefix_length: u8,
}

impl Ipv6Interface {
    /// Returns the host address.
    pub const fn address(&self) -> Ipv6Addr {
        self.address
    }

    /// Returns how many leading bits identify the network.
    pub const fn prefix_length(&self) -> u8 {
        self.prefix_length
    }

    /// Returns the network the address belongs to.
    pub fn network(&self) -> Ipv6Cidr {
        Ipv6Cidr {
            network: Ipv6Addr::from_bits(self.address.to_bits() & mask6(self.prefix_length)),
            prefix_length: self.prefix_length,
        }
    }
}

impl FromStr for Ipv6Interface {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address_text, prefix_text) = text.split_once('/').ok_or(CidrError::MissingPrefix)?;

        let address: Ipv6Addr = address_text
            .parse()
            .map_err(|_| CidrError::InvalidAddress6(address_text.to_owned()))?;

        let prefix_length: u8 = prefix_text
            .parse()
            .ok()
            .filter(|length| !prefix_text.starts_with('+') && *length <= 128)
            .ok_or_else(|| CidrError::InvalidPrefix6(prefix_text.to_owned()))?;

        Ok(Self {
            address,
            prefix_length,
        })
    }
}

impl fmt::Display for Ipv6Interface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix_length)
    }
}

/// A network of either family: what a peer's allowed addresses are made of.
///
/// Text with a `:` in its address is read as IPv6, anything else as IPv4.
/// An address of one family is never inside a network of the other, and two
/// networks of different families never overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    /// An IPv4 network.
    V4(Ipv4Cidr),
    /// An IPv6 network.
    V6(Ipv6Cidr),
}

impl IpCidr {
    /// Returns true when `address` lies inside this network.
    pub fn contains(&self, address: impl Into<IpAddr>) -> bool {
        match (self, address.into()) {
            (Self::V4(network), IpAddr::V4(address)) => network.contains(address),
            (Self::V6(network), IpAddr::V6(address)) => network.contains(address),
            _ => false,
        }
    }

    /// Returns the network's base address.
    pub const fn network(&self) -> IpAddr {
        match self {
            Self::V4(network) => IpAddr::V4(network.network()),
            Self::V6(network) => IpAddr::V6(network.network()),
        }
    }

    /// Returns how many leading bits identify the network.
    pub const fn prefix_length(&self) -> u8 {
        match self {
            Self::V4(network) => network.prefix_length(),
            Self::V6(network) => network.prefix_length(),
        }
    }

    /// Returns true for an IPv4 network.
    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// Returns true for an IPv6 network.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns true when the two networks share at least one address.
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(one), Self::V4(other)) => one.overlaps(other),
            (Self::V6(one), Self::V6(other)) => one.overlaps(other),
            _ => false,
        }
    }
}

impl From<Ipv4Cidr> for IpCidr {
    fn from(network: Ipv4Cidr) -> Self {
        Self::V4(network)
    }
}

impl From<Ipv6Cidr> for IpCidr {
    fn from(network: Ipv6Cidr) -> Self {
        Self::V6(network)
    }
}

impl FromStr for IpCidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let address = text.split_once('/').map_or(text, |(address, _)| address);

        if address.contains(':') {
            text.parse().map(Self::V6)
        } else {
            text.parse().map(Self::V4)
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(network) => network.fmt(formatter),
            Self::V6(network) => network.fmt(formatter),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{CidrError, Ipv4Cidr, Ipv4Interface};

    fn cidr(text: &str) -> Ipv4Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn contains_addresses_inside_the_network() {
        let network = cidr("10.200.4.0/24");

        assert!(network.contains(Ipv4Addr::new(10, 200, 4, 0)));
        assert!(network.contains(Ipv4Addr::new(10, 200, 4, 2)));
        assert!(network.contains(Ipv4Addr::new(10, 200, 4, 255)));
    }

    #[test]
    fn excludes_addresses_outside_the_network() {
        let network = cidr("10.200.4.0/24");

        assert!(!network.contains(Ipv4Addr::new(10, 200, 5, 2)));
        assert!(!network.contains(Ipv4Addr::new(10, 210, 0, 1)));
    }

    #[test]
    fn a_slash_32_contains_exactly_one_address() {
        let network = cidr("10.210.0.1/32");

        assert!(network.contains(Ipv4Addr::new(10, 210, 0, 1)));
        assert!(!network.contains(Ipv4Addr::new(10, 210, 0, 2)));
    }

    #[test]
    fn a_slash_0_contains_every_address() {
        let network = cidr("0.0.0.0/0");

        assert!(network.contains(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(network.contains(Ipv4Addr::new(255, 255, 255, 255)));
    }

    #[test]
    fn displays_in_cidr_notation() {
        assert_eq!(cidr("10.200.4.0/24").to_string(), "10.200.4.0/24");
    }

    #[test]
    fn rejects_signed_prefix_lengths() {
        assert!("10.0.0.0/+8".parse::<Ipv4Cidr>().is_err());
        assert!("10.0.0.1/+8".parse::<Ipv4Interface>().is_err());
        assert!("fd00::/+64".parse::<super::Ipv6Cidr>().is_err());
        assert!("fd00::1/+64".parse::<super::Ipv6Interface>().is_err());
    }

    #[test]
    fn rejects_text_without_a_prefix() {
        assert_eq!(
            "10.200.4.0".parse::<Ipv4Cidr>(),
            Err(CidrError::MissingPrefix)
        );
    }

    #[test]
    fn rejects_an_invalid_address() {
        assert_eq!(
            "10.200.4.300/24".parse::<Ipv4Cidr>(),
            Err(CidrError::InvalidAddress("10.200.4.300".to_owned()))
        );
    }

    #[test]
    fn rejects_a_prefix_above_32() {
        assert_eq!(
            "10.200.4.0/33".parse::<Ipv4Cidr>(),
            Err(CidrError::InvalidPrefix("33".to_owned()))
        );
    }

    #[test]
    fn rejects_host_bits_beyond_the_prefix() {
        assert_eq!(
            "10.200.4.7/24".parse::<Ipv4Cidr>(),
            Err(CidrError::HostBitsSet {
                address: Ipv4Addr::new(10, 200, 4, 7).into(),
                prefix_length: 24,
            })
        );
    }

    #[test]
    fn overlap_is_detected_in_both_directions() {
        assert!(cidr("10.0.0.0/8").overlaps(&cidr("10.210.0.0/24")));
        assert!(cidr("10.210.0.0/24").overlaps(&cidr("10.0.0.0/8")));
        assert!(cidr("10.210.0.2/32").overlaps(&cidr("10.210.0.2/32")));
        assert!(cidr("0.0.0.0/0").overlaps(&cidr("192.168.1.0/24")));
    }

    #[test]
    fn disjoint_networks_do_not_overlap() {
        assert!(!cidr("10.210.0.2/32").overlaps(&cidr("10.210.0.3/32")));
        assert!(!cidr("10.210.0.0/24").overlaps(&cidr("10.210.1.0/24")));
        assert!(!cidr("10.0.0.0/8").overlaps(&cidr("192.168.0.0/16")));
    }

    #[test]
    fn exposes_network_and_prefix() {
        let network = cidr("10.200.4.0/24");

        assert_eq!(network.network(), Ipv4Addr::new(10, 200, 4, 0));
        assert_eq!(network.prefix_length(), 24);
    }

    #[test]
    fn interface_keeps_its_host_bits_and_knows_its_network() {
        let interface: Ipv4Interface = "10.210.0.2/24".parse().unwrap();

        assert_eq!(interface.address(), Ipv4Addr::new(10, 210, 0, 2));
        assert_eq!(interface.prefix_length(), 24);
        assert_eq!(interface.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(interface.network(), cidr("10.210.0.0/24"));
        assert_eq!(interface.to_string(), "10.210.0.2/24");
    }

    #[test]
    fn interface_netmask_covers_the_extremes() {
        let parse = |text: &str| text.parse::<Ipv4Interface>().unwrap();

        assert_eq!(parse("10.0.0.1/0").netmask(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(
            parse("10.0.0.1/20").netmask(),
            Ipv4Addr::new(255, 255, 240, 0)
        );
        assert_eq!(
            parse("10.0.0.1/32").netmask(),
            Ipv4Addr::new(255, 255, 255, 255)
        );
    }

    #[test]
    fn network_and_broadcast_addresses_are_not_usable_hosts() {
        let usable = |text: &str| text.parse::<Ipv4Interface>().unwrap().is_usable_host();

        assert!(usable("10.210.0.1/24"));
        assert!(usable("10.210.0.254/24"));
        assert!(!usable("10.210.0.0/24"));
        assert!(!usable("10.210.0.255/24"));
        assert!(!usable("10.210.0.4/30"));
        assert!(!usable("10.210.0.7/30"));
        // Point-to-point and single-address networks have no reserved addresses.
        assert!(usable("10.210.0.0/31"));
        assert!(usable("10.210.0.1/31"));
        assert!(usable("10.210.0.5/32"));
    }

    #[test]
    fn interface_rejects_malformed_text() {
        assert_eq!(
            "10.210.0.2".parse::<Ipv4Interface>(),
            Err(CidrError::MissingPrefix)
        );
        assert_eq!(
            "10.210.0.2/40".parse::<Ipv4Interface>(),
            Err(CidrError::InvalidPrefix("40".to_owned()))
        );
        assert_eq!(
            "ten/24".parse::<Ipv4Interface>(),
            Err(CidrError::InvalidAddress("ten".to_owned()))
        );
    }

    #[test]
    fn ipv6_networks_parse_contain_and_print() {
        let network: super::Ipv6Cidr = "fd00:210::/64".parse().unwrap();

        assert!(network.contains("fd00:210::7".parse().unwrap()));
        assert!(network.contains("fd00:210:0:0:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!network.contains("fd00:211::7".parse().unwrap()));
        assert_eq!(network.prefix_length(), 64);
        assert_eq!(network.to_string(), "fd00:210::/64");

        let everything: super::Ipv6Cidr = "::/0".parse().unwrap();
        let one: super::Ipv6Cidr = "2001:db8::1/128".parse().unwrap();

        assert!(everything.contains("2001:db8::1".parse().unwrap()));
        assert!(one.contains("2001:db8::1".parse().unwrap()));
        assert!(!one.contains("2001:db8::2".parse().unwrap()));
        assert!(everything.overlaps(&one) && one.overlaps(&everything));
        assert!(!network.overlaps(&one));
    }

    #[test]
    fn malformed_ipv6_networks_say_what_is_wrong() {
        let parse = |text: &str| text.parse::<super::Ipv6Cidr>().unwrap_err();

        assert_eq!(parse("fd00::1"), CidrError::MissingPrefix);
        assert_eq!(
            parse("fd00::g/64"),
            CidrError::InvalidAddress6("fd00::g".to_owned())
        );
        assert_eq!(
            parse("fd00::/129"),
            CidrError::InvalidPrefix6("129".to_owned())
        );
        assert_eq!(
            parse("fd00::1/64"),
            CidrError::HostBitsSet {
                address: "fd00::1".parse().unwrap(),
                prefix_length: 64,
            }
        );
        assert_eq!(
            parse("fd00::/x").to_string(),
            "\"x\" is not a prefix length from 0 to 128"
        );
        assert_eq!(
            parse("10.0.0.0/8").to_string(),
            "\"10.0.0.0\" is not an IPv6 address"
        );
    }

    #[test]
    fn a_network_of_either_family_is_told_apart_by_its_address() {
        let four: super::IpCidr = "10.210.0.0/24".parse().unwrap();
        let six: super::IpCidr = "fd00:210::/64".parse().unwrap();

        assert!(four.is_ipv4() && !four.is_ipv6());
        assert!(six.is_ipv6() && !six.is_ipv4());
        assert_eq!(four, super::IpCidr::V4(cidr("10.210.0.0/24")));
        assert_eq!(four.to_string(), "10.210.0.0/24");
        assert_eq!(six.to_string(), "fd00:210::/64");
        assert_eq!((four.prefix_length(), six.prefix_length()), (24, 64));
        assert_eq!(six.network().to_string(), "fd00:210::");

        // Each error is its own family's.
        assert_eq!(
            "10.0.0.0/33".parse::<super::IpCidr>(),
            Err(CidrError::InvalidPrefix("33".to_owned()))
        );
        assert_eq!(
            "fd00::/129".parse::<super::IpCidr>(),
            Err(CidrError::InvalidPrefix6("129".to_owned()))
        );
        assert_eq!(
            "fd00::".parse::<super::IpCidr>(),
            Err(CidrError::MissingPrefix)
        );
    }

    #[test]
    fn the_families_never_contain_or_overlap_each_other() {
        let four: super::IpCidr = "0.0.0.0/0".parse().unwrap();
        let six: super::IpCidr = "::/0".parse().unwrap();

        assert!(four.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!four.contains("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap()));
        assert!(six.contains("2001:db8::1".parse::<std::net::IpAddr>().unwrap()));
        assert!(!six.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!four.overlaps(&six) && !six.overlaps(&four));
        assert!(four.overlaps(&"10.0.0.0/8".parse().unwrap()));
    }
}
