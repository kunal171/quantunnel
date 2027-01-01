//! Longest-prefix lookup from an inner address to whatever owns it.
//!
//! A server uses this in both directions. An outbound inner packet goes to
//! the peer whose allowed networks contain its destination. An inbound inner
//! packet is accepted only if the same lookup on its source leads back to the
//! peer that sent it, which stops one peer from using another's address.
//!
//! IPv4 and IPv6 networks live in one table and never match each other's
//! addresses.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::{error::Error, fmt};

use super::cidr::IpCidr;

/// The network was already in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateNetwork(pub IpCidr);

impl fmt::Display for DuplicateNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} is already routed", self.0)
    }
}

impl Error for DuplicateNetwork {}

/// The networks of one address family, grouped by prefix length and keyed
/// by the bits of their network address.
#[derive(Debug, Clone)]
struct Family<K, T> {
    by_prefix_length: BTreeMap<u8, HashMap<K, T>>,
}

impl<K: Eq + Hash, T> Family<K, T> {
    const fn new() -> Self {
        Self {
            by_prefix_length: BTreeMap::new(),
        }
    }

    /// Adds a network, or gives the value back if it is already there.
    fn insert(&mut self, length: u8, key: K, value: T) -> Result<(), T> {
        let networks = self.by_prefix_length.entry(length).or_default();

        if networks.contains_key(&key) {
            return Err(value);
        }

        networks.insert(key, value);

        Ok(())
    }

    fn remove(&mut self, length: u8, key: &K) -> Option<T> {
        let networks = self.by_prefix_length.get_mut(&length)?;
        let value = networks.remove(key)?;

        // An empty group would still cost every lookup a probe.
        if networks.is_empty() {
            self.by_prefix_length.remove(&length);
        }

        Some(value)
    }

    /// The most specific match; `key_for` clears an address's host bits for
    /// a prefix length.
    fn lookup(&self, key_for: impl Fn(u8) -> K) -> Option<&T> {
        self.by_prefix_length
            .iter()
            .rev()
            .find_map(|(length, networks)| networks.get(&key_for(*length)))
    }
}

/// Maps networks to values and finds the most specific match.
///
/// Networks may nest: with `10.0.0.0/8` and `10.1.0.0/16` both present,
/// `10.1.2.3` belongs to the second. The same network cannot be added twice.
///
/// A lookup costs one hash probe per distinct prefix length of the address's
/// family in the table, which is one or two in a typical configuration,
/// regardless of how many networks there are.
#[derive(Debug, Clone)]
pub struct RoutingTable<T> {
    v4: Family<u32, T>,
    v6: Family<u128, T>,
    count: usize,
}

impl<T> Default for RoutingTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Clears the host bits of an IPv4 address for a prefix of `length` bits.
fn bits4(address: u32, length: u8) -> u32 {
    address
        & u32::MAX
            .checked_shl(32 - u32::from(length))
            .unwrap_or_default()
}

/// Clears the host bits of an IPv6 address for a prefix of `length` bits.
fn bits6(address: u128, length: u8) -> u128 {
    address
        & u128::MAX
            .checked_shl(128 - u32::from(length))
            .unwrap_or_default()
}

impl<T> RoutingTable<T> {
    /// Creates an empty table.
    pub const fn new() -> Self {
        Self {
            v4: Family::new(),
            v6: Family::new(),
            count: 0,
        }
    }

    /// Returns how many networks the table holds.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Reports whether the table holds no network.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Adds `network`. Fails, changing nothing, if it is already present.
    pub fn insert(&mut self, network: impl Into<IpCidr>, value: T) -> Result<(), DuplicateNetwork> {
        let network = network.into();
        let length = network.prefix_length();
        let inserted = match network {
            IpCidr::V4(v4) => self
                .v4
                .insert(length, bits4(v4.network().to_bits(), length), value),
            IpCidr::V6(v6) => self
                .v6
                .insert(length, bits6(v6.network().to_bits(), length), value),
        };

        if inserted.is_err() {
            return Err(DuplicateNetwork(network));
        }

        self.count += 1;

        Ok(())
    }

    /// Removes `network` and returns its value, if it was present.
    ///
    /// Only that exact network is removed, not the networks inside it.
    pub fn remove(&mut self, network: impl Into<IpCidr>) -> Option<T> {
        let network = network.into();
        let length = network.prefix_length();
        let value = match network {
            IpCidr::V4(v4) => self
                .v4
                .remove(length, &bits4(v4.network().to_bits(), length)),
            IpCidr::V6(v6) => self
                .v6
                .remove(length, &bits6(v6.network().to_bits(), length)),
        }?;

        self.count -= 1;

        Some(value)
    }

    /// Returns the value of the most specific network containing `address`.
    pub fn lookup(&self, address: impl Into<IpAddr>) -> Option<&T> {
        match address.into() {
            IpAddr::V4(address) => self.v4.lookup(|length| bits4(address.to_bits(), length)),
            IpAddr::V6(address) => self.v6.lookup(|length| bits6(address.to_bits(), length)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{DuplicateNetwork, RoutingTable};
    use crate::net::cidr::Ipv4Cidr;

    fn network(text: &str) -> Ipv4Cidr {
        text.parse().unwrap()
    }

    fn address(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn empty_table_matches_nothing() {
        let table = RoutingTable::<u8>::new();

        assert!(table.is_empty());
        assert_eq!(table.lookup(address("10.0.0.1")), None);
    }

    #[test]
    fn host_routes_match_exactly_one_address() {
        let mut table = RoutingTable::new();

        table.insert(network("10.210.0.2/32"), "laptop").unwrap();
        table.insert(network("10.210.0.3/32"), "phone").unwrap();

        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup(address("10.210.0.2")), Some(&"laptop"));
        assert_eq!(table.lookup(address("10.210.0.3")), Some(&"phone"));
        assert_eq!(table.lookup(address("10.210.0.4")), None);
    }

    #[test]
    fn the_most_specific_network_wins_whatever_the_insertion_order() {
        let networks = [
            ("0.0.0.0/0", "default"),
            ("10.0.0.0/8", "wide"),
            ("10.1.0.0/16", "narrow"),
            ("10.1.2.3/32", "host"),
        ];

        for reversed in [false, true] {
            let mut table = RoutingTable::new();
            let mut ordered = networks.to_vec();

            if reversed {
                ordered.reverse();
            }

            for (text, name) in ordered {
                table.insert(network(text), name).unwrap();
            }

            assert_eq!(table.lookup(address("10.1.2.3")), Some(&"host"));
            assert_eq!(table.lookup(address("10.1.2.4")), Some(&"narrow"));
            assert_eq!(table.lookup(address("10.2.0.1")), Some(&"wide"));
            assert_eq!(table.lookup(address("192.0.2.1")), Some(&"default"));
        }
    }

    #[test]
    fn network_boundaries_are_respected() {
        let mut table = RoutingTable::new();

        table.insert(network("192.168.4.0/22"), ()).unwrap();

        assert!(table.lookup(address("192.168.3.255")).is_none());
        assert!(table.lookup(address("192.168.4.0")).is_some());
        assert!(table.lookup(address("192.168.7.255")).is_some());
        assert!(table.lookup(address("192.168.8.0")).is_none());
    }

    #[test]
    fn removing_a_network_uncovers_the_wider_one() {
        let mut table = RoutingTable::new();

        table.insert(network("10.0.0.0/8"), "wide").unwrap();
        table.insert(network("10.1.0.0/16"), "narrow").unwrap();

        assert_eq!(table.remove(network("10.1.0.0/16")), Some("narrow"));
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup(address("10.1.2.3")), Some(&"wide"));

        // Removing what is not there changes nothing.
        assert_eq!(table.remove(network("10.1.0.0/16")), None);
        assert_eq!(table.remove(network("10.0.0.0/9")), None);
        assert_eq!(table.len(), 1);

        assert_eq!(table.remove(network("10.0.0.0/8")), Some("wide"));
        assert!(table.is_empty());
        assert_eq!(table.lookup(address("10.1.2.3")), None);

        // A removed network can be added again.
        table.insert(network("10.0.0.0/8"), "again").unwrap();
        assert_eq!(table.lookup(address("10.9.9.9")), Some(&"again"));
    }

    #[test]
    fn the_same_network_cannot_be_added_twice() {
        let mut table = RoutingTable::new();
        let duplicate = network("10.210.0.0/24");

        table.insert(duplicate, 1).unwrap();

        assert_eq!(
            table.insert(duplicate, 2),
            Err(DuplicateNetwork(duplicate.into()))
        );
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup(address("10.210.0.9")), Some(&1));
        assert_eq!(
            DuplicateNetwork(duplicate.into()).to_string(),
            "10.210.0.0/24 is already routed"
        );
    }

    #[test]
    fn ipv6_networks_are_matched_most_specific_first() {
        let mut table = RoutingTable::new();
        let parse = |text: &str| text.parse::<crate::net::cidr::IpCidr>().unwrap();
        let lookup = |table: &RoutingTable<&'static str>, text: &str| -> Option<&'static str> {
            table
                .lookup(text.parse::<std::net::IpAddr>().unwrap())
                .copied()
        };

        table.insert(parse("::/0"), "everything").unwrap();
        table.insert(parse("fd00:210::/64"), "network").unwrap();
        table.insert(parse("fd00:210::2/128"), "host").unwrap();

        assert_eq!(table.len(), 3);
        assert_eq!(lookup(&table, "fd00:210::2"), Some("host"));
        assert_eq!(lookup(&table, "fd00:210::3"), Some("network"));
        assert_eq!(lookup(&table, "2001:db8::1"), Some("everything"));
        assert_eq!(table.remove(parse("fd00:210::/64")), Some("network"));
        assert_eq!(lookup(&table, "fd00:210::3"), Some("everything"));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn an_address_is_only_looked_up_among_networks_of_its_family() {
        let mut table = RoutingTable::new();
        let parse = |text: &str| text.parse::<crate::net::cidr::IpCidr>().unwrap();

        table.insert(parse("0.0.0.0/0"), "four").unwrap();

        assert_eq!(table.lookup(address("192.0.2.1")), Some(&"four"));
        assert_eq!(
            table.lookup("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap()),
            None
        );

        // The same prefix length in the other family is another network.
        table.insert(parse("::/0"), "six").unwrap();

        assert_eq!(
            table.lookup("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap()),
            Some(&"six")
        );
        assert_eq!(table.lookup(address("192.0.2.1")), Some(&"four"));
        assert_eq!(
            table.insert(parse("::/0"), "again"),
            Err(DuplicateNetwork(parse("::/0")))
        );
        assert_eq!(table.remove(parse("0.0.0.0/0")), Some("four"));
        assert_eq!(table.lookup(address("192.0.2.1")), None);
        assert_eq!(table.len(), 1);
    }
}
