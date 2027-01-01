//! Where a server is reached: an address, or a name that stands for one.
//!
//! A name is for a server whose address is not fixed, such as one at home
//! behind a provider that changes it, kept findable by a dynamic DNS name.
//! The name is only text here. Looking it up is I/O and belongs to whoever
//! starts the tunnel; see `quantunnel_daemon::runtime::resolve`.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::{error::Error, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest host name the domain name system carries.
pub const MAX_HOST_LENGTH: usize = 253;

/// Longest single label of a host name.
pub const MAX_LABEL_LENGTH: usize = 63;

/// A UDP destination: an address and port, or a host name and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ServerAddress {
    /// An address, used as it is.
    Address(SocketAddr),
    /// A name, looked up each time a tunnel starts.
    Name {
        /// The host name, in lower case.
        host: String,
        /// The UDP port.
        port: u16,
    },
}

/// Why text is not an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddressError(String);

impl fmt::Display for ServerAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ServerAddressError {}

/// Checks a host name and returns it in lower case.
fn host_name(text: &str) -> Result<String, ServerAddressError> {
    let refuse = |reason: &str| Err(ServerAddressError(format!("{text:?} {reason}")));
    // A name may be written with the root's dot at its end.
    let name = text.strip_suffix('.').unwrap_or(text);

    if name.is_empty() {
        return refuse("is not a host name");
    }

    if name.len() > MAX_HOST_LENGTH {
        return refuse("is longer than a host name can be");
    }

    for label in name.split('.') {
        let acceptable = !label.is_empty()
            && label.len() <= MAX_LABEL_LENGTH
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-');

        if !acceptable {
            return refuse(
                "is not a host name: its parts are letters, digits and '-', separated by '.'",
            );
        }
    }

    // A last part of digits only is how an address ends, never a name:
    // "10.0.0" or "300.1.2.3" is a mistyped address.
    if name
        .rsplit('.')
        .next()
        .is_some_and(|last| last.chars().all(|character| character.is_ascii_digit()))
    {
        return refuse("is neither an IP address nor a host name");
    }

    Ok(name.to_ascii_lowercase())
}

impl ServerAddress {
    /// A host name and port. The name is checked and put in lower case.
    pub fn name(host: &str, port: u16) -> Result<Self, ServerAddressError> {
        Ok(Self::Name {
            host: host_name(host)?,
            port,
        })
    }

    /// Reads text in which the port may be left out: `203.0.113.10`,
    /// `203.0.113.10:51820`, `vpn.example.com`, `vpn.example.com:51820`, or
    /// an IPv6 address in brackets with a port. Without one, `port` is used.
    pub fn parse_with_port(text: &str, port: u16) -> Result<Self, ServerAddressError> {
        if let Ok(address) = text.parse::<IpAddr>() {
            return Ok(Self::Address(SocketAddr::new(address, port)));
        }

        if text.parse::<SocketAddr>().is_ok() || text.contains(':') {
            return text.parse();
        }

        Self::name(text, port)
    }

    /// The UDP port.
    pub const fn port(&self) -> u16 {
        match self {
            Self::Address(address) => address.port(),
            Self::Name { port, .. } => *port,
        }
    }

    /// The address, when this is one and not a name.
    pub const fn address(&self) -> Option<SocketAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Name { .. } => None,
        }
    }

    /// The host name, when this is one and not an address.
    pub fn host(&self) -> Option<&str> {
        match self {
            Self::Address(_) => None,
            Self::Name { host, .. } => Some(host),
        }
    }

    /// Whether this is an IPv6 address. A name is not: which family it
    /// stands for is known only once it has been looked up.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::Address(address) if address.is_ipv6())
    }
}

impl From<SocketAddr> for ServerAddress {
    fn from(address: SocketAddr) -> Self {
        Self::Address(address)
    }
}

impl FromStr for ServerAddress {
    type Err = ServerAddressError;

    /// Reads `address:port` or `name:port`. The port is required.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(address) = text.parse::<SocketAddr>() {
            return Ok(Self::Address(address));
        }

        let Some((host, port)) = text.rsplit_once(':') else {
            return Err(ServerAddressError(format!(
                "{text:?} has no port; write it as {text}:51820"
            )));
        };

        // What is left of an address that did not parse above.
        if host.contains(':') || host.contains('[') {
            return Err(ServerAddressError(format!(
                "{text:?} is not an address and port; an IPv6 address goes in brackets, as \
                 in [2001:db8::1]:51820"
            )));
        }

        let port = port
            .parse()
            .ok()
            .filter(|_| !port.starts_with('+'))
            .ok_or_else(|| ServerAddressError(format!("{port:?} in {text:?} is not a port")))?;

        Self::name(host, port)
    }
}

impl fmt::Display for ServerAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => write!(formatter, "{address}"),
            Self::Name { host, port } => write!(formatter, "{host}:{port}"),
        }
    }
}

impl Serialize for ServerAddress {
    /// As the text it is written as, which for an address is what a
    /// `SocketAddr` serializes to.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ServerAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::ServerAddress;

    fn name(host: &str, port: u16) -> ServerAddress {
        ServerAddress::Name {
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn an_address_and_port_is_an_address() {
        let v4: ServerAddress = "203.0.113.10:51820".parse().unwrap();
        let v6: ServerAddress = "[2001:db8::1]:51820".parse().unwrap();

        assert_eq!(v4.address(), Some("203.0.113.10:51820".parse().unwrap()));
        assert_eq!(v4.host(), None);
        assert!(!v4.is_ipv6());
        assert!(v6.is_ipv6());
        assert_eq!(v6.port(), 51820);
        assert_eq!(v4.to_string(), "203.0.113.10:51820");
        assert_eq!(v6.to_string(), "[2001:db8::1]:51820");
    }

    #[test]
    fn a_name_and_port_is_a_name_in_lower_case() {
        let endpoint: ServerAddress = "VPN.Example.com:51820".parse().unwrap();

        assert_eq!(endpoint, name("vpn.example.com", 51820));
        assert_eq!(endpoint.address(), None);
        assert_eq!(endpoint.host(), Some("vpn.example.com"));
        assert_eq!(endpoint.port(), 51820);
        assert!(!endpoint.is_ipv6());
        assert_eq!(endpoint.to_string(), "vpn.example.com:51820");

        // One part is a name too, as on a home network.
        assert_eq!(
            "nas:51820".parse::<ServerAddress>().unwrap(),
            name("nas", 51820)
        );
        // And the root's dot is dropped.
        assert_eq!(
            "vpn.example.com.:1".parse::<ServerAddress>().unwrap(),
            name("vpn.example.com", 1)
        );
        assert_eq!(
            "my-home.dyn-dns.example:443"
                .parse::<ServerAddress>()
                .unwrap(),
            name("my-home.dyn-dns.example", 443)
        );
    }

    #[test]
    fn what_is_neither_is_refused_with_the_reason() {
        let reason = |text: &str| text.parse::<ServerAddress>().unwrap_err().to_string();

        assert!(reason("vpn.example.com").contains("has no port"));
        assert!(reason("203.0.113.10").contains("has no port"));
        assert!(reason("vpn.example.com:+80").contains("is not a port"));
        assert!(reason("vpn.example.com:port").contains("is not a port"));
        assert!(reason("vpn.example.com:70000").contains("is not a port"));
        assert!(reason("2001:db8::1:51820").contains("goes in brackets"));
        assert!(reason(":51820").contains("is not a host name"));
        assert!(reason("vpn..example.com:1").contains("is not a host name"));
        assert!(reason("-vpn.example.com:1").contains("is not a host name"));
        assert!(reason("vpn-.example.com:1").contains("is not a host name"));
        assert!(reason("vpn_1.example.com:1").contains("is not a host name"));
        assert!(reason("vpn example.com:1").contains("is not a host name"));
        assert!(reason("http://vpn.example.com:1").contains("goes in brackets"));
        assert!(reason(&format!("{}.com:1", "a".repeat(64))).contains("is not a host name"));
        assert!(reason(&format!("{}:1", "a.".repeat(127) + "com")).contains("longer"));
        // Mistyped addresses are not taken for names.
        assert!(reason("203.0.113:51820").contains("neither an IP address nor a host name"));
        assert!(reason("300.1.2.3:51820").contains("neither an IP address nor a host name"));
    }

    #[test]
    fn the_port_may_be_left_out_where_one_is_known() {
        let read = |text: &str| ServerAddress::parse_with_port(text, 51820).unwrap();

        assert_eq!(read("203.0.113.10").to_string(), "203.0.113.10:51820");
        assert_eq!(read("203.0.113.10:4000").to_string(), "203.0.113.10:4000");
        assert_eq!(read("2001:db8::1").to_string(), "[2001:db8::1]:51820");
        assert_eq!(read("[2001:db8::1]:4000").to_string(), "[2001:db8::1]:4000");
        assert_eq!(read("vpn.example.com"), name("vpn.example.com", 51820));
        assert_eq!(read("vpn.example.com:4000"), name("vpn.example.com", 4000));

        assert!(ServerAddress::parse_with_port("vpn example", 1).is_err());
        assert!(ServerAddress::parse_with_port("203.0.113", 1).is_err());
        assert!(ServerAddress::parse_with_port("vpn.example.com:x", 1).is_err());
    }

    #[test]
    fn it_is_serialized_as_its_text() {
        let address: ServerAddress = "203.0.113.10:51820".parse().unwrap();
        let named = name("vpn.example.com", 51820);

        assert_eq!(
            serde_json::to_string(&address).unwrap(),
            "\"203.0.113.10:51820\""
        );
        // What a SocketAddr was written as before is still read.
        let socket: std::net::SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let written = serde_json::to_string(&socket).unwrap();

        assert_eq!(
            serde_json::from_str::<ServerAddress>(&written).unwrap(),
            address
        );
        assert_eq!(
            serde_json::from_str::<ServerAddress>("\"vpn.example.com:51820\"").unwrap(),
            named
        );
        assert!(serde_json::from_str::<ServerAddress>("\"vpn.example.com\"").is_err());
    }
}
