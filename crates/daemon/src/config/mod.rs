//! What one tunnel process is told to do.
//!
//! `Config` is a plain value. A program that embeds the tunnel can build
//! one in code; the `quantunnel` binary builds one from a TOML file with
//! `Config::load`. Either way `Config::validate` applies the same rules
//! before a socket or a device is opened, and every error names the key
//! that caused it.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::{error::Error, fmt, io};

use crate::net::cidr::{IpCidr, Ipv4Interface, Ipv6Interface};
use crate::net::server_address::ServerAddress;

mod expiry;
mod file;

pub use expiry::{Expiry, ExpiryError};

/// Interface name used when a configuration does not choose one.
pub const DEFAULT_INTERFACE_NAME: &str = "qtun0";

/// The size of the largest packet the tunnel carries, when the configuration
/// does not say.
///
/// Around each inner packet go the datagram header (16 bytes), the
/// authentication tag (16), UDP (8) and the outer IP header (20 for IPv4,
/// 40 for IPv6). With this default the largest datagram sent is 1440 bytes
/// over IPv4 and 1460 over IPv6, which fits the paths that are smaller than
/// Ethernet's 1500: PPPoE lines, mobile networks, and tunnels inside
/// tunnels. A datagram that does not fit its path is fragmented or dropped,
/// and dropped silently where the message that says so is filtered.
pub const DEFAULT_MTU: u16 = 1380;

/// The smallest `interface.mtu`: what every IPv4 host must be able to
/// receive.
pub const MIN_MTU: u16 = 576;

/// The largest `interface.mtu`: what fills a 1500-byte path over IPv4
/// exactly.
pub const MAX_MTU: u16 = 1440;

/// The smallest `interface.mtu` of a tunnel that carries IPv6: what every
/// IPv6 link must be able to carry.
pub const MIN_IPV6_MTU: u16 = 1280;

/// Longest interface name Linux accepts, not counting the terminator.
pub const MAX_INTERFACE_NAME_LENGTH: usize = 15;

/// Why a configuration could not be used.
#[derive(Debug)]
pub enum ConfigError {
    /// The configuration file could not be read.
    Read {
        /// File that was being read.
        path: PathBuf,
        /// What the operating system reported.
        source: io::Error,
    },
    /// The file is not valid TOML or has a key this version does not know.
    Syntax(String),
    /// A value is missing, malformed, or conflicts with another.
    Invalid {
        /// The offending key, such as `interface.address` or `peer[1].name`.
        key: String,
        /// What is wrong with it.
        reason: String,
    },
}

impl ConfigError {
    pub(crate) fn invalid(key: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Invalid {
            key: key.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(formatter, "could not read {}: {source}", path.display())
            }
            Self::Syntax(message) => write!(formatter, "{message}"),
            Self::Invalid { key, reason } => write!(formatter, "{key}: {reason}"),
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Syntax(_) | Self::Invalid { .. } => None,
        }
    }
}

/// The complete configuration of one tunnel process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The local interface, identity, and UDP socket.
    pub interface: InterfaceConfig,
    /// Whether this process is a client or a server, and its peers.
    pub role: RoleConfig,
}

/// The local end of the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Name of the network interface to create.
    pub name: String,
    /// Address of this host inside the tunnel, with its network size.
    pub address: Ipv4Interface,
    /// This host's IPv6 address inside the tunnel, with its network size.
    /// With none the tunnel carries IPv4 only.
    pub address6: Option<Ipv6Interface>,
    /// File holding this host's private identity.
    pub private_key: PathBuf,
    /// Local UDP address to bind.
    pub listen: SocketAddr,
    /// Unix socket on which the running tunnel answers `quantunnel status`;
    /// none if unset.
    pub status_socket: Option<PathBuf>,
    /// The size of the largest packet the tunnel carries, between
    /// [`MIN_MTU`] and [`MAX_MTU`]; [`DEFAULT_MTU`] unless a path needs
    /// otherwise.
    pub mtu: u16,
}

/// The two kinds of tunnel process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleConfig {
    /// Initiates handshakes with one server.
    Client(ClientConfig),
    /// Answers handshakes from configured peers.
    Server(ServerConfig),
}

impl RoleConfig {
    /// Returns `"client"` or `"server"`.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Client(_) => "client",
            Self::Server(_) => "server",
        }
    }
}

/// What a client needs beyond its interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// The one server this client connects to.
    pub server: RemoteServer,
    /// Route every IPv4 destination through the tunnel, and every IPv6
    /// destination too when the tunnel carries IPv6 to everywhere: see
    /// [`full_tunnel_ipv6`](Self::full_tunnel_ipv6).
    pub full_tunnel: bool,
    /// Resolvers that receive every DNS query through the tunnel.
    pub dns: Vec<Ipv4Addr>,
    /// Reject IPv6 leaving the host by anything but the tunnel while it is
    /// up. Without this, IPv6 the tunnel does not carry goes around it.
    pub block_ipv6: bool,
    /// Let nothing leave the host except through the tunnel, and keep it
    /// that way if the tunnel process dies.
    pub kill_switch: bool,
    /// With the kill switch on, keep private IPv4 networks reachable
    /// outside the tunnel.
    pub allow_lan: bool,
    /// Opt-in secondary route for renewal of an established session.
    pub renewal: Option<Box<RenewalConfig>>,
}

/// An operator-approved interface and directional UDP payload limits in bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalPath {
    /// Linux network device name.
    pub interface: String,
    /// Maximum UDP payload towards the server.
    pub up: u16,
    /// Maximum UDP payload from the server.
    pub down: u16,
}

/// Two fixed paths to the same pinned server. The initial handshake uses the primary.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalConfig {
    /// Data, confirmation and fallback route.
    pub primary: RenewalPath,
    /// Authorized secondary route for handshake datagrams.
    pub auxiliary: RenewalPath,
}

impl RenewalConfig {
    /// Select a plan that also fits a challenged hello, using UDP payload limits.
    pub fn plan(&self) -> Option<crate::tunnel::renewal::RenewalPlan> {
        use crate::tunnel::renewal::{Capacity, RenewalPlan};
        let limits = |p: &RenewalPath| Capacity {
            up: p.up.into(),
            down: p.down.into(),
        };
        RenewalPlan::choose(limits(&self.primary), Some(limits(&self.auxiliary)))
    }

    fn validate(&self, tun: &InterfaceConfig) -> Result<(), ConfigError> {
        let invalid = |reason| ConfigError::invalid("client.renewal", reason);
        if !tun.listen.is_ipv4() {
            return Err(invalid("requires an IPv4 transport"));
        }
        if self.primary.interface == self.auxiliary.interface {
            return Err(invalid("primary and auxiliary interfaces must differ"));
        }
        for path in [&self.primary, &self.auxiliary] {
            let name = path.interface.as_str();
            if name == tun.name || name == "lo" || !valid_interface_name(name) {
                return Err(invalid(
                    "choose physical interface names distinct from loopback and the tunnel",
                ));
            }
            if !(1..=65507).contains(&path.up) || !(1..=65507).contains(&path.down) {
                return Err(invalid(
                    "UDP payload limits must be between 1 and 65507 bytes",
                ));
            }
        }
        // An inner packet on the primary also needs a header and authentication tag.
        let overhead = quantunnel_tunnel::wire::header::HEADER_SIZE
            + crate::crypto::packet_crypto::AUTHENTICATION_TAG_LENGTH;
        if usize::from(self.primary.up.min(self.primary.down)) < usize::from(tun.mtu) + overhead {
            return Err(invalid(
                "primary limits must fit interface.mtu plus 32 bytes",
            ));
        }
        self.plan()
            .ok_or_else(|| invalid("no plan fits the handshake including a cookie retry"))?;
        Ok(())
    }
}

fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_INTERFACE_NAME_LENGTH
        && !matches!(name, "." | "..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The server as a client sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteServer {
    /// File holding the server's pinned public identity.
    pub public_key: PathBuf,
    /// Where the server is reached over UDP: an address, or a host name
    /// that is looked up each time the tunnel starts.
    pub endpoint: ServerAddress,
    /// Inner source networks the server may send from, IPv4 or IPv6.
    pub allowed_ips: Vec<IpCidr>,
}

/// What a server needs beyond its interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Every peer allowed to connect.
    pub peers: Vec<PeerConfig>,
    /// Where devices reach this server from outside, which is what an
    /// invite tells them. Needed when it differs from `interface.listen`:
    /// a server that listens on every address, or one behind an address
    /// translation, as most rented machines are.
    pub endpoint: Option<ServerAddress>,
    /// Pass the peers' traffic on to other networks under the server's own
    /// address, which is what a full tunnel needs from its server. The
    /// server turns on IPv4 forwarding and installs the translation while
    /// it runs.
    pub nat: bool,
}

/// One client as a server sees it.
///
/// There is no address here. A server learns where a peer is from the
/// datagrams the peer sends, and follows it when it moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    /// A label for logs; unique among the server's peers.
    pub name: String,
    /// File holding the peer's pinned public identity.
    pub public_key: PathBuf,
    /// Inner networks that belong to this peer, IPv4 or IPv6: it may send
    /// from them, and packets addressed to them are sent to it.
    pub allowed_ips: Vec<IpCidr>,
    /// When the server stops serving this peer; `None` for never. A peer
    /// whose time is up stays in the configuration and is not enrolled.
    pub expires: Option<Expiry>,
}

/// Rejects an endpoint nobody could send a datagram to.
fn validate_endpoint(key: &str, endpoint: &ServerAddress) -> Result<(), ConfigError> {
    if endpoint.port() == 0 {
        return Err(ConfigError::invalid(key, "port 0 is not a destination"));
    }

    if let Some(address) = endpoint.address()
        && address.ip().is_unspecified()
    {
        return Err(ConfigError::invalid(
            key,
            format!("{} is not a destination address", address.ip()),
        ));
    }

    Ok(())
}

fn validate_allowed_ips(
    key: &str,
    allowed_ips: &[IpCidr],
    interface: &InterfaceConfig,
) -> Result<(), ConfigError> {
    if allowed_ips.is_empty() {
        return Err(ConfigError::invalid(
            key,
            "at least one network is required; with none, every inner packet from the peer \
             would be dropped",
        ));
    }

    // Without an IPv6 address the interface would never see such a packet.
    if interface.address6.is_none()
        && let Some(network) = allowed_ips.iter().find(|network| network.is_ipv6())
    {
        return Err(ConfigError::invalid(
            key,
            format!(
                "{network} is an IPv6 network, and this tunnel carries IPv4 only; give it an \
                 IPv6 address with interface.address6"
            ),
        ));
    }

    Ok(())
}

/// Requires the local socket and the remote address to be the same IP
/// version. A host name is looked up in the local socket's version when the
/// tunnel starts, so there is nothing to compare yet.
fn validate_same_family(
    key: &str,
    listen: SocketAddr,
    endpoint: &ServerAddress,
) -> Result<(), ConfigError> {
    let Some(endpoint) = endpoint.address() else {
        return Ok(());
    };

    if listen.is_ipv4() != endpoint.is_ipv4() {
        return Err(ConfigError::invalid(
            key,
            format!("{endpoint} and interface.listen {listen} must both be IPv4 or both be IPv6"),
        ));
    }

    Ok(())
}

impl InterfaceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let name = &self.name;

        if name.is_empty() || name.len() > MAX_INTERFACE_NAME_LENGTH {
            return Err(ConfigError::invalid(
                "interface.name",
                format!("must be 1 to {MAX_INTERFACE_NAME_LENGTH} characters"),
            ));
        }

        if !valid_interface_name(name) {
            return Err(ConfigError::invalid(
                "interface.name",
                "may contain only letters, digits, '_', '-' and '.'",
            ));
        }

        if self.address.prefix_length() == 0 {
            return Err(ConfigError::invalid(
                "interface.address",
                "a /0 network would claim every address",
            ));
        }

        if let Some(address6) = &self.address6 {
            let address = address6.address();

            if address6.prefix_length() == 0 {
                return Err(ConfigError::invalid(
                    "interface.address6",
                    "a /0 network would claim every address",
                ));
            }

            if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
                return Err(ConfigError::invalid(
                    "interface.address6",
                    format!("{address} is not an address a host can have"),
                ));
            }

            if self.mtu < MIN_IPV6_MTU {
                return Err(ConfigError::invalid(
                    "interface.mtu",
                    format!(
                        "must be at least {MIN_IPV6_MTU} for a tunnel with interface.address6: \
                         IPv6 does not run over smaller packets"
                    ),
                ));
            }
        }

        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(ConfigError::invalid(
                "interface.mtu",
                format!(
                    "must be from {MIN_MTU} to {MAX_MTU}; {DEFAULT_MTU} suits nearly every \
                     connection"
                ),
            ));
        }

        if !self.address.is_usable_host() {
            return Err(ConfigError::invalid(
                "interface.address",
                format!(
                    "{} is the network or broadcast address of {}",
                    self.address.address(),
                    self.address.network()
                ),
            ));
        }

        if self.private_key.as_os_str().is_empty() {
            return Err(ConfigError::invalid("interface.private_key", "is empty"));
        }

        if self
            .status_socket
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(ConfigError::invalid(
                "interface.status_socket",
                "is empty; leave the key out to run without a status socket",
            ));
        }

        Ok(())
    }
}

impl ClientConfig {
    /// Whether a full tunnel takes IPv6 as well as IPv4: it does when the
    /// interface has an IPv6 address and the server may send from every
    /// IPv6 address, which is `::/0` in its `allowed_ips`.
    pub fn full_tunnel_ipv6(&self, interface: &InterfaceConfig) -> bool {
        self.full_tunnel
            && interface.address6.is_some()
            && self.server.allowed_ips.iter().any(
                |network| matches!(network, IpCidr::V6(network) if network.prefix_length() == 0),
            )
    }

    fn validate(&self, interface: &InterfaceConfig) -> Result<(), ConfigError> {
        if self.server.public_key.as_os_str().is_empty() {
            return Err(ConfigError::invalid("peer.public_key", "is empty"));
        }

        validate_endpoint("peer.endpoint", &self.server.endpoint)?;
        validate_same_family("peer.endpoint", interface.listen, &self.server.endpoint)?;
        if let Some(paths) = &self.renewal {
            paths.validate(interface)?;
        }
        validate_allowed_ips("peer.allowed_ips", &self.server.allowed_ips, interface)?;

        // A name is looked up as IPv4 on an IPv4 socket, so the socket is
        // what decides.
        if self.full_tunnel && (self.server.endpoint.is_ipv6() || !interface.listen.is_ipv4()) {
            return Err(ConfigError::invalid(
                "client.full_tunnel",
                "requires an IPv4 peer.endpoint",
            ));
        }

        if !self.dns.is_empty() && !self.full_tunnel {
            return Err(ConfigError::invalid(
                "client.dns",
                "requires client.full_tunnel = true, otherwise queries to these resolvers \
                 could leave outside the tunnel",
            ));
        }

        if let Some(resolver) = self.dns.iter().find(|resolver| resolver.is_unspecified()) {
            return Err(ConfigError::invalid(
                "client.dns",
                format!("{resolver} is not a resolver address"),
            ));
        }

        if self.block_ipv6 && !self.full_tunnel {
            return Err(ConfigError::invalid(
                "client.block_ipv6",
                "requires client.full_tunnel = true; without it IPv4 is not sent through \
                 the tunnel either",
            ));
        }

        if self.kill_switch && !self.full_tunnel {
            return Err(ConfigError::invalid(
                "client.kill_switch",
                "requires client.full_tunnel = true, otherwise it would block everything \
                 that is not addressed to the tunnel network",
            ));
        }

        if self.kill_switch && !self.block_ipv6 {
            return Err(ConfigError::invalid(
                "client.block_ipv6",
                "cannot be false with client.kill_switch = true; the kill switch blocks \
                 IPv6 as well",
            ));
        }

        if self.allow_lan && !self.kill_switch {
            return Err(ConfigError::invalid(
                "client.allow_lan",
                "requires client.kill_switch = true; without a kill switch nothing is \
                 blocked",
            ));
        }

        Ok(())
    }
}

impl ServerConfig {
    fn validate(&self, interface: &InterfaceConfig) -> Result<(), ConfigError> {
        if interface.listen.port() == 0 {
            return Err(ConfigError::invalid(
                "interface.listen",
                "a server needs a fixed port that clients can be given",
            ));
        }

        if let Some(endpoint) = &self.endpoint {
            validate_endpoint("server.endpoint", endpoint)?;
        }

        // No peers is a valid start: devices are invited, and a running
        // server takes them on when it is reloaded.
        for (index, peer) in self.peers.iter().enumerate() {
            let key = |field: &str| format!("peer[{index}].{field}");

            if peer.name.is_empty() {
                return Err(ConfigError::invalid(key("name"), "is empty"));
            }

            if peer.public_key.as_os_str().is_empty() {
                return Err(ConfigError::invalid(key("public_key"), "is empty"));
            }

            validate_allowed_ips(&key("allowed_ips"), &peer.allowed_ips, interface)?;

            for (earlier_index, earlier) in self.peers[..index].iter().enumerate() {
                if earlier.name == peer.name {
                    return Err(ConfigError::invalid(
                        key("name"),
                        format!("{:?} is already used by peer[{earlier_index}]", peer.name),
                    ));
                }

                let overlap = peer.allowed_ips.iter().find_map(|network| {
                    earlier
                        .allowed_ips
                        .iter()
                        .find(|other| network.overlaps(other))
                        .map(|other| (network, other))
                });

                if let Some((network, other)) = overlap {
                    return Err(ConfigError::invalid(
                        key("allowed_ips"),
                        format!(
                            "{network} overlaps {other} of peer[{earlier_index}] ({:?}); an \
                             inner address must belong to exactly one peer",
                            earlier.name
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

impl Config {
    /// Checks every rule that can be checked without touching the system.
    ///
    /// Returns the first problem found. Key files are not opened here; they
    /// are checked when they are loaded.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.interface.validate()?;

        match &self.role {
            RoleConfig::Client(client) => client.validate(&self.interface),
            RoleConfig::Server(server) => server.validate(&self.interface),
        }
    }
}

#[cfg(test)]
mod tests;
