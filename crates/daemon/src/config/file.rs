//! Reads a [`Config`] from TOML.
//!
//! Every value is read as text first and parsed here, so that an error can
//! name the key it came from. Unknown keys are errors: a misspelt option
//! must never be silently ignored in a security tool.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::{fmt::Display, fs};

use serde::Deserialize;

use crate::net::server_address::ServerAddress;

use super::{
    ClientConfig, Config, ConfigError, DEFAULT_INTERFACE_NAME, DEFAULT_MTU, InterfaceConfig,
    PeerConfig, RemoteServer, RoleConfig, ServerConfig,
};

/// What an endpoint is written as, for errors.
const ENDPOINT_FORM: &str = "an address or a host name with a port, such as 203.0.113.10:51820 or \
                             vpn.example.com:51820";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    interface: RawInterface,
    /// One `[peer]` table or any number of `[[peer]]` tables.
    peer: Option<toml::Value>,
    client: Option<RawClient>,
    server: Option<RawServer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    endpoint: Option<String>,
    #[serde(default)]
    nat: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    role: String,
    name: Option<String>,
    address: String,
    address6: Option<String>,
    private_key: PathBuf,
    listen: Option<String>,
    status_socket: Option<PathBuf>,
    mtu: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    name: Option<String>,
    public_key: PathBuf,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
    expires: Option<toml::value::Datetime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    #[serde(default)]
    full_tunnel: bool,
    #[serde(default)]
    dns: Vec<String>,
    /// Absent means "whatever `full_tunnel` is".
    block_ipv6: Option<bool>,
    #[serde(default)]
    kill_switch: bool,
    #[serde(default)]
    allow_lan: bool,
    renewal: Option<Box<super::RenewalConfig>>,
}

/// Parses one textual value, naming its key on failure.
fn parse<T>(key: &str, text: &str, expected: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: Display,
{
    text.parse()
        .map_err(|error| ConfigError::invalid(key, format!("{text:?} is not {expected}: {error}")))
}

/// Makes a path from the file relative to the file's own directory.
fn resolve(base: &Path, path: PathBuf) -> PathBuf {
    if path.as_os_str().is_empty() || path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

/// Accepts both `[peer]` and `[[peer]]` and returns the peers in order.
fn raw_peers(value: Option<toml::Value>) -> Result<Vec<RawPeer>, ConfigError> {
    let tables = match value {
        None => Vec::new(),
        Some(toml::Value::Array(tables)) => tables,
        Some(table @ toml::Value::Table(_)) => vec![table],
        Some(_) => {
            return Err(ConfigError::invalid(
                "peer",
                "must be a [peer] table or [[peer]] tables",
            ));
        }
    };

    tables
        .into_iter()
        .enumerate()
        .map(|(index, table)| {
            table
                .try_into::<RawPeer>()
                .map_err(|error| ConfigError::invalid(format!("peer[{index}]"), error.message()))
        })
        .collect()
}

struct ParsedPeer {
    name: Option<String>,
    public_key: PathBuf,
    endpoint: Option<ServerAddress>,
    allowed_ips: Vec<crate::net::cidr::IpCidr>,
    expires: Option<super::Expiry>,
}

fn parse_peer(prefix: &str, raw: RawPeer, base: &Path) -> Result<ParsedPeer, ConfigError> {
    let endpoint = raw
        .endpoint
        .map(|text| parse(&format!("{prefix}.endpoint"), &text, ENDPOINT_FORM))
        .transpose()?;
    let allowed_ips = raw
        .allowed_ips
        .iter()
        .map(|text| {
            parse(
                &format!("{prefix}.allowed_ips"),
                text,
                "a network such as 10.210.0.2/32 or fd00:210::2/128",
            )
        })
        .collect::<Result<_, _>>()?;

    let expires = raw
        .expires
        .map(|datetime| {
            super::Expiry::from_datetime(&datetime).map_err(|error| {
                ConfigError::invalid(format!("{prefix}.expires"), error.to_string())
            })
        })
        .transpose()?;

    Ok(ParsedPeer {
        name: raw.name,
        public_key: resolve(base, raw.public_key),
        endpoint,
        allowed_ips,
        expires,
    })
}

fn client_role(
    peers: Vec<RawPeer>,
    client: Option<RawClient>,
    server: Option<&RawServer>,
    base: &Path,
) -> Result<RoleConfig, ConfigError> {
    if server.is_some() {
        return Err(ConfigError::invalid(
            "server",
            "this section is only valid when interface.role is \"server\"",
        ));
    }

    let mut peers = peers.into_iter();
    let (Some(raw), None) = (peers.next(), peers.next()) else {
        return Err(ConfigError::invalid(
            "peer",
            "a client needs exactly one [peer], the server it connects to",
        ));
    };
    let peer = parse_peer("peer", raw, base)?;

    if peer.expires.is_some() {
        return Err(ConfigError::invalid(
            "peer.expires",
            "is for a server to set on its devices; a device cannot end its server's time. \
             Remove this key",
        ));
    }

    let endpoint = peer
        .endpoint
        .ok_or_else(|| ConfigError::invalid("peer.endpoint", "is required for a client"))?;
    let client = client.unwrap_or(RawClient {
        full_tunnel: false,
        dns: Vec::new(),
        block_ipv6: None,
        kill_switch: false,
        allow_lan: false,
        renewal: None,
    });
    let dns = client
        .dns
        .iter()
        .map(|text| parse::<Ipv4Addr>("client.dns", text, "an IPv4 address"))
        .collect::<Result<_, _>>()?;

    Ok(RoleConfig::Client(ClientConfig {
        server: RemoteServer {
            public_key: peer.public_key,
            endpoint,
            allowed_ips: peer.allowed_ips,
        },
        full_tunnel: client.full_tunnel,
        dns,
        block_ipv6: client.block_ipv6.unwrap_or(client.full_tunnel),
        kill_switch: client.kill_switch,
        allow_lan: client.allow_lan,
        renewal: client.renewal,
    }))
}

fn server_role(
    peers: Vec<RawPeer>,
    client: Option<RawClient>,
    server: Option<RawServer>,
    base: &Path,
) -> Result<RoleConfig, ConfigError> {
    if client.is_some() {
        return Err(ConfigError::invalid(
            "client",
            "this section is only valid when interface.role is \"client\"",
        ));
    }

    let peers = peers
        .into_iter()
        .enumerate()
        .map(|(index, raw)| {
            let prefix = format!("peer[{index}]");
            // Said plainly, because configurations written for earlier
            // versions have this key.
            if raw.endpoint.is_some() {
                return Err(ConfigError::invalid(
                    format!("{prefix}.endpoint"),
                    "is not used by a server, which learns each peer's address when the peer \
                     connects; remove this key",
                ));
            }

            let peer = parse_peer(&prefix, raw, base)?;
            let name = peer.name.ok_or_else(|| {
                ConfigError::invalid(format!("{prefix}.name"), "is required for a server's peer")
            })?;

            Ok(PeerConfig {
                name,
                public_key: peer.public_key,
                allowed_ips: peer.allowed_ips,
                expires: peer.expires,
            })
        })
        .collect::<Result<_, ConfigError>>()?;

    let server = server.unwrap_or(RawServer {
        endpoint: None,
        nat: false,
    });
    let endpoint = server
        .endpoint
        .map(|text| parse("server.endpoint", &text, ENDPOINT_FORM))
        .transpose()?;

    Ok(RoleConfig::Server(ServerConfig {
        peers,
        endpoint,
        nat: server.nat,
    }))
}

impl Config {
    /// Parses and validates TOML text.
    ///
    /// Relative key-file paths in the text are resolved against `base`,
    /// normally the directory that holds the configuration file.
    pub fn from_toml(text: &str, base: &Path) -> Result<Self, ConfigError> {
        let raw: RawFile =
            toml::from_str(text).map_err(|error| ConfigError::Syntax(error.to_string()))?;
        let peers = raw_peers(raw.peer)?;
        let role = match raw.interface.role.as_str() {
            "client" => client_role(peers, raw.client, raw.server.as_ref(), base)?,
            "server" => server_role(peers, raw.client, raw.server, base)?,
            other => {
                return Err(ConfigError::invalid(
                    "interface.role",
                    format!("{other:?} is not \"client\" or \"server\""),
                ));
            }
        };
        let listen = match (raw.interface.listen, &role) {
            (Some(text), _) => parse(
                "interface.listen",
                &text,
                "an address and port such as 0.0.0.0:51820",
            )?,
            // A client can let the system pick a port, on the address family
            // of the server it is going to reach.
            (None, RoleConfig::Client(client)) if client.server.endpoint.is_ipv6() => {
                SocketAddr::from(([0_u16; 8], 0))
            }
            (None, RoleConfig::Client(_)) => SocketAddr::from(([0_u8; 4], 0)),
            (None, RoleConfig::Server(_)) => {
                return Err(ConfigError::invalid(
                    "interface.listen",
                    "is required for a server",
                ));
            }
        };
        let config = Self {
            interface: InterfaceConfig {
                name: raw
                    .interface
                    .name
                    .unwrap_or_else(|| DEFAULT_INTERFACE_NAME.to_owned()),
                address: parse(
                    "interface.address",
                    &raw.interface.address,
                    "an address with a prefix such as 10.210.0.2/24",
                )?,
                address6: raw
                    .interface
                    .address6
                    .map(|text| {
                        parse(
                            "interface.address6",
                            &text,
                            "an IPv6 address with a prefix such as fd00:210::2/64",
                        )
                    })
                    .transpose()?,
                private_key: resolve(base, raw.interface.private_key),
                listen,
                status_socket: raw.interface.status_socket.map(|path| resolve(base, path)),
                mtu: raw.interface.mtu.unwrap_or(DEFAULT_MTU),
            },
            role,
        };

        config.validate()?;

        Ok(config)
    }

    /// Reads, parses, and validates a configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        // A bare file name has an empty parent, which already means "here".
        let base = path.parent().unwrap_or_else(|| Path::new(""));

        Self::from_toml(&text, base)
    }
}
