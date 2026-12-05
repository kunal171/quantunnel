//! Parses the `vpn_tunnel` command line into a validated configuration.

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use crate::crypto::key_derivation::SessionRole;
use crate::net::cidr::{CidrError, Ipv4Cidr};

/// Command-line summary printed with argument errors.
pub const USAGE: &str = "usage: vpn_tunnel <client|server> <tun-address> <bind-address> \
     <peer-address> <allowed-ips> <identity-private-key> <peer-public-key> \
     [--full-tunnel] [--dns <IPv4-address>]";

/// Optional client behavior selected after the positional arguments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelOptions {
    /// Route every IPv4 destination through the tunnel.
    pub full_tunnel: bool,
    /// Resolver that receives every DNS query through the tunnel interface.
    pub dns_server: Option<Ipv4Addr>,
}

/// Everything one tunnel process needs to know before it opens a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    /// Whether this process initiates or answers the handshake.
    pub role: SessionRole,
    /// Address assigned to the local TUN interface.
    pub tun_address: Ipv4Addr,
    /// Local UDP address the transport socket binds to.
    pub bind_address: SocketAddr,
    /// UDP address of the single configured peer.
    pub peer_address: SocketAddr,
    /// Inner source networks the peer is allowed to send from.
    pub allowed_ips: Vec<Ipv4Cidr>,
    /// File holding this peer's private identity key.
    pub identity_private_path: PathBuf,
    /// File holding the pinned public identity key of the peer.
    pub peer_public_path: PathBuf,
    /// Optional client-only routing and DNS behavior.
    pub options: TunnelOptions,
}

impl TunnelConfig {
    /// Parses the arguments that follow the program name.
    pub fn from_arguments(
        mut arguments: impl Iterator<Item = String>,
    ) -> Result<Self, Box<dyn Error>> {
        let role = parse_role(&required_argument(&mut arguments, "role")?)?;
        let tun_address = required_argument(&mut arguments, "tun-address")?.parse()?;
        let bind_address = required_argument(&mut arguments, "bind-address")?.parse()?;
        let peer_address = required_argument(&mut arguments, "peer-address")?.parse()?;
        let allowed_ips = parse_allowed_ips(&required_argument(&mut arguments, "allowed-ips")?)?;
        let identity_private_path =
            required_argument(&mut arguments, "identity-private-key")?.into();
        let peer_public_path = required_argument(&mut arguments, "peer-public-key")?.into();
        let options = parse_tunnel_options(&mut arguments, role)?;

        Ok(Self {
            role,
            tun_address,
            bind_address,
            peer_address,
            allowed_ips,
            identity_private_path,
            peer_public_path,
            options,
        })
    }
}

/// Converts the command-line role into directional send and receive key usage.
fn parse_role(value: &str) -> io::Result<SessionRole> {
    match value {
        "client" => Ok(SessionRole::Client),
        "server" => Ok(SessionRole::Server),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "role must be client or server",
        )),
    }
}

/// Parses a comma-separated list such as `10.210.0.2/32,10.200.4.0/24`.
fn parse_allowed_ips(text: &str) -> Result<Vec<Ipv4Cidr>, CidrError> {
    text.split(',').map(str::parse).collect()
}

/// Parses client-only full-tunnel and DNS options in either order.
fn parse_tunnel_options(
    arguments: &mut impl Iterator<Item = String>,
    role: SessionRole,
) -> io::Result<TunnelOptions> {
    let mut options = TunnelOptions::default();

    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--full-tunnel" => {
                if options.full_tunnel {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--full-tunnel was provided more than once",
                    ));
                }

                options.full_tunnel = true;
            }

            "--dns" => {
                if options.dns_server.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--dns was provided more than once",
                    ));
                }

                let value = arguments.next().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("--dns requires an IPv4 address\n{USAGE}"),
                    )
                })?;

                options.dns_server = Some(value.parse().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid IPv4 DNS server {value:?}"),
                    )
                })?);
            }

            value => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown option {value:?}\n{USAGE}"),
                ));
            }
        }
    }

    if role != SessionRole::Client && (options.full_tunnel || options.dns_server.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--full-tunnel and --dns are valid only for the client role",
        ));
    }

    if options.dns_server.is_some() && !options.full_tunnel {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--dns requires --full-tunnel so resolver traffic cannot bypass the VPN",
        ));
    }

    Ok(options)
}

/// Returns the next command-line argument, or an error that names it.
fn required_argument(
    arguments: &mut impl Iterator<Item = String>,
    name: &str,
) -> Result<String, Box<dyn Error>> {
    arguments
        .next()
        .ok_or_else(|| format!("missing {name}\n{USAGE}").into())
}

#[cfg(test)]
mod tests {
    use super::{TunnelConfig, TunnelOptions, parse_role, parse_tunnel_options};
    use crate::crypto::key_derivation::SessionRole;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn arguments(values: &[&str]) -> std::vec::IntoIter<String> {
        values
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_client_and_server_roles() {
        assert_eq!(parse_role("client").unwrap(), SessionRole::Client);
        assert_eq!(parse_role("server").unwrap(), SessionRole::Server);
    }

    #[test]
    fn rejects_unknown_roles() {
        assert!(parse_role("peer").is_err());
    }

    #[test]
    fn accepts_full_tunnel_and_dns_for_the_client() {
        let mut arguments = arguments(&["--dns", "10.210.0.53", "--full-tunnel"]);

        assert_eq!(
            parse_tunnel_options(&mut arguments, SessionRole::Client).unwrap(),
            TunnelOptions {
                full_tunnel: true,
                dns_server: Some(Ipv4Addr::new(10, 210, 0, 53)),
            }
        );
    }

    #[test]
    fn keeps_optional_behavior_disabled_when_flags_are_absent() {
        let mut arguments = arguments(&[]);

        assert_eq!(
            parse_tunnel_options(&mut arguments, SessionRole::Client).unwrap(),
            TunnelOptions::default()
        );
    }

    #[test]
    fn rejects_dns_without_full_tunnel() {
        let mut arguments = arguments(&["--dns", "10.210.0.53"]);

        assert!(parse_tunnel_options(&mut arguments, SessionRole::Client).is_err());
    }

    #[test]
    fn rejects_routing_options_for_the_server() {
        let mut arguments = arguments(&["--full-tunnel"]);

        assert!(parse_tunnel_options(&mut arguments, SessionRole::Server).is_err());
    }

    #[test]
    fn rejects_an_invalid_dns_server() {
        let mut arguments = arguments(&["--full-tunnel", "--dns", "not-an-address"]);

        assert!(parse_tunnel_options(&mut arguments, SessionRole::Client).is_err());
    }

    #[test]
    fn parses_a_complete_command_line() {
        let config = TunnelConfig::from_arguments(arguments(&[
            "client",
            "10.210.0.1",
            "10.200.1.1:51820",
            "10.200.1.2:51820",
            "10.210.0.2/32,10.200.4.0/24",
            "keys/client.key",
            "keys/server.pub",
            "--full-tunnel",
        ]))
        .unwrap();

        assert_eq!(config.role, SessionRole::Client);
        assert_eq!(config.tun_address, Ipv4Addr::new(10, 210, 0, 1));
        assert_eq!(config.peer_address.port(), 51820);
        assert_eq!(config.allowed_ips.len(), 2);
        assert_eq!(
            config.identity_private_path,
            PathBuf::from("keys/client.key")
        );
        assert!(config.options.full_tunnel);
    }

    #[test]
    fn names_the_first_missing_argument() {
        let error = TunnelConfig::from_arguments(arguments(&["client"])).unwrap_err();

        assert!(error.to_string().starts_with("missing tun-address"));
    }
}
