//! Starts one tunnel on Linux, runs it, and undoes every system change.

use std::error::Error;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;

use super::event_loop::drive;
use super::key_files::{load_private_identity, load_public_identity};
use crate::config::{Config, RoleConfig};
use crate::crypto::identity::{PrivateIdentity, PublicIdentity};
use crate::net::cidr::Ipv4Cidr;
use crate::net::full_tunnel::FullTunnelPlan;
use crate::platform::linux::dns::InstalledDnsConfiguration;
use crate::platform::linux::route_discovery::discover_physical_route;
use crate::platform::linux::routes::InstalledFullTunnelRoutes;
use crate::platform::linux::tun::TunDevice;
use crate::tunnel::{ClientTunnel, ServerTunnel, Timers};

/// Link MTU (1500) minus outer IPv4 (20), UDP (8), datagram header (16),
/// and authentication tag (16), avoiding outer IP fragmentation.
pub const TUN_MTU: u16 = 1440;

/// The error type of [`run`] and [`load_keys`]: any failure while starting,
/// running, or cleaning up a tunnel.
pub type RunError = Box<dyn Error + Send + Sync>;

/// A peer's identity together with what the configuration says about it.
pub struct LoadedPeer {
    /// The peer's name in the configuration; `"server"` for a client's peer.
    pub name: String,
    /// The peer's pinned public identity.
    pub identity: PublicIdentity,
    /// UDP address of the peer.
    pub endpoint: SocketAddr,
    /// Inner source networks the peer may send from.
    pub allowed_ips: Vec<Ipv4Cidr>,
}

/// Every key a configuration refers to, loaded and checked.
pub struct LoadedKeys {
    /// This host's private identity.
    pub identity: PrivateIdentity,
    /// The configured peers, in configuration order.
    pub peers: Vec<LoadedPeer>,
}

/// Validates `config` and loads every key file it names.
///
/// Besides what each file must satisfy on its own, a peer may not have this
/// host's identity, and two peers may not share one. Needs no privileges, so
/// it is also what `rvpn check` runs.
pub fn load_keys(config: &Config) -> Result<LoadedKeys, RunError> {
    config.validate()?;

    let identity = load_private_identity(&config.interface.private_key)?;
    let mut peers = Vec::new();

    match &config.role {
        RoleConfig::Client(client) => peers.push(LoadedPeer {
            name: "server".to_owned(),
            identity: load_public_identity(&client.server.public_key)?,
            endpoint: client.server.endpoint,
            allowed_ips: client.server.allowed_ips.clone(),
        }),
        RoleConfig::Server(server) => {
            for peer in &server.peers {
                let endpoint = peer.endpoint.ok_or_else(|| {
                    format!(
                        "peer {:?} has no endpoint; validation should have caught this",
                        peer.name
                    )
                })?;

                peers.push(LoadedPeer {
                    name: peer.name.clone(),
                    identity: load_public_identity(&peer.public_key)?,
                    endpoint,
                    allowed_ips: peer.allowed_ips.clone(),
                });
            }
        }
    }

    for (index, peer) in peers.iter().enumerate() {
        if peer.identity.id() == identity.public().id() {
            return Err(format!(
                "peer {:?} has this host's own identity; each side needs its own key pair",
                peer.name
            )
            .into());
        }

        if let Some(earlier) = peers[..index]
            .iter()
            .find(|earlier| earlier.identity.id() == peer.identity.id())
        {
            return Err(format!(
                "peers {:?} and {:?} have the same identity",
                earlier.name, peer.name
            )
            .into());
        }
    }

    Ok(LoadedKeys { identity, peers })
}

/// Runs one tunnel until `shutdown` completes or an unrecoverable I/O error
/// occurs.
///
/// The TUN interface, the full-tunnel routes, and the DNS policy are put in
/// place before the first handshake and stay in place while the tunnel
/// reconnects, so traffic is dropped instead of leaving by the physical
/// interface. They are removed before this function returns, whether it
/// returns normally or with an error.
///
/// Must be called from inside a `tokio` runtime, and needs `CAP_NET_ADMIN`.
pub async fn run(config: &Config, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    let LoadedKeys {
        identity,
        mut peers,
    } = load_keys(config)?;
    let identity = Arc::new(identity);
    let interface = &config.interface;
    let name = interface.name.as_str();

    // Validation guarantees exactly one peer in this version.
    let peer = peers.pop().ok_or("the configuration has no peer")?;

    log::info!(
        "{} identity {}",
        config.role.label(),
        identity.public().id()
    );
    log::info!("peer {:?} identity {}", peer.name, peer.identity.id());

    let socket = UdpSocket::bind(interface.listen)
        .await
        .map_err(|error| format!("could not bind UDP {}: {error}", interface.listen))?;

    // Connecting restricts the socket to one network address. Who is at that
    // address is decided by the handshake, not by this.
    socket.connect(peer.endpoint).await?;

    let (full_tunnel, dns_servers) = match &config.role {
        RoleConfig::Client(client) => (client.full_tunnel, client.dns.as_slice()),
        RoleConfig::Server(_) => (false, [].as_slice()),
    };

    // The route to the peer must be looked up before any route sends
    // ordinary traffic into the tunnel.
    let physical_route = if full_tunnel {
        let IpAddr::V4(peer_ip) = peer.endpoint.ip() else {
            return Err("full_tunnel requires an IPv4 peer endpoint".into());
        };

        Some(discover_physical_route(peer_ip)?)
    } else {
        None
    };

    let mut device = TunDevice::create(
        name,
        interface.address.address(),
        interface.address.netmask(),
        TUN_MTU,
    )
    .map_err(|error| format!("could not create {name}: {error} (CAP_NET_ADMIN is required)"))?;

    log::info!(
        "created {name} with address {}; UDP {} to {}",
        interface.address,
        socket.local_addr()?,
        peer.endpoint
    );

    let mut routes = match physical_route.as_ref() {
        Some(physical_route) => {
            let plan = FullTunnelPlan::new(peer.endpoint.ip())?;
            let routes = InstalledFullTunnelRoutes::install(&plan, physical_route, name)?;

            log::info!("installed IPv4 full-tunnel routes through {name}");

            Some(routes)
        }
        None => None,
    };

    // Declared after the routes so that an early return reverts the resolver
    // policy before the routes that carry DNS through the tunnel disappear.
    let mut dns = if dns_servers.is_empty() {
        None
    } else {
        let dns = InstalledDnsConfiguration::install(name, dns_servers)?;

        log::info!("routing DNS through {dns_servers:?} on {name}");

        Some(dns)
    };

    let timers = Timers::default();
    let outcome = match &config.role {
        RoleConfig::Client(_) => {
            let mut client = ClientTunnel::new(
                identity,
                Arc::new(peer.identity),
                peer.allowed_ips,
                timers,
                Instant::now(),
            );

            drive(&mut client, &socket, &mut device, shutdown, |_| {}).await
        }
        RoleConfig::Server(_) => {
            let mut server = ServerTunnel::new(identity, peer.identity, peer.allowed_ips, timers);

            drive(&mut server, &socket, &mut device, shutdown, |_| {}).await
        }
    };

    log::info!("stopping");

    if let Some(dns) = dns.as_mut() {
        dns.remove()?;
        log::info!("restored DNS configuration");
    }

    if let Some(routes) = routes.as_mut() {
        routes.remove()?;
        log::info!("removed IPv4 full-tunnel routes");
    }

    outcome.map_err(Into::into)
}
