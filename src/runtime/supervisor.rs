//! Starts one tunnel on Linux, runs it, and undoes every system change.

use std::collections::HashMap;
use std::error::Error;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;

use super::event_loop::{drive, serve};
use super::key_files::{load_private_identity, load_public_identity};
use crate::config::{ClientConfig, Config, InterfaceConfig, RoleConfig};
use crate::crypto::identity::{PrivateIdentity, PublicIdentity};
use crate::net::cidr::Ipv4Cidr;
use crate::net::full_tunnel::FullTunnelPlan;
use crate::platform::linux::dns::InstalledDnsConfiguration;
use crate::platform::linux::route_discovery::discover_physical_route;
use crate::platform::linux::routes::InstalledFullTunnelRoutes;
use crate::platform::linux::tun::TunDevice;
use crate::tunnel::{ClientTunnel, Event, Limits, ServerPeer, ServerTunnel, Timers};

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
    /// Inner networks that belong to the peer.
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
/// it is also what `quantunnel check` runs.
pub fn load_keys(config: &Config) -> Result<LoadedKeys, RunError> {
    config.validate()?;

    let identity = load_private_identity(&config.interface.private_key)?;
    let mut peers = Vec::new();

    match &config.role {
        RoleConfig::Client(client) => peers.push(LoadedPeer {
            name: "server".to_owned(),
            identity: load_public_identity(&client.server.public_key)?,
            allowed_ips: client.server.allowed_ips.clone(),
        }),
        RoleConfig::Server(server) => {
            for peer in &server.peers {
                peers.push(LoadedPeer {
                    name: peer.name.clone(),
                    identity: load_public_identity(&peer.public_key)?,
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

fn create_device(interface: &InterfaceConfig) -> Result<TunDevice, RunError> {
    let name = interface.name.as_str();

    TunDevice::create(
        name,
        interface.address.address(),
        interface.address.netmask(),
        TUN_MTU,
    )
    .map_err(|error| format!("could not create {name}: {error} (CAP_NET_ADMIN is required)").into())
}

/// Runs one tunnel until `shutdown` completes or an unrecoverable I/O error
/// occurs.
///
/// Every system change is made before the first handshake and stays in place
/// while the tunnel reconnects: the TUN interface, and for a client the
/// full-tunnel routes and the DNS policy. Traffic is therefore dropped
/// instead of leaving by the physical interface. The changes are undone
/// before this function returns, whether it returns normally or with an
/// error.
///
/// Must be called from inside a `tokio` runtime, and needs `CAP_NET_ADMIN`.
pub async fn run(config: &Config, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    let LoadedKeys { identity, peers } = load_keys(config)?;
    let identity = Arc::new(identity);
    let listen = config.interface.listen;

    log::info!(
        "{} identity {}",
        config.role.label(),
        identity.public().id()
    );

    for peer in &peers {
        log::info!("peer {:?} identity {}", peer.name, peer.identity.id());
    }

    let socket = UdpSocket::bind(listen)
        .await
        .map_err(|error| format!("could not bind UDP {listen}: {error}"))?;

    match &config.role {
        RoleConfig::Client(client) => {
            let server = peers
                .into_iter()
                .next()
                .ok_or("the configuration has no server")?;

            run_client(
                &config.interface,
                client,
                identity,
                server,
                socket,
                shutdown,
            )
            .await
        }
        RoleConfig::Server(_) => {
            run_server(&config.interface, identity, peers, socket, shutdown).await
        }
    }
}

async fn run_client(
    interface: &InterfaceConfig,
    client: &ClientConfig,
    identity: Arc<PrivateIdentity>,
    server: LoadedPeer,
    socket: UdpSocket,
    shutdown: impl Future<Output = ()>,
) -> Result<(), RunError> {
    let name = interface.name.as_str();
    let endpoint = client.server.endpoint;

    // Connecting restricts the socket to one network address. Who is at that
    // address is decided by the handshake, not by this.
    socket.connect(endpoint).await?;

    // The route to the server must be looked up before any route sends
    // ordinary traffic into the tunnel.
    let physical_route = if client.full_tunnel {
        let IpAddr::V4(server_ip) = endpoint.ip() else {
            return Err("full_tunnel requires an IPv4 peer endpoint".into());
        };

        Some(discover_physical_route(server_ip)?)
    } else {
        None
    };

    let mut device = create_device(interface)?;

    log::info!(
        "created {name} with address {}; UDP {} to {endpoint}",
        interface.address,
        socket.local_addr()?,
    );

    let mut routes = match physical_route.as_ref() {
        Some(physical_route) => {
            let plan = FullTunnelPlan::new(endpoint.ip())?;
            let routes = InstalledFullTunnelRoutes::install(&plan, physical_route, name)?;

            log::info!("installed IPv4 full-tunnel routes through {name}");

            Some(routes)
        }
        None => None,
    };

    // Declared after the routes so that an early return reverts the resolver
    // policy before the routes that carry DNS through the tunnel disappear.
    let mut dns = if client.dns.is_empty() {
        None
    } else {
        let dns = InstalledDnsConfiguration::install(name, &client.dns)?;

        log::info!("routing DNS through {:?} on {name}", client.dns);

        Some(dns)
    };

    let mut tunnel = ClientTunnel::new(
        identity,
        Arc::new(server.identity),
        server.allowed_ips,
        Timers::default(),
        Instant::now(),
    );
    let outcome = drive(&mut tunnel, &socket, &mut device, shutdown, |_| {}).await;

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

async fn run_server(
    interface: &InterfaceConfig,
    identity: Arc<PrivateIdentity>,
    peers: Vec<LoadedPeer>,
    socket: UdpSocket,
    shutdown: impl Future<Output = ()>,
) -> Result<(), RunError> {
    let mut tunnel = ServerTunnel::new(
        identity,
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )?;
    let mut names = HashMap::new();

    for peer in peers {
        names.insert(peer.identity.id(), peer.name.clone());
        tunnel
            .add_peer(ServerPeer {
                identity: peer.identity,
                allowed_ips: peer.allowed_ips,
            })
            .map_err(|error| format!("peer {:?}: {error}", peer.name))?;
    }

    let mut device = create_device(interface)?;

    log::info!(
        "created {} with address {}; serving {} peers on UDP {}",
        interface.name,
        interface.address,
        names.len(),
        socket.local_addr()?,
    );

    let outcome = serve(
        &mut tunnel,
        &socket,
        &mut device,
        shutdown,
        |peer, event| {
            let name = names.get(&peer).map_or("?", String::as_str);

            match event {
                Event::Established { .. } => log::info!("peer {name:?}: session established"),
                event => log::info!("peer {name:?}: {event}"),
            }
        },
    )
    .await;

    log::info!("stopping");

    outcome.map_err(Into::into)
}
