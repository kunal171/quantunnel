//! Starts one tunnel on Linux, runs it, and undoes every system change.

use std::error::Error;
use std::fmt::Display;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;

use super::event_loop::drive;
use super::key_files::read_fixed_key;
use super::options::TunnelConfig;
use crate::crypto::kem_identity::{
    PRIVATE_IDENTITY_LENGTH, PUBLIC_IDENTITY_LENGTH, PrivateIdentity, PublicIdentity,
};
use crate::crypto::key_derivation::SessionRole;
use crate::net::full_tunnel::FullTunnelPlan;
use crate::platform::linux::dns::InstalledDnsConfiguration;
use crate::platform::linux::route_discovery::discover_physical_route;
use crate::platform::linux::routes::InstalledFullTunnelRoutes;
use crate::platform::linux::tun::TunDevice;
use crate::tunnel::{ClientTunnel, ServerTunnel, Timers};

/// Name of the TUN interface this process creates.
pub const TUN_NAME: &str = "rvpn0";
const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// Link MTU (1500) minus outer IPv4 (20), UDP (8), datagram header (16),
/// and authentication tag (16), avoiding outer IP fragmentation.
pub const TUN_MTU: u16 = 1440;

/// The error type of [`run`]: any failure while starting, running, or
/// cleaning up a tunnel.
pub type RunError = Box<dyn Error + Send + Sync>;

/// Names the file an error came from, which the error itself does not.
fn in_file(path: &Path, error: impl Display) -> RunError {
    format!("{}: {error}", path.display()).into()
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
pub async fn run(
    config: &TunnelConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), RunError> {
    let mut private_bytes = read_fixed_key::<PRIVATE_IDENTITY_LENGTH>(
        &config.identity_private_path,
        "identity private key",
    )
    .map_err(|error| in_file(&config.identity_private_path, error))?;
    let identity = Arc::new(PrivateIdentity::from_bytes(&mut private_bytes));
    let peer_bytes =
        read_fixed_key::<PUBLIC_IDENTITY_LENGTH>(&config.peer_public_path, "peer public key")
            .map_err(|error| in_file(&config.peer_public_path, error))?;
    let peer = PublicIdentity::from_bytes(&peer_bytes)
        .map_err(|error| in_file(&config.peer_public_path, error))?;

    log::info!("local identity {}", identity.public().id());
    log::info!("peer identity  {}", peer.id());

    let socket = UdpSocket::bind(config.bind_address).await?;

    // Connecting restricts the socket to one network address. Who is at that
    // address is decided by the handshake, not by this.
    socket.connect(config.peer_address).await?;

    // The route to the peer must be looked up before any route sends
    // ordinary traffic into the tunnel.
    let physical_route = if config.options.full_tunnel {
        let IpAddr::V4(peer_ip) = config.peer_address.ip() else {
            return Err("--full-tunnel currently requires an IPv4 UDP peer".into());
        };

        Some(discover_physical_route(peer_ip)?)
    } else {
        None
    };

    let mut device = TunDevice::create(TUN_NAME, config.tun_address, TUN_NETMASK, TUN_MTU)
        .map_err(|error| {
            format!("could not create {TUN_NAME}: {error} (CAP_NET_ADMIN is required)")
        })?;

    log::info!(
        "created {TUN_NAME} with address {}/24; UDP {} to {}",
        config.tun_address,
        socket.local_addr()?,
        config.peer_address
    );

    let mut routes = match physical_route.as_ref() {
        Some(physical_route) => {
            let plan = FullTunnelPlan::new(config.peer_address.ip())?;
            let routes = InstalledFullTunnelRoutes::install(&plan, physical_route, TUN_NAME)?;

            log::info!("installed IPv4 full-tunnel routes through {TUN_NAME}");

            Some(routes)
        }
        None => None,
    };

    // Declared after the routes so that an early return reverts the resolver
    // policy before the routes that carry DNS through the tunnel disappear.
    let mut dns = match config.options.dns_server {
        Some(server) => {
            let dns = InstalledDnsConfiguration::install(TUN_NAME, server)?;

            log::info!("routing DNS through {server} on {TUN_NAME}");

            Some(dns)
        }
        None => None,
    };

    let allowed_ips = config.allowed_ips.clone();
    let timers = Timers::default();
    let outcome = match config.role {
        SessionRole::Client => {
            let mut client = ClientTunnel::new(
                identity,
                Arc::new(peer),
                allowed_ips,
                timers,
                Instant::now(),
            );

            drive(&mut client, &socket, &mut device, shutdown, |_| {}).await
        }
        SessionRole::Server => {
            let mut server = ServerTunnel::new(identity, peer, allowed_ips, timers);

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
