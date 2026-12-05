//! Starts a tunnel, supervises reconnection, and cleans up on shutdown.

use std::error::Error;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tun::{Configuration, Layer};

use super::key_files::read_fixed_key;
use super::options::TunnelConfig;
use super::receive_loop::{ReceiveLoopExit, udp_to_tun};
use super::workers::{read_tun_packets, send_outbound_messages, set_outbound_session};
use crate::crypto::identity::{
    IDENTITY_PUBLIC_KEY_LENGTH, IDENTITY_SECRET_KEY_LENGTH, IdentityKeyPair,
};
use crate::crypto::key_derivation::SessionRole;
use crate::crypto::session::CryptoSession;
use crate::handshake::udp::{
    ServerConfirmationCache, UdpHandshakeError, perform_client_handshake, perform_server_handshake,
};
use crate::net::full_tunnel::FullTunnelPlan;
use crate::platform::linux::dns::InstalledDnsConfiguration;
use crate::platform::linux::route_discovery::{PhysicalRoute, discover_physical_route};
use crate::platform::linux::routes::InstalledFullTunnelRoutes;
use crate::tunnel::lifecycle::{TunnelEvent, TunnelState};

const TUN_NAME: &str = "rvpn0";
const TUN_NETMASK: &str = "255.255.255.0";
/// Limits memory use when producers are faster than UDP transmission.
const OUTBOUND_QUEUE_CAPACITY: usize = 64;

/// Link MTU (1500) minus outer IPv4 (20), UDP (8), frame header (16),
/// and authentication tag (16), avoiding outer IP fragmentation.
const TUN_MTU: u16 = 1440;
/// Maximum wait for one expected handshake response.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Quiet period before the receiver requests authenticated proof of life.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Prevents repeated failed reconnect handshakes from spinning.
const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// Fresh cryptographic state plus the server-only confirmation retry cache.
struct HandshakeOutput {
    session: CryptoSession,
    confirmation_cache: Option<ServerConfirmationCache>,
}

/// Runs the role-specific authenticated handshake without duplicating it in
/// the initial-connection and reconnection paths.
fn perform_authenticated_handshake(
    socket: &UdpSocket,
    role: SessionRole,
    identity: &IdentityKeyPair,
    peer_public_key: [u8; IDENTITY_PUBLIC_KEY_LENGTH],
) -> Result<HandshakeOutput, UdpHandshakeError> {
    match role {
        SessionRole::Client => {
            let session = perform_client_handshake(socket, identity, peer_public_key)?;

            Ok(HandshakeOutput {
                session,
                confirmation_cache: None,
            })
        }

        SessionRole::Server => {
            let (session, confirmation_cache) =
                perform_server_handshake(socket, identity, peer_public_key)?;

            Ok(HandshakeOutput {
                session,
                confirmation_cache: Some(confirmation_cache),
            })
        }
    }
}

/// Runs one tunnel until `shutdown_requested` becomes true or a worker fails.
///
/// The caller owns signal handling and only needs to set the flag. Routes and
/// DNS policy installed here are removed before this function returns.
pub fn run(
    config: &TunnelConfig,
    shutdown_requested: Arc<AtomicBool>,
) -> Result<(), Box<dyn Error>> {
    let role = config.role;
    let tun_address = config.tun_address;
    let peer_address = config.peer_address;
    let allowed_ips = &config.allowed_ips;
    let options = config.options;

    let mut identity_secret = read_fixed_key::<IDENTITY_SECRET_KEY_LENGTH>(
        &config.identity_private_path,
        "identity private key",
    )?;
    let identity = IdentityKeyPair::from_secret_bytes(&mut identity_secret);
    let peer_public_key =
        read_fixed_key::<IDENTITY_PUBLIC_KEY_LENGTH>(&config.peer_public_path, "peer public key")?;

    let worker_failed = Arc::new(AtomicBool::new(false));

    let socket = UdpSocket::bind(config.bind_address)?;
    // UDP connect restricts datagrams to one network address. The handshake
    // independently authenticates the identity pinned in peer_public_key.
    socket.connect(peer_address)?;
    socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;

    // Discover the original transport path before installing any route that
    // directs ordinary traffic into the tunnel.
    let physical_route: Option<PhysicalRoute> = if options.full_tunnel {
        let peer_ip = match peer_address.ip() {
            std::net::IpAddr::V4(address) => address,
            std::net::IpAddr::V6(_) => {
                return Err("--full-tunnel currently requires an IPv4 UDP peer".into());
            }
        };

        Some(discover_physical_route(peer_ip)?)
    } else {
        None
    };

    println!("Authenticating UDP peer {peer_address} as {role:?}...");

    let mut tunnel_state = TunnelState::Handshaking;

    let handshake = perform_authenticated_handshake(&socket, role, &identity, peer_public_key)?;

    socket.set_read_timeout(Some(KEEPALIVE_INTERVAL))?;

    tunnel_state = tunnel_state.transition(TunnelEvent::HandshakeSucceeded)?;

    println!("Tunnel state: {tunnel_state:?}");

    // The sending thread exclusively owns the send counter, while the receive
    // loop owns replay state for this freshly authenticated session.
    let (crypto_sender, mut crypto_receiver) = handshake.session.into_split();
    let mut confirmation_cache = handshake.confirmation_cache;

    println!("Authenticated UDP peer {peer_address}");

    let mut configuration = Configuration::default();

    configuration
        .tun_name(TUN_NAME)
        .address(tun_address)
        .netmask(TUN_NETMASK)
        .mtu(TUN_MTU)
        .layer(Layer::L3)
        .up();

    let device = tun::create(&configuration)?;

    let mut full_tunnel_routes = if let Some(physical_route) = physical_route.as_ref() {
        let plan = FullTunnelPlan::new(peer_address.ip())?;
        let routes = InstalledFullTunnelRoutes::install(&plan, physical_route, TUN_NAME)?;

        println!("Installed IPv4 full-tunnel routes through {TUN_NAME}");

        Some(routes)
    } else {
        None
    };

    // Declare DNS after routes so error-path drops revert resolver policy
    // before removing the routes that carry DNS traffic through the tunnel.
    let mut dns_configuration = if let Some(dns_server) = options.dns_server {
        let configuration = InstalledDnsConfiguration::install(TUN_NAME, dns_server)?;

        println!("Routing DNS through {dns_server} on {TUN_NAME}");

        Some(configuration)
    } else {
        None
    };

    println!("Created {TUN_NAME} with address {tun_address}/24");
    println!(
        "UDP bound to {} with peer {peer_address}",
        socket.local_addr()?
    );

    let allowed_list: Vec<String> = allowed_ips.iter().map(ToString::to_string).collect();
    println!("Accepting inner packets from {}", allowed_list.join(", "));

    let (reader, mut writer) = device.split();
    let send_socket = socket.try_clone()?;

    let (outbound_sender, outbound_receiver) = sync_channel(OUTBOUND_QUEUE_CAPACITY);

    let receive_outbound_sender = outbound_sender.clone();
    let shared_crypto_sender = Arc::new(Mutex::new(Some(crypto_sender)));
    let send_crypto_sender = Arc::clone(&shared_crypto_sender);
    let send_shutdown_requested = Arc::clone(&shutdown_requested);
    let send_worker_failed = Arc::clone(&worker_failed);

    thread::spawn(move || {
        if let Err(error) = send_outbound_messages(
            send_socket,
            peer_address,
            send_crypto_sender,
            outbound_receiver,
        ) {
            eprintln!("Outbound sender stopped: {error}");
            send_worker_failed.store(true, Ordering::SeqCst);
            send_shutdown_requested.store(true, Ordering::SeqCst);
        }
    });

    let tun_shutdown_requested = Arc::clone(&shutdown_requested);
    let tun_worker_failed = Arc::clone(&worker_failed);

    thread::spawn(move || {
        if let Err(error) = read_tun_packets(reader, outbound_sender) {
            eprintln!("TUN reader stopped: {error}");
            tun_worker_failed.store(true, Ordering::SeqCst);
            tun_shutdown_requested.store(true, Ordering::SeqCst);
        }
    });

    'supervisor: loop {
        match udp_to_tun(
            &socket,
            &mut writer,
            allowed_ips,
            crypto_receiver,
            confirmation_cache,
            &receive_outbound_sender,
            &shutdown_requested,
        )? {
            ReceiveLoopExit::PeerTimedOut => {
                tunnel_state = tunnel_state.transition(TunnelEvent::PeerTimedOut)?;
                set_outbound_session(&shared_crypto_sender, None)?;

                println!("Tunnel state: {tunnel_state:?}");
            }

            ReceiveLoopExit::Shutdown => {
                set_outbound_session(&shared_crypto_sender, None)?;
                tunnel_state = tunnel_state.transition(TunnelEvent::Shutdown)?;

                println!("Tunnel state: {tunnel_state:?}");
                break;
            }
        }

        let reconnected = loop {
            if shutdown_requested.load(Ordering::Relaxed) {
                tunnel_state = tunnel_state.transition(TunnelEvent::Shutdown)?;

                println!("Tunnel state: {tunnel_state:?}");
                break 'supervisor;
            }

            socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;

            println!("Reauthenticating UDP peer {peer_address} as {role:?}...");

            match perform_authenticated_handshake(&socket, role, &identity, peer_public_key) {
                Ok(handshake) => break handshake,
                Err(error) => {
                    eprintln!(
                        "Reconnect handshake failed: {error}; retrying in {} seconds",
                        RECONNECT_DELAY.as_secs()
                    );
                    thread::sleep(RECONNECT_DELAY);
                }
            }
        };

        socket.set_read_timeout(Some(KEEPALIVE_INTERVAL))?;

        let (new_crypto_sender, new_crypto_receiver) = reconnected.session.into_split();
        set_outbound_session(&shared_crypto_sender, Some(new_crypto_sender))?;

        crypto_receiver = new_crypto_receiver;
        confirmation_cache = reconnected.confirmation_cache;
        tunnel_state = tunnel_state.transition(TunnelEvent::HandshakeSucceeded)?;

        println!("Tunnel state: {tunnel_state:?}");
        println!("Reauthenticated UDP peer {peer_address}");
    }

    if let Some(configuration) = dns_configuration.as_mut() {
        configuration.remove()?;
        println!("Restored DNS configuration");
    }

    if let Some(routes) = full_tunnel_routes.as_mut() {
        routes.remove()?;
        println!("Removed IPv4 full-tunnel routes");
    }

    if worker_failed.load(Ordering::SeqCst) {
        return Err("a tunnel worker stopped unexpectedly".into());
    }

    Ok(())
}
