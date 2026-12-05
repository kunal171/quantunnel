//! A client and a server tunnel talking to each other inside one process.
//!
//! No socket, no TUN interface, no async runtime, and no privileges: the
//! tunnels are plain state machines, and this program plays the network by
//! carrying their datagrams from one to the other.
//!
//!     cargo run --example in_memory

use std::collections::VecDeque;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::tunnel::{
    Action, ClientTunnel, Endpoint, Limits, ServerAction, ServerPeer, ServerTunnel, Timers,
};

const CLIENT_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 2);
const SERVER_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 1);

/// The "network": datagrams on their way to each side.
#[derive(Default)]
struct Wire {
    to_server: VecDeque<Vec<u8>>,
    to_client: VecDeque<Vec<u8>>,
}

/// Carries out what the client asked for.
fn client_actions(actions: Vec<Action>, wire: &mut Wire) {
    for action in actions {
        match action {
            Action::SendDatagram(datagram) => wire.to_server.push_back(datagram),
            Action::DeliverPacket(packet) => {
                println!(
                    "client received {:?}",
                    String::from_utf8_lossy(&packet[20..])
                );
            }
            Action::Event(event) => println!("client: {event}"),
        }
    }
}

/// Carries out what the server asked for. A real server would send each
/// datagram to its `destination`; here there is only one client.
fn server_actions(actions: Vec<ServerAction>, wire: &mut Wire) {
    for action in actions {
        match action {
            ServerAction::SendDatagram { datagram, .. } => wire.to_client.push_back(datagram),
            ServerAction::DeliverPacket(packet) => {
                println!(
                    "server received {:?}",
                    String::from_utf8_lossy(&packet[20..])
                );
            }
            ServerAction::Event { peer, event } => println!("server: peer {peer}: {event}"),
        }
    }
}

/// Delivers datagrams until both directions are quiet.
fn deliver_all(
    client: &mut ClientTunnel,
    server: &mut ServerTunnel,
    client_address: SocketAddr,
    wire: &mut Wire,
    now: Instant,
) {
    loop {
        if let Some(datagram) = wire.to_server.pop_front() {
            server_actions(server.handle_datagram(client_address, &datagram, now), wire);
        } else if let Some(datagram) = wire.to_client.pop_front() {
            client_actions(client.handle_datagram(&datagram, now), wire);
        } else {
            return;
        }
    }
}

/// Builds a minimal IPv4 packet; a real program gets these from a device.
fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0_u8; 20];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet.extend_from_slice(payload);

    packet
}

fn main() -> Result<(), Box<dyn Error>> {
    let now = Instant::now();
    let client_address: SocketAddr = "198.51.100.7:40000".parse()?;

    // Each side has its own identity and pins the other's public half.
    let server_identity = Arc::new(PrivateIdentity::generate()?);
    let client_identity = Arc::new(PrivateIdentity::generate()?);

    let mut server = ServerTunnel::new(
        server_identity.clone(),
        Timers::default(),
        Limits::default(),
        now,
    )?;

    server.add_peer(ServerPeer {
        identity: client_identity.public().clone(),
        allowed_ips: vec!["10.210.0.2/32".parse()?],
    })?;

    let mut client = ClientTunnel::new(
        client_identity,
        Arc::new(server_identity.public().clone()),
        vec!["10.210.0.1/32".parse()?],
        Timers::default(),
        now,
    );
    let mut wire = Wire::default();

    // The first timeout starts the handshake; the rest is replies.
    client_actions(client.handle_timeout(now), &mut wire);
    deliver_all(&mut client, &mut server, client_address, &mut wire, now);

    // An inner packet in each direction.
    let up = ipv4_packet(CLIENT_INNER, SERVER_INNER, b"hello from the client");
    let down = ipv4_packet(SERVER_INNER, CLIENT_INNER, b"hello from the server");

    client_actions(client.handle_inner_packet(&up, now), &mut wire);
    server_actions(server.handle_inner_packet(&down, now), &mut wire);
    deliver_all(&mut client, &mut server, client_address, &mut wire, now);

    for peer in server.peers() {
        println!(
            "server sees peer {} at {:?}, {:?}",
            peer.identity, peer.endpoint, peer.state
        );
    }

    Ok(())
}
