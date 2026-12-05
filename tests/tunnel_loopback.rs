//! Runs a client and a server event loop against each other over real UDP
//! sockets on loopback, with in-memory packet devices in place of TUN.
//!
//! This covers what the simulated-time tests cannot: the `tokio` event loop,
//! real sockets, real timers, and shutdown.

use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rust_vpn::crypto::identity::PrivateIdentity;
use rust_vpn::runtime::{PacketDevice, drive};
use rust_vpn::tunnel::{ClientTunnel, Event, ServerTunnel, Timers};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const CLIENT_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 2);
const SERVER_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 1);
/// Longest any single step of a test may take before it counts as hung.
const STEP_LIMIT: Duration = Duration::from_secs(20);

/// A packet device backed by two channels: the test plays the kernel.
struct ChannelDevice {
    outbound: mpsc::Receiver<Vec<u8>>,
    inbound: mpsc::Sender<Vec<u8>>,
}

impl PacketDevice for ChannelDevice {
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.outbound.recv().await {
            Some(packet) => {
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            }
            // The test dropped its end; behave like an idle interface.
            None => std::future::pending().await,
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.inbound
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// The test's handle on one running endpoint.
struct Running {
    /// Injects a packet as if the local kernel had routed it to the tunnel.
    inject: mpsc::Sender<Vec<u8>>,
    /// Receives packets the tunnel authenticated and delivered locally.
    delivered: mpsc::Receiver<Vec<u8>>,
    events: mpsc::UnboundedReceiver<Event>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Running {
    async fn next_event(&mut self) -> Event {
        timeout(STEP_LIMIT, self.events.recv())
            .await
            .expect("timed out waiting for a tunnel event")
            .expect("the event loop stopped")
    }

    async fn wait_for(&mut self, wanted: impl Fn(&Event) -> bool) -> Event {
        loop {
            let event = self.next_event().await;

            if wanted(&event) {
                return event;
            }
        }
    }

    async fn next_delivered(&mut self) -> Vec<u8> {
        timeout(STEP_LIMIT, self.delivered.recv())
            .await
            .expect("timed out waiting for an inner packet")
            .expect("the event loop stopped")
    }

    async fn stop(self) {
        self.stop.send(()).expect("the event loop stopped early");

        timeout(STEP_LIMIT, self.task)
            .await
            .expect("the event loop did not stop")
            .expect("the event loop panicked")
            .expect("the event loop failed");
    }
}

struct Wiring {
    device: ChannelDevice,
    inject: mpsc::Sender<Vec<u8>>,
    delivered: mpsc::Receiver<Vec<u8>>,
    events_tx: mpsc::UnboundedSender<Event>,
    events: mpsc::UnboundedReceiver<Event>,
    stop: oneshot::Sender<()>,
    stopped: oneshot::Receiver<()>,
}

fn wiring() -> Wiring {
    let (inject, outbound) = mpsc::channel(64);
    let (inbound, delivered) = mpsc::channel(64);
    let (events_tx, events) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();

    Wiring {
        device: ChannelDevice { outbound, inbound },
        inject,
        delivered,
        events_tx,
        events,
        stop,
        stopped,
    }
}

struct Identities {
    client: Arc<PrivateIdentity>,
    server: Arc<PrivateIdentity>,
}

impl Identities {
    fn generate() -> Self {
        Self {
            client: Arc::new(PrivateIdentity::generate().unwrap()),
            server: Arc::new(PrivateIdentity::generate().unwrap()),
        }
    }
}

fn spawn_client(identities: &Identities, socket: UdpSocket, timers: Timers) -> Running {
    let mut wiring = wiring();
    let mut client = ClientTunnel::new(
        Arc::clone(&identities.client),
        Arc::new(identities.server.public().clone()),
        vec!["10.210.0.1/32".parse().unwrap()],
        timers,
        Instant::now(),
    );
    let events_tx = wiring.events_tx;
    let stopped = wiring.stopped;
    let task = tokio::spawn(async move {
        drive(
            &mut client,
            &socket,
            &mut wiring.device,
            async {
                let _ = stopped.await;
            },
            |event| {
                let _ = events_tx.send(event);
            },
        )
        .await
    });

    Running {
        inject: wiring.inject,
        delivered: wiring.delivered,
        events: wiring.events,
        stop: wiring.stop,
        task,
    }
}

fn spawn_server(identities: &Identities, socket: UdpSocket, timers: Timers) -> Running {
    let mut wiring = wiring();
    let mut server = ServerTunnel::new(
        Arc::clone(&identities.server),
        identities.client.public().clone(),
        vec!["10.210.0.2/32".parse().unwrap()],
        timers,
    );
    let events_tx = wiring.events_tx;
    let stopped = wiring.stopped;
    let task = tokio::spawn(async move {
        drive(
            &mut server,
            &socket,
            &mut wiring.device,
            async {
                let _ = stopped.await;
            },
            |event| {
                let _ = events_tx.send(event);
            },
        )
        .await
    });

    Running {
        inject: wiring.inject,
        delivered: wiring.delivered,
        events: wiring.events,
        stop: wiring.stop,
        task,
    }
}

/// Binds two loopback sockets and connects each to the other.
async fn socket_pair() -> (UdpSocket, UdpSocket) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    client.connect(server.local_addr().unwrap()).await.unwrap();
    server.connect(client.local_addr().unwrap()).await.unwrap();

    (client, server)
}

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

async fn assert_traffic_flows(client: &mut Running, server: &mut Running, tag: &[u8]) {
    let up = ipv4_packet(CLIENT_INNER, SERVER_INNER, tag);
    let down = ipv4_packet(SERVER_INNER, CLIENT_INNER, tag);

    client.inject.send(up.clone()).await.unwrap();
    assert_eq!(server.next_delivered().await, up);

    server.inject.send(down.clone()).await.unwrap();
    assert_eq!(client.next_delivered().await, down);
}

/// Timers scaled down so that rekeying and expiry happen within a test.
fn fast_timers() -> Timers {
    Timers {
        handshake_retransmit_initial: Duration::from_millis(50),
        handshake_retransmit_max: Duration::from_millis(200),
        handshake_attempt_limit: Duration::from_millis(1_500),
        rekey_after: Duration::from_millis(400),
        session_hard_expiry: Duration::from_millis(2_500),
        previous_session_grace: Duration::from_millis(200),
        keepalive_interval: Duration::from_millis(300),
        max_missed_keepalives: NonZeroU8::new(3).unwrap(),
        pending_handshake_lifetime: Duration::from_millis(500),
    }
}

#[tokio::test]
async fn tunnel_establishes_carries_packets_and_shuts_down() {
    let identities = Identities::generate();
    let (client_socket, server_socket) = socket_pair().await;
    let mut server = spawn_server(&identities, server_socket, Timers::default());
    let mut client = spawn_client(&identities, client_socket, Timers::default());

    assert_eq!(
        client.next_event().await,
        Event::Established {
            peer: identities.server.public().id()
        }
    );
    assert_eq!(
        server.next_event().await,
        Event::Established {
            peer: identities.client.public().id()
        }
    );

    for round in 0..20_u8 {
        assert_traffic_flows(&mut client, &mut server, &[round; 100]).await;
    }

    // The largest packet the TUN MTU allows.
    assert_traffic_flows(&mut client, &mut server, &[0xee; 1420]).await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn client_keeps_retrying_until_the_server_starts() {
    let identities = Identities::generate();
    let (client_socket, server_socket) = socket_pair().await;
    let mut client = spawn_client(&identities, client_socket, fast_timers());

    // Nobody is reading the server's socket yet; several hellos go unanswered.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut server = spawn_server(&identities, server_socket, fast_timers());

    client
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;
    server
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;
    assert_traffic_flows(&mut client, &mut server, b"late server").await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn session_is_rekeyed_on_real_timers_while_traffic_continues() {
    let identities = Identities::generate();
    let (client_socket, server_socket) = socket_pair().await;
    let mut server = spawn_server(&identities, server_socket, fast_timers());
    let mut client = spawn_client(&identities, client_socket, fast_timers());

    client
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;

    let started = Instant::now();
    let mut round = 0_u8;

    // Three rekey periods of continuous traffic.
    while started.elapsed() < Duration::from_millis(1_300) {
        assert_traffic_flows(&mut client, &mut server, &[round; 32]).await;
        round = round.wrapping_add(1);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    client.stop.send(()).unwrap();
    client.task.await.unwrap().unwrap();

    let mut rekeys = 0;

    while let Ok(event) = client.events.try_recv() {
        match event {
            Event::Rekeyed => rekeys += 1,
            other => panic!("unexpected client event during steady traffic: {other}"),
        }
    }

    // At least two; a slow machine stretches the loop and fits in more.
    assert!(rekeys >= 2, "client rekeyed {rekeys} times");

    server.stop().await;
}

#[tokio::test]
async fn server_drops_a_vanished_client_and_accepts_it_again() {
    let identities = Identities::generate();
    let (client_socket, server_socket) = socket_pair().await;
    let client_address = client_socket.local_addr().unwrap();
    let server_address = server_socket.local_addr().unwrap();
    let mut server = spawn_server(&identities, server_socket, fast_timers());
    let mut client = spawn_client(&identities, client_socket, fast_timers());

    // The server accepts the session first; the client sends data only once
    // the server has answered under the new keys, so wait for both.
    server
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;
    client
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;
    assert_traffic_flows(&mut client, &mut server, b"before").await;

    // Stopping the client closes its socket, so the server's probes are
    // answered with ICMP errors instead of keepalive responses.
    client.stop().await;

    assert_eq!(
        server.wait_for(|event| *event != Event::Rekeyed).await,
        Event::PeerUnreachable
    );

    // The same client returns from the same address with new ephemeral keys.
    let returning = UdpSocket::bind(client_address).await.unwrap();

    returning.connect(server_address).await.unwrap();

    let mut client = spawn_client(&identities, returning, fast_timers());

    client
        .wait_for(|event| matches!(event, Event::Established { .. }))
        .await;
    assert_eq!(
        server.next_event().await,
        Event::Established {
            peer: identities.client.public().id()
        }
    );
    assert_traffic_flows(&mut client, &mut server, b"after").await;

    client.stop().await;
    server.stop().await;
}
