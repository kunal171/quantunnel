//! Runs client and server event loops against each other over real UDP
//! sockets on loopback, with in-memory packet devices in place of TUN.
//!
//! This covers what the simulated-time tests cannot: the `tokio` event loop,
//! real sockets, real timers, and shutdown.

use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quantunnel::crypto::identity::{IdentityId, PrivateIdentity};
use quantunnel::runtime::queries::{self, Queries};
use quantunnel::runtime::{PacketDevice, drive, drive_with_queries, serve_with_queries};
use quantunnel::tunnel::{
    Action, ClientTunnel, Endpoint, Event, Limits, PathRecovery, ServerPeer, ServerTunnel, Timers,
    TunnelState,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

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

/// The test's handle on one running endpoint. `E` is what it reports: an
/// [`Event`] for a client, and the peer together with the event for a server.
struct Running<E> {
    /// Injects a packet as if the local kernel had routed it to the tunnel.
    inject: mpsc::Sender<Vec<u8>>,
    /// Receives packets the tunnel authenticated and delivered locally.
    delivered: mpsc::Receiver<Vec<u8>>,
    events: mpsc::UnboundedReceiver<E>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

type Client = Running<Event>;
type Server = Running<(IdentityId, Event)>;

impl<E> Running<E> {
    async fn next_event(&mut self) -> E {
        timeout(STEP_LIMIT, self.events.recv())
            .await
            .expect("timed out waiting for a tunnel event")
            .expect("the event loop stopped")
    }

    async fn wait_for(&mut self, wanted: impl Fn(&E) -> bool) -> E {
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

struct Wiring<E> {
    device: ChannelDevice,
    inject: mpsc::Sender<Vec<u8>>,
    delivered: mpsc::Receiver<Vec<u8>>,
    events_tx: mpsc::UnboundedSender<E>,
    events: mpsc::UnboundedReceiver<E>,
    stop: oneshot::Sender<()>,
    stopped: oneshot::Receiver<()>,
}

fn wiring<E>() -> Wiring<E> {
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

/// One server identity and any number of client identities. Client `n` has
/// the inner address `10.210.0.(2 + n)`.
struct Identities {
    clients: Vec<Arc<PrivateIdentity>>,
    server: Arc<PrivateIdentity>,
}

impl Identities {
    fn generate(clients: usize) -> Self {
        Self {
            clients: (0..clients)
                .map(|_| Arc::new(PrivateIdentity::generate().unwrap()))
                .collect(),
            server: Arc::new(PrivateIdentity::generate().unwrap()),
        }
    }

    fn client_id(&self, index: usize) -> IdentityId {
        self.clients[index].public().id()
    }
}

fn client_inner(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 210, 0, 2 + index as u8)
}

fn spawn_client(
    identities: &Identities,
    index: usize,
    socket: UdpSocket,
    timers: Timers,
) -> Client {
    let mut wiring = wiring();
    let mut client = ClientTunnel::new(
        Arc::clone(&identities.clients[index]),
        Arc::new(identities.server.public().clone()),
        vec!["10.210.0.0/24".parse().unwrap()],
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

/// Starts a server that accepts every client in `identities`.
fn spawn_server(identities: &Identities, socket: UdpSocket, timers: Timers) -> Server {
    spawn_server_with(
        identities,
        identities.clients.len(),
        socket,
        timers,
        Queries::none(),
    )
}

/// Starts a server that accepts the first `enrolled` clients and takes
/// questions and changes from `queries`.
fn spawn_server_with(
    identities: &Identities,
    enrolled: usize,
    socket: UdpSocket,
    timers: Timers,
    queries: Queries<ServerTunnel>,
) -> Server {
    let mut wiring = wiring();
    let mut server = ServerTunnel::new(
        Arc::clone(&identities.server),
        timers,
        Limits::default(),
        Instant::now(),
    )
    .unwrap();

    for (index, client) in identities.clients.iter().enumerate().take(enrolled) {
        server
            .add_peer(ServerPeer {
                identity: client.public().clone(),
                allowed_ips: vec![format!("{}/32", client_inner(index)).parse().unwrap()],
            })
            .unwrap();
    }

    let events_tx = wiring.events_tx;
    let stopped = wiring.stopped;
    let task = tokio::spawn(async move {
        serve_with_queries(
            &mut server,
            &socket,
            &mut wiring.device,
            async {
                let _ = stopped.await;
            },
            |peer, event| {
                let _ = events_tx.send((peer, event));
            },
            queries,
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

/// Binds a server socket, which stays unconnected, and one socket per client
/// connected to it.
async fn sockets(clients: usize) -> (Vec<UdpSocket>, UdpSocket) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client_sockets = Vec::new();

    for _ in 0..clients {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        client.connect(server.local_addr().unwrap()).await.unwrap();
        client_sockets.push(client);
    }

    (client_sockets, server)
}

/// The sockets for the common case of one client.
async fn socket_pair() -> (UdpSocket, UdpSocket) {
    let (mut clients, server) = sockets(1).await;

    (clients.remove(0), server)
}

fn established(event: &Event) -> bool {
    matches!(event, Event::Established { .. })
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

/// Checks that client `index` and the server can exchange inner packets.
async fn assert_traffic_flows(client: &mut Client, index: usize, server: &mut Server, tag: &[u8]) {
    let up = ipv4_packet(client_inner(index), SERVER_INNER, tag);
    let down = ipv4_packet(SERVER_INNER, client_inner(index), tag);

    client.inject.send(up.clone()).await.unwrap();
    assert_eq!(server.next_delivered().await, up);

    server.inject.send(down.clone()).await.unwrap();
    assert_eq!(client.next_delivered().await, down);
}

/// Timers scaled down so that retries, keepalives, and expiry happen within
/// a test.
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

/// Timers that replace the session every few hundred milliseconds and leave
/// everything else at its normal length.
///
/// Only the rekey interval is short. A handshake on a busy machine can take
/// longer than the scaled-down limits of [`fast_timers`], and a test of
/// rekeying should not fail because a handshake was slow.
fn rekey_timers() -> Timers {
    Timers {
        handshake_retransmit_initial: Duration::from_millis(100),
        handshake_retransmit_max: Duration::from_millis(400),
        rekey_after: Duration::from_millis(300),
        ..Timers::default()
    }
}

#[tokio::test]
async fn tunnel_establishes_carries_packets_and_shuts_down() {
    let identities = Identities::generate(1);
    let (client_socket, server_socket) = socket_pair().await;
    let mut server = spawn_server(&identities, server_socket, Timers::default());
    let mut client = spawn_client(&identities, 0, client_socket, Timers::default());

    assert_eq!(
        client.next_event().await,
        Event::Established {
            peer: identities.server.public().id()
        }
    );
    assert_eq!(
        server.next_event().await,
        (
            identities.client_id(0),
            Event::Established {
                peer: identities.client_id(0)
            }
        )
    );

    for round in 0..20_u8 {
        assert_traffic_flows(&mut client, 0, &mut server, &[round; 100]).await;
    }

    // The largest packet the TUN MTU allows.
    assert_traffic_flows(&mut client, 0, &mut server, &[0xee; 1420]).await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn client_keeps_retrying_until_the_server_starts() {
    let identities = Identities::generate(1);
    let (client_socket, server_socket) = socket_pair().await;
    let mut client = spawn_client(&identities, 0, client_socket, fast_timers());

    // Nobody is reading the server's socket yet; several hellos go unanswered.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let mut server = spawn_server(&identities, server_socket, fast_timers());

    client.wait_for(established).await;
    server.wait_for(|(_, event)| established(event)).await;
    assert_traffic_flows(&mut client, 0, &mut server, b"late server").await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn session_is_rekeyed_on_real_timers_while_traffic_continues() {
    let identities = Identities::generate(1);
    let (client_socket, server_socket) = socket_pair().await;
    let mut server = spawn_server(&identities, server_socket, rekey_timers());
    let mut client = spawn_client(&identities, 0, client_socket, rekey_timers());

    client.wait_for(established).await;

    let started = Instant::now();
    let mut round = 0_u8;
    let mut rekeys = 0;

    // Continuous traffic until the session has been replaced twice. Waiting
    // for the rekeys instead of for a fixed time keeps a slow machine from
    // failing the test.
    while rekeys < 2 {
        assert!(
            started.elapsed() < STEP_LIMIT,
            "client rekeyed {rekeys} times in {:?}",
            started.elapsed()
        );
        assert_traffic_flows(&mut client, 0, &mut server, &[round; 32]).await;
        round = round.wrapping_add(1);
        tokio::time::sleep(Duration::from_millis(10)).await;

        while let Ok(event) = client.events.try_recv() {
            match event {
                Event::Rekeyed => rekeys += 1,
                other => panic!("unexpected client event during steady traffic: {other}"),
            }
        }
    }

    // Traffic still flows on the newest session.
    assert_traffic_flows(&mut client, 0, &mut server, b"after two rekeys").await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn server_drops_a_vanished_client_and_accepts_it_again() {
    let identities = Identities::generate(1);
    let (client_socket, server_socket) = socket_pair().await;
    let server_address = server_socket.local_addr().unwrap();
    let mut server = spawn_server(&identities, server_socket, fast_timers());
    let mut client = spawn_client(&identities, 0, client_socket, fast_timers());

    // The server accepts the session first; the client sends data only once
    // the server has answered under the new keys, so wait for both.
    server.wait_for(|(_, event)| established(event)).await;
    client.wait_for(established).await;
    assert_traffic_flows(&mut client, 0, &mut server, b"before").await;

    client.stop().await;

    assert_eq!(
        server.wait_for(|(_, event)| *event != Event::Rekeyed).await,
        (identities.client_id(0), Event::PeerUnreachable)
    );

    // The same client returns with new ephemeral keys, from whatever port
    // the system gives it this time: the server learns addresses, it is not
    // told them.
    let returning = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    returning.connect(server_address).await.unwrap();

    let mut client = spawn_client(&identities, 0, returning, fast_timers());

    client.wait_for(established).await;
    assert_eq!(
        server.next_event().await,
        (
            identities.client_id(0),
            Event::Established {
                peer: identities.client_id(0)
            }
        )
    );
    assert_traffic_flows(&mut client, 0, &mut server, b"after").await;

    client.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn one_server_socket_carries_several_clients_at_once() {
    const CLIENTS: usize = 4;

    let identities = Identities::generate(CLIENTS);
    let (client_sockets, server_socket) = sockets(CLIENTS).await;
    let mut server = spawn_server(&identities, server_socket, Timers::default());
    let mut clients = Vec::new();

    for (index, socket) in client_sockets.into_iter().enumerate() {
        clients.push(spawn_client(&identities, index, socket, Timers::default()));
    }

    for client in &mut clients {
        client.wait_for(established).await;
    }

    let mut connected = Vec::new();

    for _ in 0..CLIENTS {
        let (peer, event) = server.next_event().await;

        assert_eq!(event, Event::Established { peer });
        connected.push(peer);
    }

    for index in 0..CLIENTS {
        assert!(connected.contains(&identities.client_id(index)));
    }

    for round in 0..5_u8 {
        for (index, client) in clients.iter_mut().enumerate() {
            assert_traffic_flows(client, index, &mut server, &[round, index as u8]).await;
        }
    }

    // Every client sends at once; each packet arrives exactly once, and the
    // replies find their way back to the right client.
    for (index, client) in clients.iter().enumerate() {
        let up = ipv4_packet(client_inner(index), SERVER_INNER, b"burst");

        client.inject.send(up).await.unwrap();
    }

    let mut sources = Vec::new();

    for _ in 0..CLIENTS {
        let packet = server.next_delivered().await;

        sources.push(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ));
    }

    sources.sort();
    assert_eq!(sources, (0..CLIENTS).map(client_inner).collect::<Vec<_>>());

    for index in (0..CLIENTS).rev() {
        let down = ipv4_packet(SERVER_INNER, client_inner(index), b"reply");

        server.inject.send(down).await.unwrap();
    }

    for (index, client) in clients.iter_mut().enumerate() {
        assert_eq!(
            client.next_delivered().await,
            ipv4_packet(SERVER_INNER, client_inner(index), b"reply")
        );
    }

    for client in clients {
        client.stop().await;
    }

    server.stop().await;
}

#[tokio::test]
async fn client_that_changes_its_udp_address_keeps_its_session() {
    change_socket(false).await;
}

#[tokio::test]
async fn a_silent_client_can_receive_on_a_new_udp_socket() {
    change_socket(true).await;
}

async fn change_socket(silent: bool) {
    let identities = Identities::generate(2);
    let (mut client_sockets, server_socket) = sockets(2).await;
    let server_address = server_socket.local_addr().unwrap();
    let mut server = spawn_server(&identities, server_socket, Timers::default());
    let mut other = spawn_client(&identities, 1, client_sockets.remove(1), Timers::default());

    // The first client is driven by hand so that its session can be carried
    // over to a second socket, as when a laptop changes network.
    let first_socket = client_sockets.remove(0);
    let mut roaming = ClientTunnel::new(
        Arc::clone(&identities.clients[0]),
        Arc::new(identities.server.public().clone()),
        vec!["10.210.0.0/24".parse().unwrap()],
        Timers::default(),
        Instant::now(),
    );
    let mut wiring = wiring::<Event>();
    let (halt, halted) = oneshot::channel::<()>();
    let events_tx = wiring.events_tx.clone();

    tokio::select! {
        outcome = drive(&mut roaming, &first_socket, &mut wiring.device, async { let _ = halted.await; }, |event| { let _ = events_tx.send(event); }) => outcome.unwrap(),
        event = wiring.events.recv() => {
            assert!(established(&event.unwrap()));
        }
    }

    drop(halt);
    other.wait_for(established).await;

    let second_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let moved_to = second_socket.local_addr().unwrap();

    assert_ne!(moved_to, first_socket.local_addr().unwrap());
    second_socket.connect(server_address).await.unwrap();
    drop(first_socket);
    if silent {
        // Lose the first probe, then drive the retry on a real timer.
        let mut recovery = PathRecovery::new(moved_to, Instant::now());
        assert_eq!(recovery.poll(&mut roaming, Instant::now()).len(), 1);
        tokio::time::sleep_until(recovery.next_timeout().unwrap().into()).await;
        let actions = recovery.poll(&mut roaming, Instant::now());
        let [Action::SendDatagram(probe)] = actions.as_slice() else {
            panic!("expected one path announcement");
        };
        second_socket.send(probe).await.unwrap();
    }

    let events_tx = wiring.events_tx;
    let stopped = wiring.stopped;
    let mut device = wiring.device;
    let task = tokio::spawn(async move {
        drive(
            &mut roaming,
            &second_socket,
            &mut device,
            async {
                let _ = stopped.await;
            },
            |event| {
                let _ = events_tx.send(event);
            },
        )
        .await
    });
    let mut client = Running {
        inject: wiring.inject,
        delivered: wiring.delivered,
        events: wiring.events,
        stop: wiring.stop,
        task,
    };

    // The same session, from a new address, with no handshake in between.
    if !silent {
        assert_traffic_flows(&mut client, 0, &mut server, b"moved").await;
    }
    assert_eq!(
        server
            .wait_for(|(_, event)| matches!(event, Event::Roamed { .. }))
            .await,
        (
            identities.client_id(0),
            Event::Roamed { endpoint: moved_to }
        )
    );
    if silent {
        let push = ipv4_packet(SERVER_INNER, client_inner(0), b"push");
        server.inject.send(push.clone()).await.unwrap();
        assert_eq!(client.next_delivered().await, push);
    }
    assert!(client.events.try_recv().is_err());
    assert_traffic_flows(&mut other, 1, &mut server, b"unaffected").await;

    client.stop().await;
    other.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn running_tunnels_answer_questions_from_other_tasks() {
    let identities = Identities::generate(1);
    let (client_socket, server_socket) = socket_pair().await;
    let (ask_client, client_queries) = queries::channel::<ClientTunnel>(4);
    let (ask_server, server_queries) = queries::channel::<ServerTunnel>(4);

    // Before either loop runs, the state is what `new` leaves behind.
    let mut client_wiring = wiring::<Event>();
    let mut client = ClientTunnel::new(
        Arc::clone(&identities.clients[0]),
        Arc::new(identities.server.public().clone()),
        vec!["10.210.0.0/24".parse().unwrap()],
        Timers::default(),
        Instant::now(),
    );
    let client_events = client_wiring.events_tx;
    let client_stopped = client_wiring.stopped;
    let client_task = tokio::spawn(async move {
        drive_with_queries(
            &mut client,
            &client_socket,
            &mut client_wiring.device,
            async {
                let _ = client_stopped.await;
            },
            |event| {
                let _ = client_events.send(event);
            },
            client_queries,
        )
        .await
    });

    let mut server_wiring = wiring::<(IdentityId, Event)>();
    let mut server = ServerTunnel::new(
        Arc::clone(&identities.server),
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )
    .unwrap();

    server
        .add_peer(ServerPeer {
            identity: identities.clients[0].public().clone(),
            allowed_ips: vec!["10.210.0.2/32".parse().unwrap()],
        })
        .unwrap();

    let server_events = server_wiring.events_tx;
    let server_stopped = server_wiring.stopped;
    let server_task = tokio::spawn(async move {
        serve_with_queries(
            &mut server,
            &server_socket,
            &mut server_wiring.device,
            async {
                let _ = server_stopped.await;
            },
            |peer, event| {
                let _ = server_events.send((peer, event));
            },
            server_queries,
        )
        .await
    });

    let mut client_running: Client = Running {
        inject: client_wiring.inject,
        delivered: client_wiring.delivered,
        events: client_wiring.events,
        stop: client_wiring.stop,
        task: client_task,
    };
    let mut server_running: Server = Running {
        inject: server_wiring.inject,
        delivered: server_wiring.delivered,
        events: server_wiring.events,
        stop: server_wiring.stop,
        task: server_task,
    };

    client_running.wait_for(established).await;
    server_running
        .wait_for(|(_, event)| established(event))
        .await;

    // Answered inside the event loops, so the view is consistent.
    let client_state = timeout(STEP_LIMIT, ask_client.ask(|client| client.state()))
        .await
        .unwrap();
    let peers = timeout(
        STEP_LIMIT,
        ask_server.ask(|server| server.peers().collect::<Vec<_>>()),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(client_state, Some(TunnelState::Established));
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].identity, identities.client_id(0));
    assert_eq!(peers[0].state, TunnelState::Established);
    assert!(
        peers[0].endpoint.is_some(),
        "the server should know the client's address"
    );

    // Asking does not disturb the tunnel.
    assert_traffic_flows(&mut client_running, 0, &mut server_running, b"asked").await;

    client_running.stop().await;
    server_running.stop().await;

    // Once the loops have ended there is nobody to answer.
    assert!(ask_client.ask(|client| client.state()).await.is_none());
    assert!(
        ask_server
            .ask(|server| server.peers().count())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn peers_are_added_and_removed_while_the_server_runs() {
    // Quick retries, so the client that is not enrolled yet tries again soon
    // after it is; everything else at its normal length.
    let timers = Timers {
        handshake_retransmit_initial: Duration::from_millis(100),
        handshake_retransmit_max: Duration::from_millis(400),
        handshake_attempt_limit: Duration::from_millis(1_500),
        ..Timers::default()
    };
    let identities = Identities::generate(2);
    let (mut client_sockets, server_socket) = sockets(2).await;
    let (control, queries) = queries::channel::<ServerTunnel>(4);
    let mut server = spawn_server_with(&identities, 1, server_socket, timers, queries);
    let late_socket = client_sockets.pop().unwrap();
    let mut first = spawn_client(&identities, 0, client_sockets.pop().unwrap(), timers);
    let mut late = spawn_client(&identities, 1, late_socket, timers);

    first.wait_for(established).await;
    server.wait_for(|(_, event)| established(event)).await;
    assert_traffic_flows(&mut first, 0, &mut server, b"first").await;

    // The second client is unknown to the server and gets nowhere.
    let enrolled = timeout(STEP_LIMIT, control.ask(|server| server.peers().count()))
        .await
        .unwrap();

    assert_eq!(enrolled, Some(1));

    // Enrolled from another task, it connects without the server stopping.
    let late_identity = identities.clients[1].public().clone();
    let added = timeout(
        STEP_LIMIT,
        control.change(move |server| {
            server.add_peer(ServerPeer {
                identity: late_identity,
                allowed_ips: vec![format!("{}/32", client_inner(1)).parse().unwrap()],
            })
        }),
    )
    .await
    .unwrap();

    assert_eq!(added, Some(Ok(())));

    late.wait_for(established).await;

    let late_id = identities.client_id(1);

    server
        .wait_for(|(peer, event)| *peer == late_id && established(event))
        .await;
    assert_traffic_flows(&mut late, 1, &mut server, b"late").await;
    assert_traffic_flows(&mut first, 0, &mut server, b"still").await;

    // Revoked, the first client is cut off at once; the other is not.
    let first_id = identities.client_id(0);
    let removed = timeout(
        STEP_LIMIT,
        control.change(move |server| server.remove_peer(&first_id)),
    )
    .await
    .unwrap();

    assert_eq!(removed, Some(true));

    first
        .inject
        .send(ipv4_packet(client_inner(0), SERVER_INNER, b"revoked"))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(300), server.delivered.recv())
            .await
            .is_err(),
        "a removed peer's packet was delivered"
    );
    assert_traffic_flows(&mut late, 1, &mut server, b"after").await;

    first.stop().await;
    late.stop().await;
    server.stop().await;
}

#[tokio::test]
async fn renewal_routes_only_the_selected_exchange_over_the_auxiliary_socket() {
    exercise_renewal(false, 1452).await;
    exercise_renewal(false, 1252).await;
    exercise_renewal(false, 1100).await;
}

#[tokio::test]
async fn renewal_retries_on_the_primary_only_after_a_fresh_attempt() {
    exercise_renewal(true, 1252).await;
}

async fn exercise_renewal(lose_auxiliary: bool, primary_up: usize) {
    use quantunnel::runtime::{drive_with_renewal, drive_with_renewal_observed};
    let move_auth = primary_up == 1100;
    let primary_only = primary_up == 1452;
    use quantunnel::tunnel::ServerAction;
    use quantunnel::tunnel::renewal::{Capacity, RenewalPlan};
    use quantunnel::wire::header::{MessageType, decode_datagram};

    let ids = Identities::generate(1);
    let (mut sockets, remote) = sockets(2).await;
    let primary = sockets.pop().unwrap();
    let auxiliary = sockets.pop().unwrap();
    let home = primary.local_addr().unwrap();
    let other = auxiliary.local_addr().unwrap();
    let timers = Timers {
        handshake_attempt_limit: Duration::from_secs(2),
        ..rekey_timers()
    };
    let mut server = ServerTunnel::new(
        ids.server.clone(),
        timers,
        Limits::default(),
        Instant::now(),
    )
    .unwrap();
    server
        .add_peer(ServerPeer {
            identity: ids.clients[0].public().clone(),
            allowed_ips: vec!["10.210.0.2/32".parse().unwrap()],
        })
        .unwrap();
    let mut client = ClientTunnel::new(
        ids.clients[0].clone(),
        Arc::new(ids.server.public().clone()),
        vec!["10.210.0.1/32".parse().unwrap()],
        timers,
        Instant::now(),
    );
    let plan = RenewalPlan::choose(
        Capacity {
            up: primary_up,
            down: 1252,
        },
        Some(Capacity {
            up: 1452,
            down: 1452,
        }),
    )
    .unwrap();
    let mut io = wiring::<Event>();
    let wrong_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    wrong_peer.connect(home).await.unwrap();
    for invalid in [&primary, &wrong_peer] {
        let result = drive_with_renewal(
            &mut client,
            &primary,
            invalid,
            plan,
            &mut io.device,
            async {},
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    let mut snapshot = None;
    let mut sent = 0u64;
    let mut received_bytes = 0u64;
    let driver = drive_with_renewal_observed(
        &mut client,
        (&primary, &auxiliary),
        plan,
        &mut io.device,
        async {
            let _ = io.stopped.await;
        },
        |event| io.events_tx.send(event).unwrap(),
        |stats| snapshot = Some(stats),
    );
    let exchange = async {
        let mut buf = [0; 2048];
        let mut connected = false;
        let mut injected = false;
        let mut assisted = 0;
        let mut assisted_auth = false;
        let mut delivered = false;
        let mut timed_out = false;
        let mut renewed = false;
        let packet = ipv4_packet(client_inner(0), SERVER_INNER, b"while renewing");
        while !renewed || !delivered {
            tokio::select! {
                Some(event) = io.events.recv() => match event {
                    Event::HandshakeTimedOut => timed_out = true,
                    Event::Rekeyed => renewed = true,
                    _ => {}
                },
                received = remote.recv_from(&mut buf) => {
                    let (len,source) = received.unwrap();
                    let kind = decode_datagram(&buf[..len]).unwrap().0.message_type();
                    if connected && kind == MessageType::ClientHello && !injected {
                        io.inject.send(packet.clone()).await.unwrap();
                        injected = true;
                    }
                    if source == other {
                        assert!(connected);
                        if kind == MessageType::ClientAuth {
                            assert!(move_auth);
                            assisted_auth = true;
                        } else {
                            assert_eq!(kind, MessageType::ClientHello);
                        }
                        sent += len as u64;
                        assisted += 1;
                        if lose_auxiliary { continue; }
                    } else {
                        assert_eq!(source, home);
                        if connected && kind == MessageType::ClientHello {
                            assert!(primary_only || (lose_auxiliary && assisted > 0));
                        }
                    }
                    for action in server.handle_datagram(source,&buf[..len],Instant::now()) {
                        match action {
                            ServerAction::SendDatagram{destination,datagram} => {
                                let n = remote.send_to(&datagram,destination).await.unwrap();
                                if destination == other { received_bytes += n as u64; }
                            }
                            ServerAction::DeliverPacket(data) => {
                                assert_eq!(data,packet);
                                delivered = true;
                            }
                            ServerAction::Event{event,..} => match event {
                                Event::Established{..} => connected = true,
                                Event::Roamed{..} => panic!("data endpoint moved"),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(assisted > 0, !primary_only);
        assert_eq!(assisted_auth, move_auth);
        assert_eq!(timed_out, lose_auxiliary);
        assert_eq!(server.peer(&ids.client_id(0)).unwrap().endpoint, Some(home));
        io.stop.send(()).unwrap();
    };
    timeout(STEP_LIMIT, async {
        let (result, ()) = tokio::join!(driver, exchange);
        result.unwrap();
    })
    .await
    .unwrap();
    let stats = snapshot.unwrap();
    eprintln!("primary_up={primary_up} drop={lose_auxiliary} {stats:?}");
    assert_eq!(stats.plan, plan);
    assert_eq!(stats.rekeys, 1);
    assert_eq!(stats.auxiliary_sent, sent);
    assert_eq!(stats.auxiliary_received, received_bytes);
    assert_eq!(stats.fallbacks, u64::from(lose_auxiliary));
    assert_eq!(stats.send_errors, 0);
    assert!(!stats.auxiliary_disabled);
}
