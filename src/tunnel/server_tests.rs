//! Drives one [`ServerTunnel`] and several [`ClientTunnel`]s over a
//! simulated network in which every client has its own UDP address.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::tests::{ipv4_packet, ipv6_packet, message_type, networks, seconds};
use super::{
    Action, ClientTunnel, Endpoint, Event, Limits, PeerError, ServerAction, ServerPeer,
    ServerTunnel, Timers, TunnelState,
};
use crate::crypto::identity::{IdentityId, PrivateIdentity};
use crate::handshake::{Initiator, InitiatorEvent};
use crate::wire::header::{MessageType, decode_datagram};
use crate::wire::messages::CLIENT_HELLO_WITH_COOKIE_LENGTH;

const SERVER_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 1);

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

struct Client {
    tunnel: ClientTunnel,
    recovery: Option<super::PathRecovery<SocketAddr>>,
    identity: Arc<PrivateIdentity>,
    /// The UDP address this client's datagrams leave from and arrive at.
    address: SocketAddr,
    /// The client's address inside the tunnel.
    inner: Ipv4Addr,
    events: Vec<Event>,
    delivered: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    /// Loses everything this client sends and everything sent to it.
    offline: bool,
}

struct Net {
    server: ServerTunnel,
    server_identity: Arc<PrivateIdentity>,
    clients: Vec<Client>,
    timers: Timers,
    now: Instant,
    to_server: VecDeque<(SocketAddr, Vec<u8>)>,
    to_clients: VecDeque<(SocketAddr, Vec<u8>)>,
    server_events: Vec<(IdentityId, Event)>,
    server_delivered: Vec<Vec<u8>>,
    server_sent: Vec<(SocketAddr, Vec<u8>)>,
}

impl Net {
    /// Creates a server without peers.
    fn new(limits: Limits) -> Self {
        let timers = Timers::default();
        let server_identity = Arc::new(PrivateIdentity::generate().unwrap());
        let now = Instant::now();

        Self {
            server: ServerTunnel::new(Arc::clone(&server_identity), timers, limits, now).unwrap(),
            server_identity,
            clients: Vec::new(),
            timers,
            now,
            to_server: VecDeque::new(),
            to_clients: VecDeque::new(),
            server_events: Vec::new(),
            server_delivered: Vec::new(),
            server_sent: Vec::new(),
        }
    }

    /// Creates a server and `count` connected clients. Client `n` has the
    /// inner address `10.210.0.(2 + n)` and its own UDP address.
    fn connected(count: usize) -> Self {
        let mut net = Self::new(Limits::default());

        for index in 0..count {
            let inner = Ipv4Addr::new(10, 210, 0, 2 + index as u8);

            net.add_client(&[&format!("{inner}/32")], inner);
            net.start(index);
        }

        net.pump();

        for index in 0..count {
            assert_eq!(net.clients[index].tunnel.state(), TunnelState::Established);
            assert_eq!(net.server_state(index), TunnelState::Established);
        }

        net
    }

    /// Adds a client and configures it on the server as the owner of
    /// `allowed_ips`. It does nothing until [`Net::start`].
    fn add_client(&mut self, allowed_ips: &[&str], inner: Ipv4Addr) -> usize {
        let identity = Arc::new(PrivateIdentity::generate().unwrap());
        let index = self.clients.len();

        self.server
            .add_peer(ServerPeer {
                identity: identity.public().clone(),
                allowed_ips: networks(allowed_ips),
            })
            .unwrap();
        self.clients.push(Client {
            tunnel: self.new_tunnel(&identity),
            recovery: None,
            identity,
            address: address(&format!("198.51.100.{}:40000", 10 + index)),
            inner,
            events: Vec::new(),
            delivered: Vec::new(),
            sent: Vec::new(),
            offline: false,
        });

        index
    }

    fn new_tunnel(&self, identity: &Arc<PrivateIdentity>) -> ClientTunnel {
        ClientTunnel::new(
            Arc::clone(identity),
            Arc::new(self.server_identity.public().clone()),
            // Other clients are reached through the server.
            networks(&["10.210.0.0/24", "fd00:210::/64"]),
            self.timers,
            self.now,
        )
    }

    /// Lets a client send its first ClientHello.
    fn start(&mut self, index: usize) {
        let actions = self.clients[index].tunnel.handle_timeout(self.now);

        self.apply_client(index, actions);
    }

    fn id(&self, index: usize) -> IdentityId {
        self.clients[index].identity.public().id()
    }

    fn server_state(&self, index: usize) -> TunnelState {
        self.server.peer(&self.id(index)).unwrap().state
    }

    fn server_endpoint(&self, index: usize) -> Option<SocketAddr> {
        self.server.peer(&self.id(index)).unwrap().endpoint
    }

    /// The events the server reported about one client.
    fn server_events_for(&self, index: usize) -> Vec<Event> {
        let id = self.id(index);

        self.server_events
            .iter()
            .filter(|(peer, _)| *peer == id)
            .map(|(_, event)| *event)
            .collect()
    }

    fn apply_client(&mut self, index: usize, actions: Vec<Action>) {
        let client = &mut self.clients[index];

        for action in actions {
            match action {
                Action::SendDatagram(datagram) => {
                    if !client.offline {
                        self.to_server.push_back((client.address, datagram.clone()));
                    }

                    client.sent.push(datagram);
                }
                Action::DeliverPacket(packet) => client.delivered.push(packet),
                Action::Event(event) => client.events.push(event),
            }
        }
    }

    fn apply_server(&mut self, actions: Vec<ServerAction>) {
        for action in actions {
            match action {
                ServerAction::SendDatagram {
                    destination,
                    datagram,
                } => {
                    self.to_clients.push_back((destination, datagram.clone()));
                    self.server_sent.push((destination, datagram));
                }
                ServerAction::DeliverPacket(packet) => self.server_delivered.push(packet),
                ServerAction::Event { peer, event } => self.server_events.push((peer, event)),
            }
        }
    }

    /// Hands the server one datagram as if it had arrived from `source`.
    fn server_receives(&mut self, source: SocketAddr, datagram: &[u8]) -> Vec<ServerAction> {
        let actions = self.server.handle_datagram(source, datagram, self.now);

        self.apply_server(actions.clone());

        actions
    }

    /// Delivers queued datagrams until the network is quiet. A datagram for
    /// an address no online client has is lost.
    fn pump(&mut self) {
        for _ in 0..100_000 {
            if let Some((source, datagram)) = self.to_server.pop_front() {
                self.server_receives(source, &datagram);
            } else if let Some((destination, datagram)) = self.to_clients.pop_front() {
                let receiver = self
                    .clients
                    .iter()
                    .position(|client| client.address == destination && !client.offline);

                if let Some(index) = receiver {
                    let actions = self.clients[index]
                        .tunnel
                        .handle_datagram(&datagram, self.now);

                    if let Some(recovery) = &mut self.clients[index].recovery {
                        recovery.observe(&destination, &actions);
                    }
                    self.apply_client(index, actions);
                }
            } else {
                return;
            }
        }

        panic!("the network never became quiet");
    }

    /// Moves time forward, firing every timer on the way in order.
    fn advance(&mut self, duration: Duration) {
        let target = self.now + duration;

        for _ in 0..1_000_000 {
            let next = self
                .clients
                .iter()
                .map(|client| client.tunnel.next_timeout())
                .chain([self.server.next_timeout()])
                .flatten()
                .min()
                .filter(|next| *next <= target);

            let Some(next) = next else {
                self.now = target;
                return;
            };

            self.now = self.now.max(next);

            for index in 0..self.clients.len() {
                let due = self.clients[index]
                    .tunnel
                    .next_timeout()
                    .is_some_and(|due| due <= self.now);

                if due {
                    let actions = self.clients[index].tunnel.handle_timeout(self.now);

                    self.apply_client(index, actions);
                }
            }

            if self
                .server
                .next_timeout()
                .is_some_and(|due| due <= self.now)
            {
                let actions = self.server.handle_timeout(self.now);

                self.apply_server(actions);
            }

            self.pump();
        }

        panic!("a timer kept firing without making progress");
    }

    /// Protects an inner packet at a client without sending it.
    fn client_seals(
        &mut self,
        index: usize,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        payload: &[u8],
    ) -> Vec<u8> {
        let packet = ipv4_packet(source, destination, payload);
        let mut actions = self.clients[index]
            .tunnel
            .handle_inner_packet(&packet, self.now);

        assert_eq!(actions.len(), 1, "the client should have sealed one packet");

        match actions.remove(0) {
            Action::SendDatagram(datagram) => datagram,
            other => panic!("expected a datagram, got {other:?}"),
        }
    }

    /// Sends an inner packet from a client's own address to `destination`.
    fn client_sends(&mut self, index: usize, destination: Ipv4Addr, payload: &[u8]) {
        let (inner, source) = (self.clients[index].inner, self.clients[index].address);
        let datagram = self.client_seals(index, inner, destination, payload);

        if !self.clients[index].offline {
            self.to_server.push_back((source, datagram));
        }

        self.pump();
    }

    /// Seals a ready-made inner packet at a client and hands it to the
    /// server from the client's address.
    fn client_sends_packet(&mut self, index: usize, packet: &[u8]) {
        let source = self.clients[index].address;
        let actions = self.clients[index]
            .tunnel
            .handle_inner_packet(packet, self.now);

        for action in actions {
            if let Action::SendDatagram(datagram) = action {
                self.to_server.push_back((source, datagram));
            }
        }

        self.pump();
    }

    /// Feeds the server an inner packet from its own network device.
    fn server_sends(&mut self, destination: Ipv4Addr, payload: &[u8]) {
        let packet = ipv4_packet(SERVER_INNER, destination, payload);
        let actions = self.server.handle_inner_packet(&packet, self.now);

        self.apply_server(actions);
        self.pump();
    }

    /// Checks that a client and the server can still exchange inner packets.
    fn assert_traffic_flows(&mut self, index: usize) {
        let inner = self.clients[index].inner;
        let up = self.server_delivered.len();
        let down = self.clients[index].delivered.len();

        self.client_sends(index, SERVER_INNER, b"up");
        self.server_sends(inner, b"down");

        assert_eq!(self.server_delivered.len(), up + 1, "client {index} up");
        assert_eq!(
            self.server_delivered.last().unwrap(),
            &ipv4_packet(inner, SERVER_INNER, b"up")
        );
        assert_eq!(
            self.clients[index].delivered.len(),
            down + 1,
            "client {index} down"
        );
    }
}

/// Starts a handshake that belongs to nobody the server knows.
fn stranger_hello(net: &Net) -> (Initiator, Vec<u8>) {
    Initiator::start(
        Arc::new(PrivateIdentity::generate().unwrap()),
        Arc::new(net.server_identity.public().clone()),
    )
    .unwrap()
}

fn sent_types(actions: &[ServerAction]) -> Vec<MessageType> {
    actions
        .iter()
        .map(|action| match action {
            ServerAction::SendDatagram { datagram, .. } => message_type(datagram),
            other => panic!("expected only datagrams, got {other:?}"),
        })
        .collect()
}

#[test]
fn several_clients_hold_independent_sessions() {
    let mut net = Net::connected(3);

    for index in 0..3 {
        assert_eq!(
            net.server_events_for(index),
            [Event::Established {
                peer: net.id(index)
            }]
        );
        assert_eq!(net.server_endpoint(index), Some(net.clients[index].address));
        assert_eq!(
            net.clients[index].events,
            [Event::Established {
                peer: net.server_identity.public().id()
            }]
        );
    }

    assert_eq!(net.server.pending_handshakes(), 0);
    assert_eq!(net.server.peers().count(), 3);

    for _ in 0..3 {
        for index in 0..3 {
            net.assert_traffic_flows(index);
        }
    }
}

#[test]
fn an_inner_packet_goes_only_to_the_peer_that_owns_its_destination() {
    let mut net = Net::connected(3);

    net.server_sent.clear();
    net.server_sends(net.clients[1].inner, b"for the second client");

    assert_eq!(net.server_sent.len(), 1);
    assert_eq!(net.server_sent[0].0, net.clients[1].address);
    assert_eq!(net.clients[0].delivered.len(), 0);
    assert_eq!(net.clients[1].delivered.len(), 1);
    assert_eq!(net.clients[2].delivered.len(), 0);
}

#[test]
fn inner_packets_for_nobody_or_for_a_disconnected_peer_are_dropped() {
    let mut net = Net::connected(1);
    let waiting = net.add_client(&["10.210.0.50/32"], Ipv4Addr::new(10, 210, 0, 50));

    net.server_sent.clear();
    // No peer owns this address.
    net.server_sends(Ipv4Addr::new(10, 210, 0, 99), b"nobody");
    // A configured peer that has never connected.
    net.server_sends(net.clients[waiting].inner, b"not yet");
    // Not an IPv4 packet at all.
    let actions = net.server.handle_inner_packet(&[0x60; 40], net.now);

    assert!(actions.is_empty());
    assert!(net.server_sent.is_empty());
}

#[test]
fn a_peer_cannot_send_from_an_address_that_belongs_to_another() {
    let mut net = Net::connected(2);
    let (victim, sender) = (net.clients[0].inner, net.clients[1].address);
    let forged = net.client_seals(1, victim, SERVER_INNER, b"forged");

    net.server_receives(sender, &forged);

    assert!(net.server_delivered.is_empty());
    net.assert_traffic_flows(1);
}

#[test]
fn nested_networks_belong_to_the_most_specific_peer_in_both_directions() {
    let mut net = Net::new(Limits::default());
    let wide = net.add_client(&["10.210.0.0/24"], Ipv4Addr::new(10, 210, 0, 8));
    let host = net.add_client(&["10.210.0.9/32"], Ipv4Addr::new(10, 210, 0, 9));

    net.start(wide);
    net.start(host);
    net.pump();

    // Outbound: the host route wins for its one address.
    net.server_sends(Ipv4Addr::new(10, 210, 0, 9), b"host");
    net.server_sends(Ipv4Addr::new(10, 210, 0, 200), b"wide");

    assert_eq!(net.clients[host].delivered.len(), 1);
    assert_eq!(net.clients[wide].delivered.len(), 1);

    // Inbound: the wide peer may use its network except the address inside
    // it that belongs to the other peer.
    let address = net.clients[wide].address;
    let own = net.client_seals(wide, Ipv4Addr::new(10, 210, 0, 200), SERVER_INNER, b"own");
    let stolen = net.client_seals(wide, Ipv4Addr::new(10, 210, 0, 9), SERVER_INNER, b"stolen");

    net.server_receives(address, &own);
    net.server_receives(address, &stolen);

    assert_eq!(
        net.server_delivered,
        [ipv4_packet(
            Ipv4Addr::new(10, 210, 0, 200),
            SERVER_INNER,
            b"own"
        )]
    );
    net.assert_traffic_flows(host);

    let wide_traffic = net
        .server
        .peer(&net.clients[wide].identity.public().id())
        .unwrap()
        .traffic;
    assert_eq!(wide_traffic.packets_received, 1);
    assert_eq!(
        wide_traffic.bytes_received,
        ipv4_packet(Ipv4Addr::new(10, 210, 0, 200), SERVER_INNER, b"own").len() as u64
    );
}

#[test]
fn a_client_that_moves_keeps_its_session_and_replies_follow_it() {
    let mut net = Net::connected(2);
    let moved = address("203.0.113.99:51000");

    net.clients[0].address = moved;
    net.server_sent.clear();
    net.client_sends(0, SERVER_INNER, b"from the new network");

    assert_eq!(net.server_endpoint(0), Some(moved));
    assert_eq!(
        net.server_events_for(0).last(),
        Some(&Event::Roamed { endpoint: moved })
    );
    assert_eq!(net.server_delivered.len(), 1);

    net.server_sends(net.clients[0].inner, b"reply");

    assert_eq!(net.server_sent.last().unwrap().0, moved);
    assert_eq!(net.clients[0].delivered.len(), 1);
    // No new handshake was needed and nobody else was affected.
    assert_eq!(net.clients[0].events.len(), 1);
    assert_eq!(net.server_endpoint(1), Some(net.clients[1].address));
    assert_eq!(net.server_events_for(1).len(), 1);

    // Staying put reports nothing further.
    net.assert_traffic_flows(0);
    assert_eq!(net.server_events_for(0).len(), 2);
}

#[test]
fn an_idle_client_that_moves_is_found_again_by_its_keepalive() {
    let mut net = Net::connected(1);
    let moved = address("203.0.113.99:51000");

    net.clients[0].address = moved;
    // The server's probe goes to the old address and is lost; the client's
    // own probe arrives from the new one.
    net.advance(seconds(15));

    assert_eq!(net.server_endpoint(0), Some(moved));
    assert_eq!(net.clients[0].tunnel.state(), TunnelState::Established);
    assert_eq!(net.server_state(0), TunnelState::Established);
    net.assert_traffic_flows(0);
}

#[test]
fn a_replayed_or_delayed_frame_from_elsewhere_does_not_move_the_peer() {
    let mut net = Net::connected(1);
    let home = net.clients[0].address;
    let attacker = address("192.0.2.66:6666");
    let inner = net.clients[0].inner;

    let delayed = net.client_seals(0, inner, SERVER_INNER, b"delayed");
    let recorded = net.client_seals(0, inner, SERVER_INNER, b"recorded");

    net.server_receives(home, &recorded);
    assert_eq!(net.server_delivered.len(), 1);

    // An exact replay is rejected outright.
    net.server_receives(attacker, &recorded);
    assert_eq!(net.server_delivered.len(), 1);
    assert_eq!(net.server_endpoint(0), Some(home));

    // A frame the attacker held back is authentic and is delivered, but it
    // is older than what the server has seen, so it says nothing about
    // where the peer is.
    net.server_receives(attacker, &delayed);
    assert_eq!(net.server_delivered.len(), 2);
    assert_eq!(net.server_endpoint(0), Some(home));

    // A forged frame from elsewhere changes nothing either.
    let mut forged = net.client_seals(0, inner, SERVER_INNER, b"forged");

    *forged.last_mut().unwrap() ^= 1;
    net.server_receives(attacker, &forged);

    assert_eq!(net.server_endpoint(0), Some(home));
    assert_eq!(net.server_events_for(0).len(), 1);
}

#[test]
fn handshake_replies_go_to_the_address_each_message_came_from() {
    let mut net = Net::new(Limits::default());
    let index = net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));
    let first = net.clients[index].address;
    let second = address("203.0.113.99:51000");

    net.start(index);

    let (_, client_hello) = net.to_server.pop_front().unwrap();
    let actions = net.server_receives(first, &client_hello);

    assert_eq!(sent_types(&actions), [MessageType::ServerHello]);
    assert_eq!(net.server_sent.last().unwrap().0, first);

    // The client changes network in the middle of the handshake.
    net.clients[index].address = second;
    net.to_clients.clear();

    let server_hello = net.server_sent.last().unwrap().1.clone();
    let actions = net.clients[index]
        .tunnel
        .handle_datagram(&server_hello, net.now);

    net.apply_client(index, actions);
    net.pump();

    assert_eq!(net.clients[index].tunnel.state(), TunnelState::Established);
    assert_eq!(net.server_endpoint(index), Some(second));
    // A first session is established where it completes; that is not a move.
    assert_eq!(
        net.server_events_for(index),
        [Event::Established {
            peer: net.id(index)
        }]
    );
    net.assert_traffic_flows(index);
}

#[test]
fn a_rekey_from_a_new_address_moves_the_peer() {
    let mut net = Net::connected(1);
    let moved = address("203.0.113.99:51000");

    // The client's rekey is due, but its network is down: the hello and the
    // keepalive it sends are lost.
    net.clients[0].offline = true;
    net.now += seconds(120);

    let actions = net.clients[0].tunnel.handle_timeout(net.now);

    net.apply_client(0, actions);
    assert_eq!(
        net.clients[0]
            .sent
            .iter()
            .filter(|datagram| message_type(datagram) == MessageType::ClientHello)
            .count(),
        2
    );

    // It comes back on another network and retransmits only the hello, so
    // the first frame the server sees from the new address is the one that
    // completes the new handshake.
    net.clients[0].offline = false;
    net.clients[0].address = moved;
    net.advance(seconds(1));

    assert_eq!(
        net.server_events_for(0)[1..],
        [Event::Rekeyed, Event::Roamed { endpoint: moved }]
    );
    assert_eq!(net.server_endpoint(0), Some(moved));
    net.assert_traffic_flows(0);
}

#[test]
fn a_silent_peer_is_dropped_without_disturbing_the_others() {
    let mut net = Net::connected(3);

    net.clients[1].offline = true;
    net.advance(seconds(40));

    assert_eq!(
        net.server_events_for(1).last(),
        Some(&Event::PeerUnreachable)
    );
    assert_eq!(net.server_state(1), TunnelState::Reconnecting);
    assert_eq!(net.server_endpoint(1), None);
    assert_eq!(net.server.session_table_len(), 2);

    for index in [0, 2] {
        assert_eq!(net.server_events_for(index).len(), 1);
        assert_eq!(net.server_state(index), TunnelState::Established);
        net.assert_traffic_flows(index);
    }

    // Nothing is sent to a peer without a session.
    net.server_sent.clear();
    net.server_sends(net.clients[1].inner, b"into the void");
    assert!(net.server_sent.is_empty());

    // It comes back with a fresh handshake.
    net.clients[1].offline = false;
    net.advance(seconds(10));

    assert_eq!(net.server_state(1), TunnelState::Established);
    assert_eq!(net.server_endpoint(1), Some(net.clients[1].address));
    net.assert_traffic_flows(1);
}

#[test]
fn every_peer_is_rekeyed_on_its_own_schedule() {
    let mut net = Net::connected(2);

    net.advance(seconds(60));

    // A third client connects a minute after the others.
    let late = net.add_client(&["10.210.0.40/32"], Ipv4Addr::new(10, 210, 0, 40));

    net.start(late);
    net.pump();

    for second in 0..300_u64 {
        net.advance(seconds(1));

        for index in 0..3 {
            net.assert_traffic_flows(index);
            assert_eq!(
                net.server_state(index),
                TunnelState::Established,
                "client {index} at {second} s"
            );
        }
    }

    for index in 0..3 {
        let rekeys = net
            .server_events_for(index)
            .iter()
            .filter(|event| **event == Event::Rekeyed)
            .count();

        assert!(rekeys >= 2, "client {index} was rekeyed {rekeys} times");
    }

    assert_eq!(net.server.pending_handshakes(), 0);

    // Retired sessions leave the table: one per peer, or two for the ten
    // seconds after a rekey.
    net.advance(seconds(11));
    assert!((3..=6).contains(&net.server.session_table_len()));
    net.clients
        .iter_mut()
        .for_each(|client| client.offline = true);
    net.advance(seconds(200));
    assert_eq!(net.server.session_table_len(), 0);
}

#[test]
fn a_stranger_gets_a_server_hello_and_nothing_more() {
    let mut net = Net::connected(1);
    let source = address("192.0.2.5:5000");
    let (mut stranger, client_hello) = stranger_hello(&net);
    let actions = net.server_receives(source, &client_hello);

    assert_eq!(sent_types(&actions), [MessageType::ServerHello]);

    let ServerAction::SendDatagram { datagram, .. } = &actions[0] else {
        unreachable!();
    };
    let InitiatorEvent::Send(client_auth) = stranger.handle_datagram(datagram) else {
        panic!("the stranger should answer the ServerHello");
    };

    // Its identity is not a configured peer: no ServerAuth, no session.
    assert!(net.server_receives(source, &client_auth).is_empty());
    assert_eq!(net.server.pending_handshakes(), 1);

    net.advance(seconds(10));

    assert_eq!(net.server.pending_handshakes(), 0);
    assert_eq!(net.server_events.len(), 1);
    net.assert_traffic_flows(0);
}

#[test]
fn a_loaded_server_asks_for_a_cookie_and_then_accepts_the_client() {
    let mut net = Net::new(Limits {
        max_pending_handshakes: 4,
        ..Limits::default()
    });
    let index = net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));

    // Hellos with forged source addresses take three of the four places.
    for host in 1..=3 {
        let (_, hello) = stranger_hello(&net);
        let actions = net.server_receives(address(&format!("192.0.2.{host}:1000")), &hello);

        assert_eq!(sent_types(&actions), [MessageType::ServerHello]);
    }

    assert!(net.server.is_under_load());

    // More of them now cost the server one HMAC each and no place.
    for host in 4..=20 {
        let (_, hello) = stranger_hello(&net);
        let actions = net.server_receives(address(&format!("192.0.2.{host}:1000")), &hello);

        assert_eq!(sent_types(&actions), [MessageType::CookieReply]);
    }

    assert_eq!(net.server.pending_handshakes(), 3);

    // A real client can receive at its address, so it gets through, with no
    // timer involved.
    net.server_sent.clear();
    net.to_clients.clear();
    net.start(index);
    net.pump();

    assert_eq!(net.clients[index].tunnel.state(), TunnelState::Established);
    assert_eq!(net.server_state(index), TunnelState::Established);
    assert_eq!(
        message_type(&net.server_sent[0].1),
        MessageType::CookieReply
    );

    let hellos: Vec<usize> = net.clients[index]
        .sent
        .iter()
        .filter(|datagram| message_type(datagram) == MessageType::ClientHello)
        .map(|datagram| decode_datagram(datagram).unwrap().1.len())
        .collect();

    assert_eq!(hellos.len(), 2);
    assert_eq!(hellos[1], CLIENT_HELLO_WITH_COOKIE_LENGTH);
    net.assert_traffic_flows(index);
}

/// Obtains a cookie for `source` and returns a ClientHello that carries it.
fn hello_with_cookie(net: &mut Net, source: SocketAddr) -> Vec<u8> {
    let (mut initiator, hello) = stranger_hello(net);
    let actions = net.server_receives(source, &hello);

    assert_eq!(sent_types(&actions), [MessageType::CookieReply]);

    let ServerAction::SendDatagram { datagram, .. } = &actions[0] else {
        unreachable!();
    };

    match initiator.handle_datagram(datagram) {
        InitiatorEvent::Send(with_cookie) => with_cookie,
        _ => panic!("the initiator should repeat its hello with the cookie"),
    }
}

#[test]
fn a_cookie_is_worthless_from_any_other_address() {
    let mut net = Net::new(Limits {
        max_pending_handshakes: 4,
        ..Limits::default()
    });

    for host in 1..=3 {
        let (_, hello) = stranger_hello(&net);

        net.server_receives(address(&format!("192.0.2.{host}:1000")), &hello);
    }

    let owner = address("198.51.100.1:2000");
    let with_cookie = hello_with_cookie(&mut net, owner);

    for thief in ["198.51.100.2:2000", "198.51.100.1:2001"] {
        let actions = net.server_receives(address(thief), &with_cookie);

        assert_eq!(sent_types(&actions), [MessageType::CookieReply]);
    }

    assert_eq!(net.server.pending_handshakes(), 3);

    let actions = net.server_receives(owner, &with_cookie);

    assert_eq!(sent_types(&actions), [MessageType::ServerHello]);
    assert_eq!(net.server.pending_handshakes(), 4);
}

#[test]
fn pending_handshakes_are_bounded_even_for_clients_with_cookies() {
    let mut net = Net::new(Limits {
        max_pending_handshakes: 4,
        ..Limits::default()
    });

    for host in 1..=3 {
        let (_, hello) = stranger_hello(&net);

        net.server_receives(address(&format!("192.0.2.{host}:1000")), &hello);
    }

    let fourth = hello_with_cookie(&mut net, address("198.51.100.1:2000"));
    let fifth = hello_with_cookie(&mut net, address("198.51.100.2:2000"));

    assert_eq!(
        sent_types(&net.server_receives(address("198.51.100.1:2000"), &fourth)),
        [MessageType::ServerHello]
    );
    assert_eq!(net.server.pending_handshakes(), 4);

    // Full: even a proven address is turned away until a place frees up.
    assert!(
        net.server_receives(address("198.51.100.2:2000"), &fifth)
            .is_empty()
    );
    assert_eq!(net.server.pending_handshakes(), 4);

    // A repeat of a hello that has a place still gets its cached answer.
    assert_eq!(
        sent_types(&net.server_receives(address("198.51.100.1:2000"), &fourth)),
        [MessageType::ServerHello]
    );

    // Once stalled entries are eligible for replacement, a real client
    // can establish a session without waiting for the table to drain.
    net.now += net.timers.handshake_retransmit_initial;
    let client = net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));
    net.start(client);
    net.pump();
    assert_eq!(net.server_state(client), TunnelState::Established);
    assert_eq!(net.server.pending_handshakes(), 3);
    net.assert_traffic_flows(client);

    net.advance(seconds(10));

    assert_eq!(net.server.pending_handshakes(), 0);
    assert!(!net.server.is_under_load());
}

#[test]
fn cached_hello_replies_stay_at_the_original_address() {
    let mut net = Net::new(Limits::default());
    let (_, hello) = stranger_hello(&net);
    let original = address("192.0.2.10:40000");
    let elsewhere = address("192.0.2.10:40001");

    let reply = net.server_receives(original, &hello);
    assert_eq!(sent_types(&reply), [MessageType::ServerHello]);
    assert!(net.server_receives(elsewhere, &hello).is_empty());
    assert_eq!(
        sent_types(&net.server_receives(original, &hello)),
        [MessageType::ServerHello]
    );
    assert_eq!(net.server.pending_handshakes(), 1);
}

#[test]
fn one_address_cannot_start_handshakes_faster_than_its_allowance() {
    let refill = Duration::from_millis(500);
    let mut net = Net::new(Limits {
        hello_burst: 2,
        hello_refill_interval: refill,
        ..Limits::default()
    });
    let answered = |net: &mut Net, source: &str| {
        let (_, hello) = stranger_hello(net);

        !net.server_receives(address(source), &hello).is_empty()
    };

    // The port does not matter: clients behind one NAT share the allowance.
    assert!(answered(&mut net, "192.0.2.1:1000"));
    assert!(answered(&mut net, "192.0.2.1:1001"));
    assert!(!answered(&mut net, "192.0.2.1:1002"));
    assert_eq!(net.server.pending_handshakes(), 2);

    // Another address is not affected.
    assert!(answered(&mut net, "192.0.2.2:1000"));

    net.now += refill;

    assert!(answered(&mut net, "192.0.2.1:1003"));
    assert!(!answered(&mut net, "192.0.2.1:1004"));
}

#[test]
fn a_repeated_hello_does_not_use_up_the_allowance() {
    let mut net = Net::new(Limits {
        hello_burst: 1,
        hello_refill_interval: Duration::from_secs(3600),
        ..Limits::default()
    });
    let source = address("192.0.2.1:1000");
    let (_, hello) = stranger_hello(&net);
    let first = net.server_receives(source, &hello);

    for _ in 0..5 {
        assert_eq!(net.server_receives(source, &hello), first);
    }

    assert_eq!(net.server.pending_handshakes(), 1);
}

#[test]
fn peers_that_conflict_are_refused_and_leave_nothing_behind() {
    let mut net = Net::connected(1);
    let existing = net.clients[0].identity.public().clone();
    let newcomer = PrivateIdentity::generate().unwrap().public().clone();
    let peer = |identity: &crate::crypto::identity::PublicIdentity, allowed: &[&str]| ServerPeer {
        identity: identity.clone(),
        allowed_ips: networks(allowed),
    };

    assert_eq!(
        net.server
            .add_peer(peer(net.server_identity.public(), &["10.210.0.70/32"])),
        Err(PeerError::OwnIdentity)
    );
    assert_eq!(
        net.server.add_peer(peer(&existing, &["10.210.0.70/32"])),
        Err(PeerError::DuplicateIdentity(existing.id()))
    );
    // Its second network is the first client's; the first must not stay
    // behind in the routing table.
    assert_eq!(
        net.server
            .add_peer(peer(&newcomer, &["10.210.0.70/32", "10.210.0.2/32"])),
        Err(PeerError::DuplicateNetwork(
            "10.210.0.2/32".parse().unwrap()
        ))
    );
    assert_eq!(
        net.server
            .add_peer(peer(&newcomer, &["10.210.0.71/32", "10.210.0.71/32"])),
        Err(PeerError::DuplicateNetwork(
            "10.210.0.71/32".parse().unwrap()
        ))
    );
    assert_eq!(net.server.peers().count(), 1);
    assert!(net.server.peer(&newcomer.id()).is_none());

    // Both networks are free for a peer that asks for them properly.
    net.server
        .add_peer(peer(&newcomer, &["10.210.0.70/32", "10.210.0.71/32"]))
        .unwrap();
    assert_eq!(net.server.peers().count(), 2);
    assert_eq!(
        net.server.peer(&newcomer.id()).unwrap().state,
        TunnelState::Handshaking
    );
    net.assert_traffic_flows(0);
}

#[test]
fn a_removed_peer_loses_its_sessions_at_once_and_can_be_added_again() {
    let mut net = Net::connected(2);
    let removed = net.id(0);
    let (inner, source) = (net.clients[0].inner, net.clients[0].address);

    assert_eq!(net.server.session_table_len(), 2);
    assert!(net.server.remove_peer(&removed));
    assert!(!net.server.remove_peer(&removed));
    assert!(net.server.peer(&removed).is_none());
    assert_eq!(net.server.session_table_len(), 1);

    // Its frames no longer open and nothing is routed to it.
    let frame = net.client_seals(0, inner, SERVER_INNER, b"still here?");

    assert!(net.server_receives(source, &frame).is_empty());
    net.server_sent.clear();
    net.server_sends(inner, b"anyone?");
    assert!(net.server_sent.is_empty());

    // Its handshakes get as far as any stranger's.
    net.advance(seconds(60));
    assert_ne!(net.clients[0].tunnel.state(), TunnelState::Established);
    net.assert_traffic_flows(1);

    net.server
        .add_peer(ServerPeer {
            identity: net.clients[0].identity.public().clone(),
            allowed_ips: networks(&[&format!("{inner}/32")]),
        })
        .unwrap();
    net.advance(seconds(40));

    assert_eq!(net.clients[0].tunnel.state(), TunnelState::Established);
    net.assert_traffic_flows(0);
}

#[test]
fn a_peer_removed_in_the_middle_of_its_handshake_gets_no_session() {
    let mut net = Net::new(Limits::default());
    let index = net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));
    let source = net.clients[index].address;

    net.start(index);

    // Run the handshake up to the point where only the client's proof is
    // missing.
    let mut confirmation = None;

    for _ in 0..10 {
        if let Some((_, datagram)) = net.to_server.pop_front() {
            if message_type(&datagram).is_traffic() {
                confirmation = Some(datagram);
                break;
            }

            net.server_receives(source, &datagram);
        }

        if let Some((_, datagram)) = net.to_clients.pop_front() {
            let actions = net.clients[index]
                .tunnel
                .handle_datagram(&datagram, net.now);

            net.apply_client(index, actions);
        }
    }

    let confirmation = confirmation.expect("the client should have sent its confirmation");
    let id = net.id(index);

    assert!(net.server.remove_peer(&id));
    assert!(net.server_receives(source, &confirmation).is_empty());
    assert!(net.server_events.is_empty());
    assert_eq!(net.server.pending_handshakes(), 0);
}

#[test]
fn a_client_recovers_at_its_next_retransmission_when_the_server_forgot_it() {
    let mut net = Net::new(Limits::default());
    let index = net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));
    let source = net.clients[index].address;

    net.start(index);

    // The server answers the hello; its ServerHello reaches the client, but
    // the client's ClientAuth and everything after it is lost for longer
    // than the server keeps an unfinished handshake.
    let (_, client_hello) = net.to_server.pop_front().unwrap();

    net.server_receives(source, &client_hello);

    let (_, server_hello) = net.to_clients.pop_front().unwrap();
    let actions = net.clients[index]
        .tunnel
        .handle_datagram(&server_hello, net.now);

    net.apply_client(index, actions);
    net.to_server.clear();
    net.clients[index].offline = true;
    net.advance(seconds(10));

    assert_eq!(net.server.pending_handshakes(), 0);
    assert_eq!(net.clients[index].tunnel.state(), TunnelState::Handshaking);

    // The path works again. The client is 10 s into a 30 s attempt; it must
    // not need the remaining 20 s to notice.
    net.clients[index].offline = false;
    net.advance(seconds(8));

    assert_eq!(net.clients[index].tunnel.state(), TunnelState::Established);
    assert!(
        net.clients[index]
            .events
            .iter()
            .all(|event| *event != Event::HandshakeTimedOut)
    );
    net.assert_traffic_flows(index);
}

#[test]
fn datagrams_only_a_server_sends_are_ignored_by_a_server() {
    let mut net = Net::connected(1);
    let source = net.clients[0].address;
    let recorded: Vec<Vec<u8>> = net
        .server_sent
        .iter()
        .map(|(_, datagram)| datagram.clone())
        .collect();

    assert!(!recorded.is_empty());

    for datagram in &recorded {
        assert!(net.server_receives(source, datagram).is_empty());
    }

    for junk in [Vec::new(), vec![0; 15], vec![2; 16], vec![0xff; 2049]] {
        assert!(net.server_receives(source, &junk).is_empty());
    }

    assert_eq!(net.server_events.len(), 1);
    net.assert_traffic_flows(0);
}

#[test]
fn a_server_without_work_has_no_timeout_and_timeouts_stay_in_the_future() {
    let mut net = Net::new(Limits::default());

    assert_eq!(net.server.next_timeout(), None);
    assert!(net.server.handle_timeout(net.now).is_empty());

    for index in 0..3 {
        let inner = Ipv4Addr::new(10, 210, 0, 2 + index);
        let client = net.add_client(&[&format!("{inner}/32")], inner);

        net.start(client);
    }

    net.pump();

    for _ in 0..300 {
        net.advance(Duration::from_millis(900));

        let next = net.server.next_timeout().expect("sessions have deadlines");

        assert!(next > net.now);
    }
}

fn v6(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// A server and two connected clients that each own an IPv4 and an IPv6
/// address: `10.210.0.(2 + n)` and `fd00:210::(2 + n)`.
fn dual_stack() -> Net {
    let mut net = Net::new(Limits::default());

    for index in 0..2_u8 {
        let inner = Ipv4Addr::new(10, 210, 0, 2 + index);

        net.add_client(
            &[
                &format!("{inner}/32"),
                &format!("fd00:210::{}/128", 2 + index),
            ],
            inner,
        );
        net.start(usize::from(index));
    }

    net.pump();

    net
}

#[test]
fn ipv6_packets_cross_in_both_directions() {
    let mut net = dual_stack();
    let up = ipv6_packet(v6("fd00:210::2"), v6("fd00:210::1"), b"up");
    let down = ipv6_packet(v6("fd00:210::1"), v6("fd00:210::3"), b"down");

    net.client_sends_packet(0, &up);

    assert_eq!(net.server_delivered, [up]);

    let actions = net.server.handle_inner_packet(&down, net.now);

    net.apply_server(actions);
    net.pump();

    assert!(net.clients[0].delivered.is_empty());
    assert_eq!(net.clients[1].delivered, [down]);

    // IPv4 is carried by the same sessions.
    net.assert_traffic_flows(0);
    net.assert_traffic_flows(1);
}

#[test]
fn an_ipv6_source_is_held_to_the_same_rule_as_an_ipv4_one() {
    let mut net = dual_stack();

    // Another peer's address, and one that nobody owns.
    for source in ["fd00:210::2", "fd00:210::99", "2001:db8::1"] {
        net.client_sends_packet(1, &ipv6_packet(v6(source), v6("fd00:210::1"), b"forged"));
    }

    assert!(net.server_delivered.is_empty());

    // The peer's own address still works.
    let own = ipv6_packet(v6("fd00:210::3"), v6("fd00:210::1"), b"own");

    net.client_sends_packet(1, &own);

    assert_eq!(net.server_delivered, [own]);
}

#[test]
fn a_peer_allowed_only_ipv4_cannot_send_or_be_sent_ipv6() {
    let mut net = Net::connected(1);
    let packet = ipv6_packet(v6("fd00:210::2"), v6("fd00:210::1"), b"six");

    net.client_sends_packet(0, &packet);

    assert!(net.server_delivered.is_empty());

    let actions = net.server.handle_inner_packet(
        &ipv6_packet(v6("fd00:210::1"), v6("fd00:210::2"), b"six"),
        net.now,
    );

    assert!(actions.is_empty(), "no peer owns that address");
    net.assert_traffic_flows(0);
}

#[test]
fn the_two_families_share_a_table_without_colliding() {
    let mut net = dual_stack();
    let stranger = PrivateIdentity::generate().unwrap();
    let peer = |allowed: &[&str]| ServerPeer {
        identity: stranger.public().clone(),
        allowed_ips: networks(allowed),
    };

    // An IPv6 network that is taken is refused, and nothing of the peer
    // that asked for it stays behind.
    let Err(PeerError::DuplicateNetwork(network)) = net
        .server
        .add_peer(peer(&["10.210.0.9/32", "fd00:210::3/128"]))
    else {
        panic!("a network that is already owned was accepted");
    };

    assert_eq!(network.to_string(), "fd00:210::3/128");

    // The whole of one family and the whole of the other are different
    // networks, though both are written with a prefix of zero.
    net.server
        .add_peer(peer(&["10.210.0.9/32", "::/0"]))
        .unwrap();

    let outside = ipv6_packet(v6("fd00:210::1"), v6("2001:db8::7"), b"out");
    let actions = net.server.handle_inner_packet(&outside, net.now);

    // The new peer owns the address and has no session yet.
    assert!(actions.is_empty());
    net.assert_traffic_flows(0);
}

#[test]
fn a_path_hint_moves_a_silent_client_only_after_delivery() {
    let mut net = Net::connected(1);
    let old = net.clients[0].address;
    let new = address("203.0.113.10:53000");
    net.clients[0].address = new;
    let client = &mut net.clients[0].tunnel;
    let deadline = client.next_timeout();
    let traffic = client.traffic();
    let actions = client.notify_path_change(net.now);
    assert!(matches!(actions.as_slice(), [Action::SendDatagram(_)]));
    for offset in 0..1000 {
        assert!(
            client
                .notify_path_change(net.now + Duration::from_millis(offset))
                .is_empty()
        );
    }
    assert_eq!(client.next_timeout(), deadline);
    assert_eq!(client.traffic(), traffic);
    assert_eq!(net.server_endpoint(0), Some(old));
    // Lose the first announcement, then retry on the new path.
    net.advance(seconds(1));
    let retry = net.clients[0].tunnel.notify_path_change(net.now);
    assert_ne!(actions, retry);
    net.apply_client(0, retry);
    net.pump();
    assert_eq!(net.server_endpoint(0), Some(new));
    net.server_sends(net.clients[0].inner, b"push");
    assert_eq!(net.clients[0].delivered.len(), 1);
}

#[test]
fn path_hints_do_not_keep_an_offline_session_alive() {
    let mut net = Net::connected(1);
    net.clients[0].offline = true;
    for _ in 0..40 {
        let actions = net.clients[0].tunnel.notify_path_change(net.now);
        net.apply_client(0, actions);
        net.advance(seconds(1));
    }
    assert!(net.clients[0].events.contains(&Event::PeerUnreachable));
    assert!(net.clients[0].tunnel.notify_path_change(net.now).is_empty());
}

#[test]
fn a_path_hint_leaves_due_timers_and_expiry_to_the_event_loop() {
    let mut net = Net::connected(1);
    let client = &mut net.clients[0].tunnel;
    assert!(
        client
            .notify_path_change(net.now + net.timers.keepalive_interval)
            .is_empty()
    );
    let now = net.now + net.timers.session_hard_expiry;
    assert!(client.notify_path_change(now).is_empty());
    assert!(
        client
            .handle_timeout(now)
            .contains(&Action::Event(Event::SessionExpired))
    );
}

mod mobility;

#[test]
fn path_change_during_rekey_keeps_downlink_working_before_the_retry() {
    let mut net = Net::connected(1);
    net.clients[0].offline = true;
    net.now += net.timers.rekey_after;
    let actions = net.clients[0].tunnel.handle_timeout(net.now);
    net.apply_client(0, actions);
    net.clients[0].offline = false;
    net.clients[0].address = address("203.0.113.10:53000");
    let actions = net.clients[0].tunnel.notify_path_change(net.now);
    net.apply_client(0, actions);
    net.pump();
    net.server_sends(net.clients[0].inner, b"before rekey");
    assert_eq!(net.clients[0].delivered.len(), 1);
    assert_eq!(net.clients[0].tunnel.traffic().rekeys, 0);
    net.advance(seconds(1));
    assert_eq!(net.clients[0].tunnel.traffic().rekeys, 1);
    net.assert_traffic_flows(0);
}
mod renewal;
