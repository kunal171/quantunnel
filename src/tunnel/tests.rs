//! Drives a [`ClientTunnel`] against a [`ServerTunnel`] with simulated time.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    Action, ClientTunnel, Endpoint, Event, Limits, ServerAction, ServerPeer, ServerTunnel, Timers,
    TunnelState,
};
use crate::crypto::identity::PrivateIdentity;
use crate::net::cidr::IpCidr;
use crate::wire::header::{MessageType, decode_datagram};

const CLIENT_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 2);
const SERVER_INNER: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 1);

/// The UDP address the client sends from until a test moves it.
fn home_address() -> SocketAddr {
    "198.51.100.7:40000".parse().unwrap()
}

pub(super) fn networks(texts: &[&str]) -> Vec<IpCidr> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

pub(super) fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// Builds a minimal IPv4 packet with `payload` after a 20-byte header.
pub(super) fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_length = 20 + payload.len();
    let mut packet = vec![0_u8; 20];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet.extend_from_slice(payload);

    packet
}

pub(super) fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0_u8; 40];

    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet.extend_from_slice(payload);

    packet
}

pub(super) fn message_type(datagram: &[u8]) -> MessageType {
    decode_datagram(datagram).unwrap().0.message_type()
}

#[derive(Default)]
struct Side {
    events: Vec<Event>,
    delivered: Vec<Vec<u8>>,
    /// Every datagram this side tried to send, with the time it was sent.
    sent: Vec<(Duration, Vec<u8>)>,
    /// Drops everything this side sends.
    drop_all: bool,
    /// Drops only the handshake messages this side sends.
    drop_handshake: bool,
    /// Drops only the traffic frames this side sends.
    drop_traffic: bool,
}

impl Side {
    fn drops(&self, datagram: &[u8]) -> bool {
        let traffic = message_type(datagram).is_traffic();

        self.drop_all || (traffic && self.drop_traffic) || (!traffic && self.drop_handshake)
    }

    fn sent_of(&self, wanted: MessageType) -> Vec<Duration> {
        self.sent
            .iter()
            .filter(|(_, datagram)| message_type(datagram) == wanted)
            .map(|(time, _)| *time)
            .collect()
    }

    fn count(&self, wanted: Event) -> usize {
        self.events.iter().filter(|event| **event == wanted).count()
    }
}

struct Pair {
    client: ClientTunnel,
    server: ServerTunnel,
    client_identity: Arc<PrivateIdentity>,
    server_identity: Arc<PrivateIdentity>,
    /// The UDP address the client's datagrams arrive from.
    client_address: SocketAddr,
    /// Where the server addressed each datagram it sent.
    server_destinations: Vec<SocketAddr>,
    timers: Timers,
    start: Instant,
    now: Instant,
    to_server: VecDeque<Vec<u8>>,
    to_client: VecDeque<Vec<u8>>,
    client_side: Side,
    server_side: Side,
}

impl Pair {
    /// Creates both ends. Nothing is delivered until [`Pair::pump`] runs.
    fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    fn with_limits(limits: Limits) -> Self {
        let timers = Timers::default();
        let client_identity = Arc::new(PrivateIdentity::generate().unwrap());
        let server_identity = Arc::new(PrivateIdentity::generate().unwrap());
        let start = Instant::now();
        let mut server =
            ServerTunnel::new(Arc::clone(&server_identity), timers, limits, start).unwrap();

        server
            .add_peer(ServerPeer {
                identity: client_identity.public().clone(),
                allowed_ips: networks(&["10.210.0.2/32"]),
            })
            .unwrap();

        let (client, first) = Self::new_client(&client_identity, &server_identity, timers, start);
        let mut pair = Self {
            client,
            server,
            client_identity,
            server_identity,
            client_address: home_address(),
            server_destinations: Vec::new(),
            timers,
            start,
            now: start,
            to_server: VecDeque::new(),
            to_client: VecDeque::new(),
            client_side: Side::default(),
            server_side: Side::default(),
        };

        pair.apply_client(first);

        pair
    }

    fn new_client(
        client_identity: &Arc<PrivateIdentity>,
        server_identity: &Arc<PrivateIdentity>,
        timers: Timers,
        now: Instant,
    ) -> (ClientTunnel, Vec<Action>) {
        let mut client = ClientTunnel::new(
            Arc::clone(client_identity),
            Arc::new(server_identity.public().clone()),
            vec!["10.210.0.1/32".parse().unwrap()],
            timers,
            now,
        );

        assert_eq!(client.next_timeout(), Some(now));

        let first = client.handle_timeout(now);

        (client, first)
    }

    /// Creates both ends and completes the first handshake.
    fn established() -> Self {
        let mut pair = Self::new();

        pair.pump();
        assert_eq!(pair.client.state(), TunnelState::Established);
        assert_eq!(pair.server_state(), TunnelState::Established);

        pair
    }

    /// The server's view of the one client these tests configure.
    fn server_state(&self) -> TunnelState {
        self.server_peer().state
    }

    fn server_peer(&self) -> super::PeerStatus {
        self.server
            .peer(&self.client_identity.public().id())
            .expect("the client is a configured peer")
    }

    fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    fn apply_client(&mut self, actions: Vec<Action>) {
        let elapsed = self.elapsed();

        for action in actions {
            match action {
                Action::SendDatagram(datagram) => {
                    if !self.client_side.drops(&datagram) {
                        self.to_server.push_back(datagram.clone());
                    }

                    self.client_side.sent.push((elapsed, datagram));
                }
                Action::DeliverPacket(packet) => self.client_side.delivered.push(packet),
                Action::Event(event) => self.client_side.events.push(event),
            }
        }
    }

    fn apply_server(&mut self, actions: Vec<ServerAction>) {
        let elapsed = self.elapsed();

        for action in actions {
            match action {
                ServerAction::SendDatagram {
                    destination,
                    datagram,
                } => {
                    // A datagram sent to an address the client has left is
                    // lost, like on a real network.
                    if !self.server_side.drops(&datagram) && destination == self.client_address {
                        self.to_client.push_back(datagram.clone());
                    }

                    self.server_destinations.push(destination);
                    self.server_side.sent.push((elapsed, datagram));
                }
                ServerAction::DeliverPacket(packet) => self.server_side.delivered.push(packet),
                ServerAction::Event { peer, event } => {
                    assert_eq!(peer, self.client_identity.public().id());
                    self.server_side.events.push(event);
                }
            }
        }
    }

    /// Delivers queued datagrams until both directions are quiet.
    fn pump(&mut self) {
        for _ in 0..10_000 {
            if let Some(datagram) = self.to_server.pop_front() {
                let actions = self
                    .server
                    .handle_datagram(self.client_address, &datagram, self.now);
                self.apply_server(actions);
            } else if let Some(datagram) = self.to_client.pop_front() {
                let actions = self.client.handle_datagram(&datagram, self.now);
                self.apply_client(actions);
            } else {
                return;
            }
        }

        panic!("the two ends never stopped answering each other");
    }

    /// Moves time forward, firing every timer on the way in order.
    fn advance(&mut self, duration: Duration) {
        let target = self.now + duration;

        for _ in 0..100_000 {
            let next = [self.client.next_timeout(), self.server.next_timeout()]
                .into_iter()
                .flatten()
                .min()
                .filter(|next| *next <= target);

            let Some(next) = next else {
                self.now = target;
                return;
            };

            self.now = self.now.max(next);

            if self
                .client
                .next_timeout()
                .is_some_and(|due| due <= self.now)
            {
                let actions = self.client.handle_timeout(self.now);
                self.apply_client(actions);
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

    fn client_sends_inner(&mut self, payload: &[u8]) {
        let packet = ipv4_packet(CLIENT_INNER, SERVER_INNER, payload);
        let actions = self.client.handle_inner_packet(&packet, self.now);

        self.apply_client(actions);
        self.pump();
    }

    fn server_sends_inner(&mut self, payload: &[u8]) {
        let packet = ipv4_packet(SERVER_INNER, CLIENT_INNER, payload);
        let actions = self.server.handle_inner_packet(&packet, self.now);

        self.apply_server(actions);
        self.pump();
    }

    /// Checks that an inner packet crosses the tunnel in both directions.
    fn assert_traffic_flows(&mut self) {
        let before_server = self.server_side.delivered.len();
        let before_client = self.client_side.delivered.len();

        self.client_sends_inner(b"up");
        self.server_sends_inner(b"down");

        assert_eq!(self.server_side.delivered.len(), before_server + 1);
        assert_eq!(self.client_side.delivered.len(), before_client + 1);
        assert!(self.server_side.delivered.last().unwrap().ends_with(b"up"));
        assert!(
            self.client_side
                .delivered
                .last()
                .unwrap()
                .ends_with(b"down")
        );
    }
}

#[test]
fn handshake_establishes_both_ends_without_any_timer() {
    let pair = Pair::established();

    assert_eq!(
        pair.client_side.events,
        [Event::Established {
            peer: pair.server_identity.public().id()
        }]
    );
    assert_eq!(
        pair.server_side.events,
        [Event::Established {
            peer: pair.client_identity.public().id()
        }]
    );
    assert_eq!(pair.elapsed(), Duration::ZERO);
    assert_eq!(pair.server.pending_handshakes(), 0);
}

#[test]
fn inner_packets_cross_in_both_directions() {
    let mut pair = Pair::established();

    pair.assert_traffic_flows();
    pair.assert_traffic_flows();
}

#[test]
fn inner_packets_are_dropped_before_a_session_exists() {
    let mut pair = Pair::new();

    pair.client_sends_inner(b"too early");

    assert!(pair.client_side.sent_of(MessageType::Data).is_empty());
    assert!(pair.server_side.delivered.is_empty());
}

#[test]
fn inbound_packets_from_a_source_outside_allowed_ips_are_dropped() {
    let mut pair = Pair::established();
    let spoofed = ipv4_packet(Ipv4Addr::new(192, 168, 1, 1), SERVER_INNER, b"spoof");
    let actions = pair.client.handle_inner_packet(&spoofed, pair.now);

    pair.apply_client(actions);
    pair.pump();

    // The frame was sent and authenticated, but its inner source is not one
    // the server allows this peer to use.
    assert_eq!(pair.client_side.sent_of(MessageType::Data).len(), 1);
    assert!(pair.server_side.delivered.is_empty());
}

#[test]
fn outbound_packets_that_are_not_ip_are_never_sent() {
    let mut pair = Pair::established();
    let mut truncated = ipv6_packet("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap(), b"");

    // Claims eight bytes that are not there.
    truncated[5] = 8;

    for packet in [
        truncated,
        vec![0x60; 39],
        vec![0x50; 60],
        vec![0x45, 0x00],
        Vec::new(),
    ] {
        let actions = pair.client.handle_inner_packet(&packet, pair.now);

        assert!(actions.is_empty());
    }
}

#[test]
fn client_hello_is_retransmitted_with_doubling_intervals_then_replaced() {
    let mut pair = Pair::new();

    pair.client_side.drop_all = true;
    pair.to_server.clear();
    pair.advance(seconds(29));

    let hellos = pair.client_side.sent_of(MessageType::ClientHello);
    let times: Vec<u64> = hellos.iter().map(Duration::as_secs).collect();

    assert_eq!(times, [0, 1, 3, 7, 15, 23]);

    let first_attempt: Vec<&Vec<u8>> = pair.client_side.sent.iter().map(|(_, d)| d).collect();

    assert!(first_attempt.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(pair.client_side.events.is_empty());

    // At the attempt limit the client gives up and starts over with new keys.
    pair.advance(seconds(1));

    assert_eq!(pair.client_side.events, [Event::HandshakeTimedOut]);
    assert_eq!(pair.client_side.sent.len(), 7);
    assert_ne!(pair.client_side.sent[6].1, pair.client_side.sent[5].1);
    assert_eq!(pair.client.state(), TunnelState::Handshaking);
}

#[test]
fn client_connects_once_an_absent_server_appears() {
    let mut pair = Pair::new();

    pair.client_side.drop_all = true;
    pair.to_server.clear();
    pair.advance(seconds(100));

    assert_eq!(pair.client.state(), TunnelState::Handshaking);
    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 3);

    pair.client_side.drop_all = false;
    pair.advance(seconds(10));

    assert_eq!(pair.client.state(), TunnelState::Established);
    pair.assert_traffic_flows();
}

#[test]
fn lost_confirmation_is_repeated_with_a_fresh_counter() {
    let mut pair = Pair::new();

    pair.client_side.drop_traffic = true;
    pair.pump();

    // The client has authenticated the server, but the server has not seen
    // the client's proof, so neither end has a usable session.
    assert_eq!(pair.client.state(), TunnelState::Handshaking);
    assert_eq!(pair.server_state(), TunnelState::Handshaking);
    assert_eq!(pair.server.pending_handshakes(), 1);
    assert!(
        pair.server_side
            .sent_of(MessageType::KeepaliveResponse)
            .is_empty()
    );

    pair.client_side.drop_traffic = false;
    pair.advance(seconds(1));

    let keepalives: Vec<&Vec<u8>> = pair
        .client_side
        .sent
        .iter()
        .map(|(_, datagram)| datagram)
        .filter(|datagram| message_type(datagram) == MessageType::Keepalive)
        .collect();

    assert_eq!(keepalives.len(), 2);
    assert_eq!(decode_datagram(keepalives[0]).unwrap().0.counter(), 1);
    assert_eq!(decode_datagram(keepalives[1]).unwrap().0.counter(), 2);
    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.server_state(), TunnelState::Established);
    pair.assert_traffic_flows();
}

#[test]
fn unconfirmed_session_is_abandoned_when_the_server_no_longer_holds_its_half() {
    let mut pair = Pair::new();

    pair.client_side.drop_traffic = true;
    pair.pump();

    // The server keeps an unfinished handshake for 10 s. Until then the
    // client keeps confirming.
    pair.advance(seconds(10) - Duration::from_millis(1));

    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 0);
    assert_eq!(pair.server.pending_handshakes(), 1);

    pair.advance(Duration::from_millis(1));

    // Nobody can answer the confirmation any more, so the client does not
    // spend the other 20 s of its attempt on it.
    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 1);
    assert_eq!(pair.client.state(), TunnelState::Handshaking);
    assert_eq!(pair.server_state(), TunnelState::Handshaking);

    // It starts over at once, and connects as soon as the path works.
    pair.client_side.drop_traffic = false;
    pair.advance(seconds(2));

    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 1);
    pair.assert_traffic_flows();
}

#[test]
fn unconfirmed_session_never_outlives_the_attempt_limit() {
    let mut pair = Pair::new();

    // Everything is lost for 22 s. The retransmission at 23 s gets through,
    // but the confirmation does not: only 7 s of the attempt are left, less
    // than the 10 s the server would wait.
    pair.client_side.drop_all = true;
    pair.advance(seconds(22));
    pair.client_side.drop_all = false;
    pair.client_side.drop_traffic = true;
    pair.advance(seconds(8) - Duration::from_millis(1));

    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 0);
    assert_eq!(pair.server.pending_handshakes(), 1);
    // The confirmation at 23 s and its repeats at 24 s and 26 s.
    assert_eq!(pair.client_side.sent_of(MessageType::Keepalive).len(), 3);

    pair.advance(Duration::from_millis(1));

    assert_eq!(pair.client_side.count(Event::HandshakeTimedOut), 1);
}

#[test]
fn idle_tunnel_stays_up_on_keepalives() {
    let mut pair = Pair::established();

    pair.advance(seconds(95));

    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.server_state(), TunnelState::Established);
    assert_eq!(pair.client_side.events.len(), 1);
    assert_eq!(pair.server_side.events.len(), 1);

    let probes = pair.client_side.sent_of(MessageType::Keepalive).len()
        + pair.server_side.sent_of(MessageType::Keepalive).len();
    let answers = pair
        .client_side
        .sent_of(MessageType::KeepaliveResponse)
        .len()
        + pair
            .server_side
            .sent_of(MessageType::KeepaliveResponse)
            .len();

    // One confirmation keepalive, then one probe per quiet interval.
    assert!((9..=20).contains(&probes), "probes sent: {probes}");
    assert_eq!(probes, answers);
}

#[test]
fn traffic_postpones_keepalive_probes() {
    let mut pair = Pair::established();

    for _ in 0..30 {
        pair.advance(seconds(1));
        pair.assert_traffic_flows();
    }

    // Only the confirmation keepalive: steady traffic is proof of life.
    assert_eq!(pair.client_side.sent_of(MessageType::Keepalive).len(), 1);
    assert!(pair.server_side.sent_of(MessageType::Keepalive).is_empty());
}

#[test]
fn silent_peer_is_declared_unreachable_and_the_client_reconnects() {
    let mut pair = Pair::established();

    pair.client_side.drop_all = true;
    pair.server_side.drop_all = true;
    pair.advance(seconds(39));

    assert_eq!(pair.client.state(), TunnelState::Established);

    pair.advance(seconds(1));

    assert_eq!(pair.client_side.count(Event::PeerUnreachable), 1);
    assert_eq!(pair.server_side.count(Event::PeerUnreachable), 1);
    assert_eq!(pair.client.state(), TunnelState::Reconnecting);
    assert_eq!(pair.server_state(), TunnelState::Reconnecting);

    // Three probes, each left unanswered.
    assert_eq!(
        pair.client_side.sent_of(MessageType::Keepalive).len(),
        1 + 3
    );

    // Nothing is sent with keys the peer may no longer hold.
    let before = pair.client_side.sent_of(MessageType::Data).len();

    pair.client_sends_inner(b"into the void");

    assert_eq!(pair.client_side.sent_of(MessageType::Data).len(), before);

    pair.client_side.drop_all = false;
    pair.server_side.drop_all = false;
    pair.advance(seconds(10));

    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.server_state(), TunnelState::Established);
    assert_eq!(
        pair.client_side.events.last(),
        Some(&Event::Established {
            peer: pair.server_identity.public().id()
        })
    );
    pair.assert_traffic_flows();
}

#[test]
fn session_is_rekeyed_without_interrupting_traffic() {
    let mut pair = Pair::established();

    for second in 1..=600_u64 {
        pair.advance(seconds(1));
        pair.assert_traffic_flows();
        assert_eq!(
            pair.client.state(),
            TunnelState::Established,
            "at {second} s"
        );
        assert_eq!(
            pair.server_state(),
            TunnelState::Established,
            "at {second} s"
        );
    }

    // Rekeys at 120, 240, 360 and 480 s, and the fifth exactly at 600 s.
    assert_eq!(pair.client_side.count(Event::Rekeyed), 5);
    assert_eq!(pair.server_side.count(Event::Rekeyed), 5);

    for side in [&pair.client_side, &pair.server_side] {
        assert_eq!(side.count(Event::SessionExpired), 0);
        assert_eq!(side.count(Event::PeerUnreachable), 0);
        assert_eq!(side.count(Event::HandshakeTimedOut), 0);
    }

    let rekeys = pair.client_side.sent_of(MessageType::ClientHello);

    assert_eq!(rekeys.len(), 6);
    assert_eq!(rekeys[1], seconds(120));
    assert_eq!(rekeys[2], seconds(240));
}

#[test]
fn idle_session_is_rekeyed_too() {
    let mut pair = Pair::established();

    pair.advance(seconds(125));

    assert_eq!(pair.client_side.count(Event::Rekeyed), 1);
    assert_eq!(pair.server_side.count(Event::Rekeyed), 1);
    assert_eq!(pair.client.state(), TunnelState::Established);
    pair.assert_traffic_flows();
}

#[test]
fn session_expires_when_it_cannot_be_rekeyed_and_recovers_afterwards() {
    let mut pair = Pair::established();

    // Traffic still passes, but no handshake message gets through.
    pair.client_side.drop_handshake = true;

    for _ in 0..179 {
        pair.advance(seconds(1));
        pair.assert_traffic_flows();
    }

    assert_eq!(pair.client.state(), TunnelState::Established);

    pair.advance(seconds(1));

    assert_eq!(pair.client_side.count(Event::SessionExpired), 1);
    assert_eq!(pair.server_side.count(Event::SessionExpired), 1);
    assert_eq!(pair.client.state(), TunnelState::Reconnecting);
    assert_eq!(pair.server_state(), TunnelState::Reconnecting);

    let before = pair.server_side.delivered.len();

    pair.client_sends_inner(b"expired keys");

    assert_eq!(pair.server_side.delivered.len(), before);

    pair.client_side.drop_handshake = false;
    pair.advance(seconds(10));

    assert_eq!(pair.client.state(), TunnelState::Established);
    pair.assert_traffic_flows();
}

#[test]
fn restarted_client_replaces_its_old_session_on_the_server() {
    let mut pair = Pair::established();

    pair.advance(seconds(5));

    let (client, first) = Pair::new_client(
        &pair.client_identity,
        &pair.server_identity,
        pair.timers,
        pair.now,
    );

    pair.client = client;
    pair.client_side = Side::default();
    pair.apply_client(first);
    pair.pump();

    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.server_side.events.last(), Some(&Event::Rekeyed));
    pair.assert_traffic_flows();
}

#[test]
fn server_forgets_handshakes_that_are_never_completed() {
    let mut pair = Pair::new();

    pair.server_side.drop_all = true;
    pair.pump();

    assert_eq!(pair.server.pending_handshakes(), 1);
    assert_eq!(pair.server.next_timeout(), Some(pair.start + seconds(10)));

    let actions = pair.server.handle_timeout(pair.start + seconds(10));

    assert!(actions.is_empty());
    assert_eq!(pair.server.pending_handshakes(), 0);
    assert_eq!(pair.server.next_timeout(), None);
}

#[test]
fn repeated_client_hello_does_not_start_a_second_handshake() {
    let mut pair = Pair::new();
    let client_hello = pair.to_server.front().unwrap().clone();

    for _ in 0..3 {
        let actions = pair
            .server
            .handle_datagram(pair.client_address, &client_hello, pair.now);

        pair.apply_server(actions);
    }

    let hellos: Vec<&Vec<u8>> = pair.server_side.sent.iter().map(|(_, d)| d).collect();

    assert_eq!(pair.server.pending_handshakes(), 1);
    assert_eq!(hellos.len(), 3);
    assert!(hellos.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn stray_and_malformed_datagrams_change_nothing() {
    let mut pair = Pair::established();
    let recorded: Vec<Vec<u8>> = pair
        .client_side
        .sent
        .iter()
        .chain(&pair.server_side.sent)
        .map(|(_, datagram)| datagram.clone())
        .collect();
    let mut strays: Vec<Vec<u8>> = vec![Vec::new(), vec![0; 15], vec![2; 16], vec![0xff; 2048]];

    // Every message of the finished handshake, replayed at both ends, and a
    // copy of each with one bit flipped.
    for datagram in &recorded {
        let mut flipped = datagram.clone();
        let last = flipped.len() - 1;

        flipped[last] ^= 1;
        strays.push(datagram.clone());
        strays.push(flipped);
    }

    for stray in &strays {
        let client_actions = pair.client.handle_datagram(stray, pair.now);
        let server_actions = pair
            .server
            .handle_datagram(pair.client_address, stray, pair.now);

        for action in &client_actions {
            assert!(
                !matches!(action, Action::DeliverPacket(_) | Action::Event(_)),
                "a stray datagram caused {action:?}"
            );
        }

        for action in &server_actions {
            assert!(
                matches!(action, ServerAction::SendDatagram { .. }),
                "a stray datagram caused {action:?}"
            );
        }
    }

    assert_eq!(pair.client.state(), TunnelState::Established);
    assert_eq!(pair.server_state(), TunnelState::Established);

    // Replayed hellos left pending handshakes behind; they expire unused.
    pair.to_server.clear();
    pair.to_client.clear();
    pair.advance(seconds(11));

    assert_eq!(pair.server.pending_handshakes(), 0);
    pair.assert_traffic_flows();
}

#[test]
fn timeouts_are_always_in_the_future_after_being_handled() {
    let mut pair = Pair::established();

    for _ in 0..400 {
        pair.advance(Duration::from_millis(700));

        for next in [pair.client.next_timeout(), pair.server.next_timeout()]
            .into_iter()
            .flatten()
        {
            assert!(next > pair.now);
        }
    }
}

#[test]
fn traffic_counters_follow_the_packets_across_sessions() {
    let mut pair = Pair::established();
    let handshake = pair.now;

    // A handshake alone carries no packets.
    for traffic in [pair.client.traffic(), pair.server_peer().traffic] {
        assert_eq!(traffic.packets_sent, 0);
        assert_eq!(traffic.packets_received, 0);
        assert_eq!(traffic.frames_rejected, 0);
        assert_eq!(traffic.rekeys, 0);
        assert_eq!(traffic.last_handshake, Some(handshake));
        assert_eq!(traffic.last_received, Some(handshake));
    }

    pair.advance(seconds(3));
    pair.client_sends_inner(b"up");
    pair.client_sends_inner(b"up again");
    pair.server_sends_inner(b"down");

    let client = pair.client.traffic();
    let peer = pair.server_peer().traffic;

    // 20-byte header plus the payload, counted on both ends.
    assert_eq!(client.packets_sent, 2);
    assert_eq!(client.bytes_sent, 22 + 28);
    assert_eq!(client.packets_received, 1);
    assert_eq!(client.bytes_received, 24);
    assert_eq!(peer.packets_received, 2);
    assert_eq!(peer.bytes_received, 22 + 28);
    assert_eq!(peer.packets_sent, 1);
    assert_eq!(peer.bytes_sent, 24);
    assert_eq!(client.last_received, Some(handshake + seconds(3)));
    assert_eq!(peer.last_received, Some(handshake + seconds(3)));

    // A replayed frame is rejected and counted, nothing else changes.
    let replay = pair
        .client_side
        .sent
        .iter()
        .rev()
        .map(|(_, datagram)| datagram.clone())
        .find(|datagram| message_type(datagram) == MessageType::Data)
        .unwrap();
    let actions = pair
        .server
        .handle_datagram(pair.client_address, &replay, pair.now);

    pair.apply_server(actions);
    pair.pump();

    assert_eq!(pair.server_peer().traffic.frames_rejected, 1);
    assert_eq!(pair.server_peer().traffic.packets_received, 2);

    // A rekey counts, moves the handshake time, and keeps every total.
    pair.advance(seconds(125));

    let client = pair.client.traffic();
    let peer = pair.server_peer().traffic;

    assert_eq!(client.rekeys, 1);
    assert_eq!(peer.rekeys, 1);
    assert_eq!(client.last_handshake, Some(handshake + seconds(120)));
    assert_eq!(peer.last_handshake, Some(handshake + seconds(120)));
    assert_eq!(client.packets_sent, 2);
    assert_eq!(peer.packets_received, 2);

    // Packets the peer would discard are never counted as sent.
    let actions = pair.client.handle_inner_packet(b"not ipv4", pair.now);

    pair.apply_client(actions);
    assert_eq!(pair.client.traffic().packets_sent, 2);
}
