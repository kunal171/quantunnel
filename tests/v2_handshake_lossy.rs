//! Runs the v2 handshake state machines over a simulated unreliable network.
//!
//! The network drops, duplicates, delays, reorders, and corrupts datagrams
//! according to a seeded generator. The client retransmits on a timer and
//! abandons an attempt that makes no progress, the way the runtime will. Under
//! every seed the handshake must either complete with both sides holding the
//! same keys, or keep trying; it must never reach a wrong or half-open result.

use std::sync::Arc;

use rust_vpn::crypto::kem_identity::{PrivateIdentity, PublicIdentity};
use rust_vpn::handshake::v2::{
    EstablishedSession, Initiator, InitiatorEvent, Responder, ResponderEvent,
};
use rust_vpn::wire::v2::header::{MessageType, decode_datagram};

/// Ticks between client retransmissions.
const RETRANSMIT_INTERVAL: u64 = 5;
/// Ticks after which the client abandons an attempt and starts a new one.
const ATTEMPT_TIMEOUT: u64 = 80;
/// Ticks after which a run is declared not to have converged.
const TICK_BUDGET: u64 = 20_000;

/// A small deterministic generator; quality only needs to be good enough to
/// vary the schedule between seeds.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        (self.next() >> 11) % bound
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// How badly the network behaves, in percent per datagram.
#[derive(Clone, Copy)]
struct Profile {
    drop: u64,
    duplicate: u64,
    corrupt: u64,
    max_delay: u64,
}

const RELIABLE: Profile = Profile {
    drop: 0,
    duplicate: 0,
    corrupt: 0,
    max_delay: 1,
};
const LOSSY: Profile = Profile {
    drop: 30,
    duplicate: 20,
    corrupt: 0,
    max_delay: 12,
};
const HOSTILE: Profile = Profile {
    drop: 50,
    duplicate: 40,
    corrupt: 25,
    max_delay: 30,
};
const BLACK_HOLE: Profile = Profile {
    drop: 100,
    duplicate: 0,
    corrupt: 0,
    max_delay: 1,
};

struct InFlight {
    due: u64,
    to_server: bool,
    bytes: Vec<u8>,
}

struct Network {
    rng: Rng,
    profile: Profile,
    now: u64,
    in_flight: Vec<InFlight>,
}

impl Network {
    fn new(seed: u64, profile: Profile) -> Self {
        Self {
            rng: Rng::new(seed),
            profile,
            now: 0,
            in_flight: Vec::new(),
        }
    }

    fn schedule(&mut self, to_server: bool, bytes: Vec<u8>) {
        let due = self.now + 1 + self.rng.below(self.profile.max_delay);

        self.in_flight.push(InFlight {
            due,
            to_server,
            bytes,
        });
    }

    fn send(&mut self, to_server: bool, bytes: &[u8]) {
        // Corruption adds a damaged copy, modelling an attacker who can inject
        // but not remove; removal is what `drop` models.
        if self.rng.chance(self.profile.corrupt) {
            let mut damaged = bytes.to_vec();
            let bit = self.rng.below(damaged.len() as u64 * 8) as usize;

            damaged[bit / 8] ^= 1 << (bit % 8);
            self.schedule(to_server, damaged);
        }

        if self.rng.chance(self.profile.drop) {
            return;
        }

        self.schedule(to_server, bytes.to_vec());

        if self.rng.chance(self.profile.duplicate) {
            self.schedule(to_server, bytes.to_vec());
        }
    }

    /// Removes and returns every datagram due at the current tick.
    fn deliverable(&mut self) -> Vec<InFlight> {
        let now = self.now;
        let (due, later) = std::mem::take(&mut self.in_flight)
            .into_iter()
            .partition(|datagram| datagram.due <= now);

        self.in_flight = later;

        due
    }
}

enum ClientState {
    Handshaking {
        initiator: Box<Initiator>,
        started: u64,
    },
    Established {
        session: EstablishedSession,
        confirmed: bool,
    },
}

struct Client {
    identity: Arc<PrivateIdentity>,
    server: Arc<PublicIdentity>,
    state: ClientState,
    attempts: u32,
}

impl Client {
    fn start(
        identity: Arc<PrivateIdentity>,
        server: Arc<PublicIdentity>,
        network: &mut Network,
    ) -> Self {
        let (initiator, client_hello) =
            Initiator::start(Arc::clone(&identity), Arc::clone(&server)).unwrap();

        network.send(true, &client_hello);

        Self {
            identity,
            server,
            state: ClientState::Handshaking {
                initiator: Box::new(initiator),
                started: network.now,
            },
            attempts: 1,
        }
    }

    fn receive(&mut self, datagram: &[u8], network: &mut Network) {
        match &mut self.state {
            ClientState::Handshaking { initiator, .. } => {
                match initiator.handle_datagram(datagram) {
                    InitiatorEvent::Ignored(_) => {}
                    InitiatorEvent::Send(reply) => network.send(true, &reply),
                    InitiatorEvent::Established {
                        session,
                        confirmation,
                    } => {
                        network.send(true, &confirmation);
                        self.state = ClientState::Established {
                            session,
                            confirmed: false,
                        };
                    }
                }
            }
            ClientState::Established { session, confirmed } => {
                let Ok((header, payload)) = decode_datagram(datagram) else {
                    return;
                };

                if session.receiver.open(&header, payload).is_ok() {
                    *confirmed = true;
                }
            }
        }
    }

    fn on_timer(&mut self, network: &mut Network) {
        match &mut self.state {
            ClientState::Handshaking { initiator, started } => {
                if network.now - *started >= ATTEMPT_TIMEOUT {
                    let (fresh, client_hello) =
                        Initiator::start(Arc::clone(&self.identity), Arc::clone(&self.server))
                            .unwrap();

                    **initiator = fresh;
                    *started = network.now;
                    self.attempts += 1;
                    network.send(true, &client_hello);
                } else {
                    for datagram in initiator.retransmit() {
                        network.send(true, &datagram);
                    }
                }
            }
            ClientState::Established {
                session,
                confirmed: false,
            } => {
                // Each keepalive takes a fresh counter; resending the first
                // one could be rejected as a replay.
                let keepalive = session.sender.seal(MessageType::Keepalive, &[]).unwrap();

                network.send(true, &keepalive);
            }
            ClientState::Established {
                confirmed: true, ..
            } => {}
        }
    }

    fn confirmed_session(&mut self) -> Option<&mut EstablishedSession> {
        match &mut self.state {
            ClientState::Established {
                session,
                confirmed: true,
            } => Some(session),
            _ => None,
        }
    }
}

/// A one-peer server keeping a table of pending handshakes and sessions, the
/// shape the multi-peer server will have.
struct Server {
    identity: Arc<PrivateIdentity>,
    peer: PublicIdentity,
    pending: Vec<Responder>,
    sessions: Vec<EstablishedSession>,
    traffic_sent_before_confirmation: bool,
}

impl Server {
    fn receive(&mut self, datagram: &[u8], network: &mut Network) {
        let Ok((header, payload)) = decode_datagram(datagram) else {
            return;
        };

        if header.message_type().is_traffic()
            && let Some(session) = self
                .sessions
                .iter_mut()
                .find(|session| session.receiver.local_receiver_id() == header.receiver_id())
        {
            if session.receiver.open(&header, payload).is_ok()
                && header.message_type() == MessageType::Keepalive
            {
                let response = session
                    .sender
                    .seal(MessageType::KeepaliveResponse, &[])
                    .unwrap();

                network.send(false, &response);
            }

            return;
        }

        let responder = if header.message_type() == MessageType::ClientHello {
            self.pending
                .iter_mut()
                .find(|responder| responder.started_by(datagram))
        } else {
            self.pending
                .iter_mut()
                .find(|responder| responder.local_receiver_id() == header.receiver_id())
        };

        let Some(responder) = responder else {
            if header.message_type() == MessageType::ClientHello
                && let Ok((responder, server_hello)) =
                    Responder::accept(Arc::clone(&self.identity), datagram)
            {
                self.pending.push(responder);
                network.send(false, &server_hello);
            }

            return;
        };

        let peer = &self.peer;

        match responder.handle_datagram(datagram, |claimed| (*claimed == peer.id()).then_some(peer))
        {
            ResponderEvent::Ignored(_) => {}
            ResponderEvent::Send(reply) => {
                if decode_datagram(&reply)
                    .is_ok_and(|(header, _)| header.message_type().is_traffic())
                {
                    self.traffic_sent_before_confirmation = true;
                }

                network.send(false, &reply);
            }
            ResponderEvent::Established {
                mut session,
                message_type,
                ..
            } => {
                if message_type == MessageType::Keepalive {
                    let response = session
                        .sender
                        .seal(MessageType::KeepaliveResponse, &[])
                        .unwrap();

                    network.send(false, &response);
                }

                self.sessions.push(session);
            }
        }
    }
}

struct Outcome {
    converged: bool,
    ticks: u64,
    attempts: u32,
    client_established: bool,
    server_sessions: usize,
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

fn run(identities: &Identities, seed: u64, profile: Profile, budget: u64) -> Outcome {
    let mut network = Network::new(seed, profile);
    let mut server = Server {
        identity: Arc::clone(&identities.server),
        peer: identities.client.public().clone(),
        pending: Vec::new(),
        sessions: Vec::new(),
        traffic_sent_before_confirmation: false,
    };
    let mut client = Client::start(
        Arc::clone(&identities.client),
        Arc::new(identities.server.public().clone()),
        &mut network,
    );

    while network.now < budget && client.confirmed_session().is_none() {
        network.now += 1;

        for datagram in network.deliverable() {
            if datagram.to_server {
                server.receive(&datagram.bytes, &mut network);
            } else {
                client.receive(&datagram.bytes, &mut network);
            }
        }

        if network.now.is_multiple_of(RETRANSMIT_INTERVAL) {
            client.on_timer(&mut network);
        }
    }

    assert!(
        !server.traffic_sent_before_confirmation,
        "seed {seed}: the server sent traffic to an unconfirmed client"
    );

    let client_established = matches!(client.state, ClientState::Established { .. });
    let attempts = client.attempts;
    let ticks = network.now;
    let server_sessions = server.sessions.len();
    let converged = match client.confirmed_session() {
        None => false,
        Some(client_session) => {
            let server_session = server
                .sessions
                .iter_mut()
                .find(|session| {
                    session.receiver.local_receiver_id()
                        == client_session.sender.remote_receiver_id()
                })
                .unwrap_or_else(|| panic!("seed {seed}: no server session matches the client"));

            assert_eq!(client_session.peer, identities.server.public().id());
            assert_eq!(server_session.peer, identities.client.public().id());

            let up = client_session
                .sender
                .seal(MessageType::Data, b"inner packet up")
                .unwrap();
            let (header, payload) = decode_datagram(&up).unwrap();

            assert_eq!(
                server_session.receiver.open(&header, payload).unwrap(),
                b"inner packet up",
                "seed {seed}"
            );

            let down = server_session
                .sender
                .seal(MessageType::Data, b"inner packet down")
                .unwrap();
            let (header, payload) = decode_datagram(&down).unwrap();

            assert_eq!(
                client_session.receiver.open(&header, payload).unwrap(),
                b"inner packet down",
                "seed {seed}"
            );

            true
        }
    };

    Outcome {
        converged,
        ticks,
        attempts,
        client_established,
        server_sessions,
    }
}

#[test]
fn reliable_network_completes_in_one_attempt_without_retransmission() {
    let identities = Identities::generate();
    let outcome = run(&identities, 1, RELIABLE, TICK_BUDGET);

    assert!(outcome.converged);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(outcome.server_sessions, 1);
    // ClientHello, ServerHello, ClientAuth, ServerAuth, Keepalive, response.
    assert_eq!(outcome.ticks, 6);
}

#[test]
fn lossy_network_converges_for_every_seed() {
    let identities = Identities::generate();

    for seed in 0..150 {
        let outcome = run(&identities, seed, LOSSY, TICK_BUDGET);

        assert!(outcome.converged, "seed {seed} did not converge");
    }
}

#[test]
fn hostile_network_converges_for_every_seed() {
    let identities = Identities::generate();

    for seed in 0..100 {
        let outcome = run(&identities, seed, HOSTILE, TICK_BUDGET);

        assert!(outcome.converged, "seed {seed} did not converge");
    }
}

#[test]
fn black_hole_never_establishes_and_keeps_starting_fresh_attempts() {
    let identities = Identities::generate();
    let outcome = run(&identities, 7, BLACK_HOLE, 1_000);

    assert!(!outcome.converged);
    assert!(!outcome.client_established);
    assert_eq!(outcome.server_sessions, 0);
    assert_eq!(outcome.ticks, 1_000);
    assert!(outcome.attempts > 10);
}

#[test]
fn one_way_network_leaves_the_server_without_any_session() {
    // The server hears the client, but nothing comes back: the client can
    // never authenticate the server, so the server never gets a session.
    let identities = Identities::generate();
    let mut network = Network::new(3, RELIABLE);
    let mut server = Server {
        identity: Arc::clone(&identities.server),
        peer: identities.client.public().clone(),
        pending: Vec::new(),
        sessions: Vec::new(),
        traffic_sent_before_confirmation: false,
    };
    let mut client = Client::start(
        Arc::clone(&identities.client),
        Arc::new(identities.server.public().clone()),
        &mut network,
    );

    while network.now < 500 {
        network.now += 1;

        for datagram in network.deliverable() {
            if datagram.to_server {
                server.receive(&datagram.bytes, &mut network);
            }
        }

        if network.now.is_multiple_of(RETRANSMIT_INTERVAL) {
            client.on_timer(&mut network);
        }
    }

    assert!(client.confirmed_session().is_none());
    assert!(server.sessions.is_empty());
    assert!(!server.traffic_sent_before_confirmation);
    assert!(!server.pending.is_empty());
}
