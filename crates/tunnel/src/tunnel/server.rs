//! The server end of the tunnel for any number of peers, without I/O.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{error::Error, fmt};

use super::lifecycle::{TunnelEvent, TunnelState};
use super::link::{Link, LinkLoss, Received};
use super::rate_limit::HelloLimiter;
use super::timers::Timers;
use super::traffic::Traffic;
use super::{Action, Event};
use crate::crypto::identity::{IdentityId, PrivateIdentity, PublicIdentity};
use crate::handshake::cookie::cookie_reply;
use crate::handshake::{AcceptError, CookieJar, Responder, ResponderEvent};
use crate::net::cidr::IpCidr;
use crate::net::packet;
use crate::net::routing::RoutingTable;
use crate::wire::header::{
    HANDSHAKE_COUNTER, Header, MessageType, UNASSIGNED_RECEIVER_ID, decode_datagram,
};
use crate::wire::messages::{CLIENT_HELLO_LENGTH, ClientHello};

/// Bounds on what clients that have not yet proven anything can make a
/// server spend.
///
/// [`Limits::default`] suits a server with up to a few thousand peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Handshakes the server keeps waiting at a time.
    ///
    /// Each costs public-key work and a few kilobytes before the client has
    /// proven anything. When more than half are in use the server is *under
    /// load* and makes every new client prove with a cookie that it receives
    /// at the address it sends from.
    pub max_pending_handshakes: usize,
    /// Handshakes one source address may start at once.
    ///
    /// Clients behind one NAT share an address, so this should be at least
    /// the largest number of them expected to reconnect at the same moment.
    pub hello_burst: u32,
    /// Time after which a source address may start one more handshake.
    pub hello_refill_interval: Duration,
    /// Source addresses whose handshake rate is tracked at a time.
    pub max_tracked_sources: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending_handshakes: 1024,
            hello_burst: 32,
            hello_refill_interval: Duration::from_millis(100),
            max_tracked_sources: 8192,
        }
    }
}

/// One client a server accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPeer {
    /// The peer's pinned public identity.
    pub identity: PublicIdentity,
    /// Inner networks that belong to this peer: it may send from them, and
    /// packets addressed to them are sent to it.
    pub allowed_ips: Vec<IpCidr>,
}

/// Why a peer could not be added to a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerError {
    /// The peer has the server's own identity.
    OwnIdentity,
    /// A peer with this identity is already present.
    DuplicateIdentity(IdentityId),
    /// One of the peer's networks already belongs to a peer, or is listed
    /// twice.
    DuplicateNetwork(IpCidr),
}

impl fmt::Display for PeerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnIdentity => write!(formatter, "the peer has the server's own identity"),
            Self::DuplicateIdentity(identity) => {
                write!(formatter, "a peer with identity {identity} already exists")
            }
            Self::DuplicateNetwork(network) => {
                write!(formatter, "allowed network {network} is already in use")
            }
        }
    }
}

impl Error for PeerError {}

/// What a server currently knows about one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStatus {
    /// The peer's identity.
    pub identity: IdentityId,
    /// The UDP address the peer was last heard from; `None` without a session.
    pub endpoint: Option<SocketAddr>,
    /// Where the peer is in the tunnel lifecycle.
    pub state: TunnelState,
    /// What the server has carried for the peer since it was added.
    pub traffic: Traffic,
}

/// One thing the caller must do on behalf of a [`ServerTunnel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerAction {
    /// Send this datagram to `destination` over UDP.
    SendDatagram {
        /// Where to send it.
        destination: SocketAddr,
        /// The bytes to send.
        datagram: Vec<u8>,
    },
    /// Hand this authenticated inner IP packet to the local network device.
    DeliverPacket(Vec<u8>),
    /// Report this event about one peer; it requires no I/O.
    Event {
        /// The peer it happened to.
        peer: IdentityId,
        /// What happened.
        event: Event,
    },
}

struct Peer {
    identity: PublicIdentity,
    allowed_ips: Vec<IpCidr>,
    link: Link,
    /// Source address of the newest authenticated frame.
    endpoint: Option<SocketAddr>,
    state: TunnelState,
    /// The receiver IDs this peer has in the session table.
    registered: [Option<u32>; 2],
}

impl Peer {
    fn transition(&mut self, event: TunnelEvent) {
        if let Ok(next) = self.state.transition(event) {
            self.state = next;
        }
    }
}

struct Pending {
    responder: Responder,
    created: Instant,
    source: SocketAddr,
    hello: Arc<[u8]>,
    confirmation: Option<(Instant, SocketAddr)>,
}

/// Answers handshakes from its configured peers and carries their traffic.
///
/// The caller owns one unconnected UDP socket and one network device. It
/// passes in every datagram with its source address, every inner packet the
/// device produces, and the current time, and carries out the
/// [`ServerAction`]s that come back. `quantunnel_runtime::serve` does this with
/// `tokio`.
///
/// The server never initiates. It answers handshakes, installs a session
/// once a client has proven its identity, sends each inner packet to the
/// peer that owns its destination address, and drops a peer's sessions when
/// the peer stops answering. A new handshake from a connected peer replaces
/// its session, which is how both rekeys and client restarts arrive.
///
/// A peer's address is never configured. It is the source of the newest
/// frame that authenticated under the peer's current session, so a client
/// that moves to another network keeps its session.
pub struct ServerTunnel {
    identity: Arc<PrivateIdentity>,
    timers: Timers,
    limits: Limits,
    peers: HashMap<IdentityId, Peer>,
    /// Receiver ID of every live session, and the peer it belongs to.
    sessions: HashMap<u32, IdentityId>,
    /// Inner network to the peer that owns it.
    routes: RoutingTable<IdentityId>,
    /// Handshakes that have not yet produced a session, by receiver ID.
    pending: HashMap<u32, Pending>,
    pending_hellos: HashMap<Arc<[u8]>, u32>,
    pending_expiry: BTreeSet<(Instant, u32)>,
    awaiting_auth: BTreeSet<(Instant, u32)>,
    awaiting_confirmation: BTreeSet<(Instant, u32)>,
    cookies: CookieJar,
    limiter: HelloLimiter,
    /// Every datagram that has arrived, whoever sent it.
    datagrams_received: u64,
}

/// Brings the session table in line with the sessions `peer` holds now.
fn sync_sessions(sessions: &mut HashMap<u32, IdentityId>, peer: &mut Peer) {
    let live = peer.link.receiver_ids();

    if live == peer.registered {
        return;
    }

    for stale in peer.registered.into_iter().flatten() {
        if !live.contains(&Some(stale)) {
            sessions.remove(&stale);
        }
    }

    for id in live.into_iter().flatten() {
        sessions.insert(id, peer.identity.id());
    }

    peer.registered = live;
}

/// Turns what a peer's link wants done into actions that name an address.
///
/// An inner packet is delivered only if its source address routes back to
/// the peer it came from. With nested networks a peer's own list is not
/// enough: a peer that owns `10.0.0.0/8` must not send as `10.1.2.3` when
/// another peer owns `10.1.2.3/32`.
fn address_actions(
    peer: &mut Peer,
    routes: &RoutingTable<IdentityId>,
    link_actions: Vec<Action>,
    received_length: Option<usize>,
    actions: &mut Vec<ServerAction>,
) {
    let identity = peer.identity.id();

    for action in link_actions {
        match action {
            Action::SendDatagram(datagram) => match peer.endpoint {
                Some(destination) => actions.push(ServerAction::SendDatagram {
                    destination,
                    datagram,
                }),
                None => log::debug!("dropped a datagram for {identity}: no known address"),
            },
            Action::DeliverPacket(packet) => {
                let owner = packet::addresses(&packet)
                    .ok()
                    .and_then(|addresses| routes.lookup(addresses.source));

                if owner == Some(&identity) {
                    if let Some(length) = received_length {
                        peer.link.record_received(length);
                    }
                    actions.push(ServerAction::DeliverPacket(packet));
                } else {
                    log::debug!(
                        "dropped inbound inner packet from {identity}: its source address \
                         belongs to another peer"
                    );
                }
            }
            Action::Event(event) => actions.push(ServerAction::Event {
                peer: identity,
                event,
            }),
        }
    }
}

impl ServerTunnel {
    /// Creates a server with no peers; add them with [`Self::add_peer`].
    ///
    /// Fails only if the operating system cannot supply the randomness for
    /// the cookie secret.
    pub fn new(
        identity: Arc<PrivateIdentity>,
        timers: Timers,
        limits: Limits,
        now: Instant,
    ) -> Result<Self, getrandom::Error> {
        Ok(Self {
            identity,
            timers,
            limits,
            peers: HashMap::new(),
            sessions: HashMap::new(),
            routes: RoutingTable::new(),
            pending: HashMap::new(),
            pending_hellos: HashMap::new(),
            pending_expiry: BTreeSet::new(),
            awaiting_auth: BTreeSet::new(),
            awaiting_confirmation: BTreeSet::new(),
            cookies: CookieJar::new(now)?,
            limiter: HelloLimiter::new(
                limits.hello_burst,
                limits.hello_refill_interval,
                limits.max_tracked_sources,
            ),
            datagrams_received: 0,
        })
    }

    /// Starts accepting `peer`. On an error nothing has changed.
    ///
    /// Networks of different peers may nest; an address then belongs to the
    /// peer with the most specific network. The same network cannot belong
    /// to two peers.
    pub fn add_peer(&mut self, peer: ServerPeer) -> Result<(), PeerError> {
        let identity = peer.identity.id();

        if identity == self.identity.public().id() {
            return Err(PeerError::OwnIdentity);
        }

        if self.peers.contains_key(&identity) {
            return Err(PeerError::DuplicateIdentity(identity));
        }

        for (index, network) in peer.allowed_ips.iter().enumerate() {
            if let Err(duplicate) = self.routes.insert(*network, identity) {
                for added in &peer.allowed_ips[..index] {
                    self.routes.remove(*added);
                }

                return Err(PeerError::DuplicateNetwork(duplicate.0));
            }
        }

        self.peers.insert(
            identity,
            Peer {
                link: Link::new(peer.allowed_ips.clone(), self.timers),
                identity: peer.identity,
                allowed_ips: peer.allowed_ips,
                endpoint: None,
                state: TunnelState::Handshaking,
                registered: [None; 2],
            },
        );

        Ok(())
    }

    /// Stops accepting the peer with `identity` and drops its sessions at
    /// once. Returns whether there was such a peer.
    ///
    /// A handshake the peer has in progress can no longer complete.
    pub fn remove_peer(&mut self, identity: &IdentityId) -> bool {
        let Some(peer) = self.peers.remove(identity) else {
            return false;
        };

        for network in &peer.allowed_ips {
            self.routes.remove(*network);
        }

        for id in peer.registered.into_iter().flatten() {
            self.sessions.remove(&id);
        }

        true
    }

    /// Returns what the server knows about the peer with `identity`.
    pub fn peer(&self, identity: &IdentityId) -> Option<PeerStatus> {
        self.peers.get(identity).map(|peer| PeerStatus {
            identity: *identity,
            endpoint: peer.endpoint,
            state: peer.state,
            traffic: peer.link.traffic(),
        })
    }

    /// Returns what the server knows about every peer, in no particular order.
    pub fn peers(&self) -> impl Iterator<Item = PeerStatus> + '_ {
        self.peers.iter().map(|(identity, peer)| PeerStatus {
            identity: *identity,
            endpoint: peer.endpoint,
            state: peer.state,
            traffic: peer.link.traffic(),
        })
    }

    /// Returns how many handshakes are waiting for a client to continue.
    pub fn pending_handshakes(&self) -> usize {
        self.pending.len()
    }

    /// Returns how many receiver IDs the session table holds.
    #[cfg(test)]
    pub(crate) fn session_table_len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns how many datagrams have arrived since the server started,
    /// from anyone and whether or not they meant anything. Zero on a server
    /// that devices have tried to reach means the datagrams are being
    /// dropped before they get here.
    pub const fn datagrams_received(&self) -> u64 {
        self.datagrams_received
    }

    /// Reports whether new clients currently have to present a cookie.
    pub fn is_under_load(&self) -> bool {
        self.pending.len().saturating_mul(2) > self.limits.max_pending_handshakes
    }

    fn remove_pending(&mut self, id: u32) {
        if let Some(pending) = self.pending.remove(&id) {
            self.pending_hellos.remove(&pending.hello);
            self.pending_expiry.remove(&(pending.created, id));
            if let Some((since, _)) = pending.confirmation {
                self.awaiting_confirmation.remove(&(since, id));
            } else {
                self.awaiting_auth.remove(&(pending.created, id));
            }
        }
    }

    fn expire_pending(&mut self, now: Instant) {
        while let Some(&(created, id)) = self.pending_expiry.first() {
            if now.saturating_duration_since(created) < self.timers.pending_handshake_lifetime {
                break;
            }
            self.remove_pending(id);
        }
    }

    /// Keep a short window for each handshake to progress before it can be
    /// displaced. Prefer replacing one that has not sent ClientAuth, but that
    /// message alone does not prove ownership of the claimed identity.
    fn eviction_candidate(&self, now: Instant) -> Option<u32> {
        let minimum_age = self.timers.handshake_retransmit_initial;
        [&self.awaiting_auth, &self.awaiting_confirmation]
            .into_iter()
            .filter_map(|entries| entries.first())
            .find(|(since, _)| now.saturating_duration_since(*since) >= minimum_age)
            .map(|(_, id)| *id)
    }

    fn handle_client_hello(
        &mut self,
        source: SocketAddr,
        header: &Header,
        payload: &[u8],
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<ServerAction>,
    ) {
        // Everything that costs nothing is checked before anything that
        // costs something.
        if header.receiver_id() != UNASSIGNED_RECEIVER_ID || header.counter() != HANDSHAKE_COUNTER {
            log::debug!("dropped ClientHello from {source}: malformed header");
            return;
        }

        let hello = match ClientHello::decode(payload) {
            Ok(hello) if hello.sender_id != UNASSIGNED_RECEIVER_ID => hello,
            Ok(_) => {
                log::debug!("dropped ClientHello from {source}: reserved receiver ID");
                return;
            }
            Err(error) => {
                log::debug!("dropped ClientHello from {source}: {error}");
                return;
            }
        };

        // The cookie is not part of the handshake identity. Answer a retry
        // only at the address that started it.
        let hello_key = &payload[..CLIENT_HELLO_LENGTH];
        if let Some(id) = self.pending_hellos.get(hello_key) {
            let pending = self.pending.get_mut(id).expect("indexed pending handshake");
            if pending.source != source {
                return;
            }
            match pending.responder.handle_datagram(datagram, |_| None) {
                ResponderEvent::Send(server_hello) => actions.push(ServerAction::SendDatagram {
                    destination: source,
                    datagram: server_hello,
                }),
                ResponderEvent::Ignored(reason) => {
                    log::debug!("ignored repeated ClientHello from {source}: {reason}");
                }
                ResponderEvent::Established { .. } => {
                    unreachable!("a ClientHello never completes a handshake")
                }
            }

            return;
        }

        if self.is_under_load() {
            let proven = hello
                .cookie
                .is_some_and(|cookie| self.cookies.is_valid(source, &cookie, now));

            if !proven {
                log::debug!("under load: asked {source} for a cookie");
                actions.push(ServerAction::SendDatagram {
                    destination: source,
                    datagram: cookie_reply(hello.sender_id, self.cookies.issue(source, now)),
                });
                return;
            }
        }

        let evict = if self.pending.len() >= self.limits.max_pending_handshakes {
            let Some(id) = self.eviction_candidate(now) else {
                return;
            };
            Some(id)
        } else {
            None
        };
        if !self.limiter.allow(source.ip(), now) {
            log::debug!("dropped ClientHello from {source}: too many handshakes from this address");
            return;
        }

        match Responder::accept(Arc::clone(&self.identity), datagram) {
            Ok((responder, server_hello)) => {
                let id = responder.local_receiver_id();

                // Receiver IDs are random, so two can collide. The client
                // retransmits and the next attempt draws another.
                if self.sessions.contains_key(&id) || self.pending.contains_key(&id) {
                    log::debug!("dropped ClientHello from {source}: receiver ID collision");
                    return;
                }

                if let Some(evicted) = evict {
                    self.remove_pending(evicted);
                }

                let hello = Arc::<[u8]>::from(hello_key);
                self.pending_hellos.insert(Arc::clone(&hello), id);
                self.pending_expiry.insert((now, id));
                self.awaiting_auth.insert((now, id));
                self.pending.insert(
                    id,
                    Pending {
                        responder,
                        created: now,
                        source,
                        hello,
                        confirmation: None,
                    },
                );
                actions.push(ServerAction::SendDatagram {
                    destination: source,
                    datagram: server_hello,
                });
            }
            Err(AcceptError::Ignored(reason)) => {
                log::debug!("ignored ClientHello from {source}: {reason}");
            }
            Err(AcceptError::Random(error)) => {
                log::error!("could not answer a ClientHello: {error}");
            }
        }
    }

    /// Gives a datagram to the pending handshake that owns its receiver ID.
    /// Returns whether there was one.
    fn handle_pending(
        &mut self,
        source: SocketAddr,
        receiver_id: u32,
        message_type: MessageType,
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<ServerAction>,
    ) -> bool {
        let Some(pending) = self.pending.get_mut(&receiver_id) else {
            return false;
        };
        if now.saturating_duration_since(pending.created) >= self.timers.pending_handshake_lifetime
        {
            self.remove_pending(receiver_id);
            return false;
        }
        if message_type == MessageType::ClientAuth
            && pending
                .confirmation
                .is_some_and(|(_, original)| original != source)
        {
            return true;
        }
        let peers = &self.peers;
        let event = pending.responder.handle_datagram(datagram, |claimed| {
            peers.get(claimed).map(|peer| &peer.identity)
        });

        let (session, message_type, plaintext) = match event {
            ResponderEvent::Ignored(reason) => {
                log::debug!("ignored handshake message from {source}: {reason}");
                return true;
            }
            ResponderEvent::Send(reply) => {
                if pending.confirmation.is_none() {
                    self.awaiting_auth.remove(&(pending.created, receiver_id));
                    self.awaiting_confirmation.insert((now, receiver_id));
                    pending.confirmation = Some((now, source));
                }
                actions.push(ServerAction::SendDatagram {
                    destination: source,
                    datagram: reply,
                });
                return true;
            }
            ResponderEvent::Established {
                session,
                message_type,
                plaintext,
            } => (session, message_type, plaintext),
        };

        self.remove_pending(receiver_id);

        let identity = session.peer;
        let Some(peer) = self.peers.get_mut(&identity) else {
            // Removed while its handshake was in flight.
            log::debug!("dropped a completed handshake: peer {identity} no longer exists");
            return true;
        };

        let previous_endpoint = peer.endpoint;
        let rekeyed = peer.link.install(session, now);

        // The frame that completes a handshake is by definition the newest
        // on the new session, so its source is where the peer is.
        peer.endpoint = Some(source);
        peer.transition(TunnelEvent::HandshakeSucceeded);

        actions.push(ServerAction::Event {
            peer: identity,
            event: if rekeyed {
                Event::Rekeyed
            } else {
                Event::Established { peer: identity }
            },
        });

        if rekeyed && previous_endpoint != Some(source) {
            actions.push(ServerAction::Event {
                peer: identity,
                event: Event::Roamed { endpoint: source },
            });
        }

        let mut link_actions = Vec::new();

        let received_length =
            peer.link
                .handle_authenticated(message_type, plaintext, now, &mut link_actions);
        sync_sessions(&mut self.sessions, peer);
        address_actions(peer, &self.routes, link_actions, received_length, actions);

        true
    }

    /// Gives a traffic datagram to the session that owns its receiver ID.
    /// Returns whether there was one.
    fn handle_session_traffic(
        &mut self,
        source: SocketAddr,
        header: &Header,
        payload: &[u8],
        now: Instant,
        actions: &mut Vec<ServerAction>,
    ) -> bool {
        let Some(peer) = self
            .sessions
            .get(&header.receiver_id())
            .and_then(|identity| self.peers.get_mut(identity))
        else {
            return false;
        };

        let mut link_actions = Vec::new();
        let (received, received_length) =
            peer.link
                .handle_traffic(header, payload, now, &mut link_actions);

        // Only the newest authenticated frame moves the address. A replayed
        // or delayed one cannot, so an attacker who records a frame and
        // sends it from elsewhere does not capture the peer's traffic.
        if received == (Received::Authenticated { newest: true }) && peer.endpoint != Some(source) {
            peer.endpoint = Some(source);
            actions.push(ServerAction::Event {
                peer: peer.identity.id(),
                event: Event::Roamed { endpoint: source },
            });
        }

        // The session may have expired the moment it was looked at.
        sync_sessions(&mut self.sessions, peer);
        address_actions(peer, &self.routes, link_actions, received_length, actions);

        received != Received::UnknownReceiver
    }

    /// Processes one datagram received from `source`.
    pub fn handle_datagram(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<ServerAction> {
        self.datagrams_received = self.datagrams_received.saturating_add(1);

        let mut actions = Vec::new();
        let (header, payload) = match decode_datagram(datagram) {
            Ok(decoded) => decoded,
            Err(error) => {
                log::debug!("dropped malformed datagram from {source}: {error}");
                return actions;
            }
        };
        let receiver_id = header.receiver_id();

        let handled = match header.message_type() {
            MessageType::ClientHello => {
                self.expire_pending(now);
                self.handle_client_hello(source, &header, payload, datagram, now, &mut actions);
                true
            }
            message_type if message_type.is_traffic() => {
                self.handle_session_traffic(source, &header, payload, now, &mut actions)
                    || self.handle_pending(
                        source,
                        receiver_id,
                        header.message_type(),
                        datagram,
                        now,
                        &mut actions,
                    )
            }
            MessageType::ClientAuth => self.handle_pending(
                source,
                receiver_id,
                header.message_type(),
                datagram,
                now,
                &mut actions,
            ),
            // Messages only a server sends.
            _ => false,
        };

        if !handled {
            log::debug!(
                "dropped {:?} from {source} for unknown receiver {receiver_id:#010x}",
                header.message_type(),
            );
        }

        actions
    }

    /// Processes one inner IP packet read from the local network device.
    ///
    /// The packet goes to the peer whose networks contain its destination
    /// address. It is dropped if no peer owns that address or the owner has
    /// no session.
    pub fn handle_inner_packet(&mut self, packet: &[u8], now: Instant) -> Vec<ServerAction> {
        let mut actions = Vec::new();
        let destination = match packet::addresses(packet) {
            Ok(addresses) => addresses.destination,
            Err(error) => {
                log::trace!("dropped outbound inner packet: {error}");
                return actions;
            }
        };
        let Some(peer) = self
            .routes
            .lookup(destination)
            .and_then(|identity| self.peers.get_mut(identity))
        else {
            log::trace!("dropped outbound inner packet: no peer owns {destination}");
            return actions;
        };

        let mut link_actions = Vec::new();

        peer.link.send_inner_packet(packet, now, &mut link_actions);
        sync_sessions(&mut self.sessions, peer);
        address_actions(peer, &self.routes, link_actions, None, &mut actions);

        actions
    }

    /// Performs whatever became due: keepalives and expiry. Calling it early
    /// is harmless.
    pub fn handle_timeout(&mut self, now: Instant) -> Vec<ServerAction> {
        let mut actions = Vec::new();

        self.expire_pending(now);

        for peer in self.peers.values_mut() {
            let mut link_actions = Vec::new();
            let loss = peer.link.handle_timeout(now, &mut link_actions);

            sync_sessions(&mut self.sessions, peer);
            address_actions(peer, &self.routes, link_actions, None, &mut actions);

            let (transition, event) = match loss {
                Some(LinkLoss::SessionExpired) => {
                    (TunnelEvent::SessionExpired, Event::SessionExpired)
                }
                Some(LinkLoss::PeerUnreachable) => {
                    (TunnelEvent::PeerTimedOut, Event::PeerUnreachable)
                }
                None => continue,
            };

            peer.endpoint = None;
            peer.transition(transition);
            actions.push(ServerAction::Event {
                peer: peer.identity.id(),
                event,
            });
        }

        actions
    }

    /// Returns when [`Self::handle_timeout`] next has work to do.
    pub fn next_timeout(&self) -> Option<Instant> {
        let lifetime = self.timers.pending_handshake_lifetime;

        self.pending_expiry
            .first()
            .into_iter()
            .map(|(created, _)| *created + lifetime)
            .chain(
                self.peers
                    .values()
                    .filter_map(|peer| peer.link.next_timeout()),
            )
            .min()
    }
}
