//! The server end of a tunnel with one configured peer, without I/O.

use std::sync::Arc;
use std::time::Instant;

use super::lifecycle::{TunnelEvent, TunnelState};
use super::link::{Link, LinkLoss};
use super::timers::Timers;
use super::{Action, Endpoint, Event};
use crate::crypto::kem_identity::{PrivateIdentity, PublicIdentity};
use crate::handshake::v2::{AcceptError, Responder, ResponderEvent};
use crate::net::cidr::Ipv4Cidr;
use crate::wire::v2::header::{MessageType, decode_datagram};

/// Handshakes one server keeps waiting at a time.
///
/// Each costs the server public-key work and memory before the client has
/// proven anything, so the number is bounded.
pub const MAX_PENDING_HANDSHAKES: usize = 16;

struct Pending {
    responder: Responder,
    created: Instant,
}

/// Answers a single configured peer's handshakes and carries its traffic.
///
/// The server never initiates: it replies to handshakes, installs a session
/// once the client has proven itself, and drops the session when the client
/// stops answering. A new handshake from the same client replaces the
/// session, which is how both rekeys and client restarts arrive.
pub struct ServerTunnel {
    identity: Arc<PrivateIdentity>,
    peer: PublicIdentity,
    timers: Timers,
    link: Link,
    state: TunnelState,
    pending: Vec<Pending>,
}

impl ServerTunnel {
    /// Creates a server that accepts only `peer`.
    ///
    /// `allowed_ips` are the inner source networks that peer may send from.
    pub fn new(
        identity: Arc<PrivateIdentity>,
        peer: PublicIdentity,
        allowed_ips: Vec<Ipv4Cidr>,
        timers: Timers,
    ) -> Self {
        Self {
            identity,
            peer,
            timers,
            link: Link::new(allowed_ips, timers),
            state: TunnelState::Handshaking,
            pending: Vec::new(),
        }
    }

    /// Returns how many handshakes are waiting for the client to continue.
    pub fn pending_handshakes(&self) -> usize {
        self.pending.len()
    }

    fn transition(&mut self, event: TunnelEvent) {
        if let Ok(next) = self.state.transition(event) {
            self.state = next;
        }
    }

    fn expire_pending(&mut self, now: Instant) {
        let lifetime = self.timers.pending_handshake_lifetime;

        self.pending
            .retain(|pending| now.saturating_duration_since(pending.created) < lifetime);
    }

    fn handle_client_hello(&mut self, datagram: &[u8], now: Instant, actions: &mut Vec<Action>) {
        // A repeated hello gets the reply it got before instead of a second
        // handshake.
        if let Some(pending) = self
            .pending
            .iter_mut()
            .find(|pending| pending.responder.started_by(datagram))
        {
            Self::respond(&self.peer, &mut pending.responder, datagram, actions);
            return;
        }

        if self.pending.len() >= MAX_PENDING_HANDSHAKES {
            log::debug!("dropped ClientHello: too many pending handshakes");
            return;
        }

        match Responder::accept(Arc::clone(&self.identity), datagram) {
            Ok((responder, server_hello)) => {
                self.pending.push(Pending {
                    responder,
                    created: now,
                });
                actions.push(Action::SendDatagram(server_hello));
            }
            Err(AcceptError::Ignored(reason)) => log::debug!("ignored ClientHello: {reason}"),
            Err(AcceptError::Random(error)) => {
                log::error!("could not answer a ClientHello: {error}");
            }
        }
    }

    /// Gives a datagram to one pending handshake and returns the session it
    /// produced, if the datagram was the client's proof.
    fn respond(
        peer: &PublicIdentity,
        responder: &mut Responder,
        datagram: &[u8],
        actions: &mut Vec<Action>,
    ) -> Option<ResponderEvent> {
        let event =
            responder.handle_datagram(datagram, |claimed| (*claimed == peer.id()).then_some(peer));

        match event {
            ResponderEvent::Ignored(reason) => {
                log::debug!("ignored handshake message: {reason}");
                None
            }
            ResponderEvent::Send(reply) => {
                actions.push(Action::SendDatagram(reply));
                None
            }
            established @ ResponderEvent::Established { .. } => Some(established),
        }
    }

    /// Routes a datagram to the pending handshake that owns its receiver ID.
    fn handle_pending(
        &mut self,
        receiver_id: u32,
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        let Some(index) = self
            .pending
            .iter()
            .position(|pending| pending.responder.local_receiver_id() == receiver_id)
        else {
            return false;
        };

        let established = Self::respond(
            &self.peer,
            &mut self.pending[index].responder,
            datagram,
            actions,
        );

        if let Some(ResponderEvent::Established {
            session,
            message_type,
            plaintext,
        }) = established
        {
            self.pending.swap_remove(index);

            let peer = session.peer;
            let rekeyed = self.link.install(session, now);

            self.transition(TunnelEvent::HandshakeSucceeded);
            actions.push(Action::Event(if rekeyed {
                Event::Rekeyed
            } else {
                Event::Established { peer }
            }));
            self.link
                .handle_authenticated(message_type, plaintext, now, actions);
        }

        true
    }
}

impl Endpoint for ServerTunnel {
    fn handle_datagram(&mut self, datagram: &[u8], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let (header, payload) = match decode_datagram(datagram) {
            Ok(decoded) => decoded,
            Err(error) => {
                log::debug!("dropped malformed datagram: {error}");
                return actions;
            }
        };

        self.expire_pending(now);

        let handled = match header.message_type() {
            MessageType::ClientHello => {
                self.handle_client_hello(datagram, now, &mut actions);
                true
            }
            message_type if message_type.is_traffic() => {
                self.link
                    .handle_traffic(&header, payload, now, &mut actions)
                    || self.handle_pending(header.receiver_id(), datagram, now, &mut actions)
            }
            _ => self.handle_pending(header.receiver_id(), datagram, now, &mut actions),
        };

        if !handled {
            log::debug!(
                "dropped {:?} for unknown receiver {:#010x}",
                header.message_type(),
                header.receiver_id()
            );
        }

        actions
    }

    fn handle_inner_packet(&mut self, packet: &[u8], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();

        self.link.send_inner_packet(packet, now, &mut actions);

        actions
    }

    fn handle_timeout(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();

        self.expire_pending(now);

        match self.link.handle_timeout(now, &mut actions) {
            Some(LinkLoss::SessionExpired) => {
                self.transition(TunnelEvent::SessionExpired);
                actions.push(Action::Event(Event::SessionExpired));
            }
            Some(LinkLoss::PeerUnreachable) => {
                self.transition(TunnelEvent::PeerTimedOut);
                actions.push(Action::Event(Event::PeerUnreachable));
            }
            None => {}
        }

        actions
    }

    fn next_timeout(&self) -> Option<Instant> {
        let lifetime = self.timers.pending_handshake_lifetime;

        self.pending
            .iter()
            .map(|pending| pending.created + lifetime)
            .chain(self.link.next_timeout())
            .min()
    }

    fn state(&self) -> TunnelState {
        self.state
    }
}
