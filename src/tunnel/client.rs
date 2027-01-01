//! The client end of a tunnel as a state machine without I/O.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::lifecycle::{TunnelEvent, TunnelState};
use super::link::{Link, LinkLoss, Received};
use super::timers::{Backoff, Timers};
use super::traffic::Traffic;
use super::{Action, Endpoint, Event};
use crate::crypto::identity::{PrivateIdentity, PublicIdentity};
use crate::handshake::{EstablishedSession, Initiator, InitiatorEvent};
use crate::net::cidr::IpCidr;
use crate::wire::header::{MessageType, decode_datagram};

/// A handshake that has not yet authenticated the server.
struct Attempt {
    initiator: Box<Initiator>,
    started: Instant,
    next_retransmit: Instant,
    backoff: Backoff,
}

/// A session the server has proven itself for but has not yet acknowledged.
///
/// The server accepts the client only when it sees a frame under the new
/// keys, and that frame can be lost. Until the server answers with those
/// keys the client keeps sending keepalives and sends no data with them.
///
/// The server keeps its half only for the pending-handshake lifetime. Once
/// that has passed since the server proved itself, nobody is left to answer,
/// so the session is abandoned then instead of at the attempt limit.
struct Unconfirmed {
    session: EstablishedSession,
    /// When the handshake attempt that produced the session began.
    started: Instant,
    /// When the server proved itself and the wait for its answer began.
    since: Instant,
    next_keepalive: Instant,
    backoff: Backoff,
}

/// Drives a client's handshakes, sessions, rekeys, and keepalives.
///
/// The caller feeds it datagrams, inner packets, and the current time, and
/// carries out the [`Action`]s it returns. It never blocks and never fails:
/// anything it cannot use is dropped.
pub struct ClientTunnel {
    identity: Arc<PrivateIdentity>,
    server: Arc<PublicIdentity>,
    timers: Timers,
    link: Link,
    state: TunnelState,
    attempt: Option<Attempt>,
    unconfirmed: Option<Unconfirmed>,
    /// When to start a handshake that is not running yet: at creation, and
    /// after one could not start.
    retry_at: Option<Instant>,
    last_path_probe: Option<Instant>,
}

impl ClientTunnel {
    /// Creates a client whose first handshake starts at `now`.
    ///
    /// `server` is the pinned identity the client will accept. `allowed_ips`
    /// are the inner source networks the server may send from, IPv4 or IPv6. Nothing is
    /// sent yet: [`Endpoint::next_timeout`] returns `now`, and the first
    /// [`Endpoint::handle_timeout`] produces the ClientHello.
    pub fn new(
        identity: Arc<PrivateIdentity>,
        server: Arc<PublicIdentity>,
        allowed_ips: Vec<IpCidr>,
        timers: Timers,
        now: Instant,
    ) -> Self {
        Self {
            identity,
            server,
            timers,
            link: Link::new(allowed_ips, timers),
            state: TunnelState::Handshaking,
            attempt: None,
            unconfirmed: None,
            retry_at: Some(now),
            last_path_probe: None,
        }
    }

    /// What this client has carried since it was created, across every
    /// session.
    pub const fn traffic(&self) -> Traffic {
        self.link.traffic()
    }

    /// Announces a local address or route change with one protected keepalive.
    ///
    /// Call after switching the outgoing socket or route, using a trusted local
    /// signal. Send the returned datagram from the new path. The server learns
    /// the address through its normal authenticated roaming rules. This does
    /// not establish return reachability or change the pinned server.
    ///
    /// Returns nothing without a live confirmed session, when a normal
    /// keepalive is already due (service the timer), or within one second
    /// of a successful probe emission. No retry is scheduled and ordinary
    /// liveness and rekey deadlines are unchanged. If the route may still be
    /// settling, the caller can repeat the notification once after a second.
    pub fn notify_path_change(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        if self
            .last_path_probe
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(1))
            && self.link.probe_path(now, &mut actions)
        {
            self.last_path_probe = Some(now);
        }
        actions
    }

    fn start_handshake(&mut self, now: Instant, actions: &mut Vec<Action>) {
        match Initiator::start(Arc::clone(&self.identity), Arc::clone(&self.server)) {
            Ok((initiator, client_hello)) => {
                let mut backoff = Backoff::new(&self.timers);

                self.retry_at = None;
                self.attempt = Some(Attempt {
                    initiator: Box::new(initiator),
                    started: now,
                    next_retransmit: now + backoff.next(),
                    backoff,
                });
                actions.push(Action::SendDatagram(client_hello));
            }
            Err(error) => {
                log::error!("could not start a handshake: {error}");
                self.retry_at = Some(now + self.timers.handshake_retransmit_initial);
            }
        }
    }

    fn transition(&mut self, event: TunnelEvent) {
        // An event that does not apply in the current state changes nothing;
        // for example a session expiring while already reconnecting.
        if let Ok(next) = self.state.transition(event) {
            self.state = next;
        }
    }

    fn handle_handshake_datagram(
        &mut self,
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) {
        let Some(attempt) = self.attempt.as_mut() else {
            log::trace!("dropped a handshake message: no handshake in progress");
            return;
        };

        match attempt.initiator.handle_datagram(datagram) {
            InitiatorEvent::Ignored(reason) => log::debug!("ignored handshake message: {reason}"),
            InitiatorEvent::Send(reply) => actions.push(Action::SendDatagram(reply)),
            InitiatorEvent::Established {
                session,
                confirmation,
            } => {
                let mut backoff = Backoff::new(&self.timers);
                let started = attempt.started;

                self.attempt = None;
                self.unconfirmed = Some(Unconfirmed {
                    session,
                    started,
                    since: now,
                    next_keepalive: now + backoff.next(),
                    backoff,
                });
                actions.push(Action::SendDatagram(confirmation));
            }
        }
    }

    /// Tries a traffic datagram against the unconfirmed session. A frame
    /// that opens proves the server installed the session, so it becomes
    /// current. Returns whether the datagram was addressed to that session.
    fn handle_unconfirmed_traffic(
        &mut self,
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        let Ok((header, payload)) = decode_datagram(datagram) else {
            return false;
        };
        let Some(unconfirmed) = self.unconfirmed.as_mut() else {
            return false;
        };

        if unconfirmed.session.receiver.local_receiver_id() != header.receiver_id() {
            return false;
        }

        let plaintext = match unconfirmed.session.receiver.open(&header, payload) {
            Ok(plaintext) => plaintext,
            Err(error) => {
                log::debug!("dropped frame for the unconfirmed session: {error}");
                return true;
            }
        };
        let unconfirmed = self
            .unconfirmed
            .take()
            .expect("the unconfirmed session was borrowed above");
        let peer = unconfirmed.session.peer;
        let rekeyed = self.link.install(unconfirmed.session, now);

        self.transition(TunnelEvent::HandshakeSucceeded);
        actions.push(Action::Event(if rekeyed {
            Event::Rekeyed
        } else {
            Event::Established { peer }
        }));
        if let Some(length) =
            self.link
                .handle_authenticated(header.message_type(), plaintext, now, actions)
        {
            self.link.record_received(length);
        }

        true
    }

    /// Returns when the unconfirmed session, if there is one, is given up.
    fn unconfirmed_deadline(&self) -> Option<Instant> {
        self.unconfirmed.as_ref().map(|unconfirmed| {
            (unconfirmed.started + self.timers.handshake_attempt_limit)
                .min(unconfirmed.since + self.timers.pending_handshake_lifetime)
        })
    }

    fn handle_attempt_timeout(&mut self, now: Instant, actions: &mut Vec<Action>) {
        let limit = self.timers.handshake_attempt_limit;

        if let Some(attempt) = self.attempt.as_mut() {
            if now.saturating_duration_since(attempt.started) >= limit {
                self.attempt = None;
                actions.push(Action::Event(Event::HandshakeTimedOut));
            } else if now >= attempt.next_retransmit {
                actions.extend(
                    attempt
                        .initiator
                        .retransmit()
                        .into_iter()
                        .map(Action::SendDatagram),
                );
                attempt.next_retransmit = now + attempt.backoff.next();
            }
        }

        let deadline = self.unconfirmed_deadline();

        if let Some(unconfirmed) = self.unconfirmed.as_mut() {
            if deadline.is_some_and(|deadline| now >= deadline) {
                self.unconfirmed = None;
                actions.push(Action::Event(Event::HandshakeTimedOut));
            } else if now >= unconfirmed.next_keepalive {
                // A fresh counter each time: resending the same frame could
                // be rejected by the server as a replay.
                match unconfirmed.session.sender.seal(MessageType::Keepalive, &[]) {
                    Ok(keepalive) => actions.push(Action::SendDatagram(keepalive)),
                    Err(error) => log::debug!("could not confirm the new session: {error}"),
                }

                unconfirmed.next_keepalive = now + unconfirmed.backoff.next();
            }
        }
    }
}

impl Endpoint for ClientTunnel {
    fn handle_datagram(&mut self, datagram: &[u8], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let (header, payload) = match decode_datagram(datagram) {
            Ok(decoded) => decoded,
            Err(error) => {
                log::debug!("dropped malformed datagram: {error}");
                return actions;
            }
        };

        if !header.message_type().is_traffic() {
            self.handle_handshake_datagram(datagram, now, &mut actions);
        } else if !self.handle_unconfirmed_traffic(datagram, now, &mut actions) && {
            let (received, length) = self
                .link
                .handle_traffic(&header, payload, now, &mut actions);
            if let Some(length) = length {
                self.link.record_received(length);
            }
            received == Received::UnknownReceiver
        } {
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

        self.handle_attempt_timeout(now, &mut actions);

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

        if self.retry_at.is_some_and(|retry| now >= retry) {
            self.retry_at = None;
        }

        // One handshake at a time: either the tunnel has no session, or the
        // one it has is old enough to replace while it still carries traffic.
        let idle = self.attempt.is_none() && self.unconfirmed.is_none() && self.retry_at.is_none();

        if idle && (!self.link.has_session(now) || self.link.rekey_due(now)) {
            self.start_handshake(now, &mut actions);
        }

        actions
    }

    fn next_timeout(&self) -> Option<Instant> {
        let limit = self.timers.handshake_attempt_limit;
        let idle = self.attempt.is_none() && self.unconfirmed.is_none() && self.retry_at.is_none();
        let rekey = self
            .link
            .current_established()
            .filter(|_| idle)
            .map(|established| established + self.timers.rekey_after);

        [
            self.attempt
                .as_ref()
                .map(|attempt| attempt.next_retransmit.min(attempt.started + limit)),
            self.unconfirmed
                .as_ref()
                .map(|unconfirmed| unconfirmed.next_keepalive)
                .min(self.unconfirmed_deadline()),
            self.link.next_timeout(),
            self.retry_at,
            rekey,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn state(&self) -> TunnelState {
        self.state
    }
}
