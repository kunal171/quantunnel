//! What a client and a server do identically once a session exists:
//! protect inner packets, authenticate incoming traffic, enforce allowed
//! addresses, answer keepalives, and notice a peer that went quiet.

use std::time::Instant;

use super::Action;
use super::liveness::{LivenessAction, LivenessTracker};
use super::sessions::{Opened, SessionSlots};
use super::timers::Timers;
use super::traffic::Traffic;
use crate::handshake::EstablishedSession;
use crate::net::cidr::IpCidr;
use crate::net::packet;
use crate::wire::header::{Header, MessageType};

/// Why the link lost its sessions during a timer check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkLoss {
    /// The current session reached its hard expiry without being replaced.
    SessionExpired,
    /// The peer left every keepalive probe unanswered.
    PeerUnreachable,
}

/// What became of a traffic datagram offered to a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// No session of this link answers to the datagram's receiver ID.
    UnknownReceiver,
    /// A session owns the receiver ID but the datagram did not open.
    Rejected,
    /// The datagram opened and was acted on.
    Authenticated {
        /// Whether it is the newest frame on the current session, and so
        /// shows the peer's present address.
        newest: bool,
    },
}

pub(crate) struct Link {
    slots: SessionSlots,
    liveness: LivenessTracker,
    /// When to probe next; `None` while there is no session to probe with.
    next_probe: Option<Instant>,
    allowed_ips: Vec<IpCidr>,
    timers: Timers,
    traffic: Traffic,
}

impl Link {
    pub(crate) fn new(allowed_ips: Vec<IpCidr>, timers: Timers) -> Self {
        Self {
            slots: SessionSlots::new(timers.session_hard_expiry, timers.previous_session_grace),
            liveness: LivenessTracker::new(timers.max_missed_keepalives),
            next_probe: None,
            allowed_ips,
            timers,
            traffic: Traffic::default(),
        }
    }

    /// Makes a freshly confirmed session current. Returns whether it
    /// replaced a live one, which is what distinguishes a rekey.
    pub(crate) fn install(&mut self, session: EstablishedSession, now: Instant) -> bool {
        let replaced = self.slots.install(session, now);

        self.traffic.last_handshake = Some(now);

        if replaced {
            self.traffic.rekeys += 1;
        }

        self.record_activity(now);

        replaced
    }

    /// What this link has carried so far.
    pub(crate) const fn traffic(&self) -> Traffic {
        self.traffic
    }

    pub(crate) fn has_session(&mut self, now: Instant) -> bool {
        self.slots.expire(now);
        self.slots.has_current()
    }

    pub(crate) fn current_established(&self) -> Option<Instant> {
        self.slots.current_established()
    }

    pub(crate) fn rekey_due(&self, now: Instant) -> bool {
        self.slots
            .current_age(now)
            .is_some_and(|age| age >= self.timers.rekey_after)
    }

    fn record_activity(&mut self, now: Instant) {
        self.liveness.record_authenticated_activity();
        self.next_probe = Some(now + self.timers.keepalive_interval);
    }

    /// Offers a traffic datagram to the sessions and acts on it if it opens.
    pub(crate) fn handle_traffic(
        &mut self,
        header: &Header,
        payload: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> (Received, Option<usize>) {
        match self.slots.open(header, payload, now) {
            Opened::UnknownReceiver => (Received::UnknownReceiver, None),
            Opened::Rejected(error) => {
                log::debug!(
                    "dropped {:?} counter={}: {error}",
                    header.message_type(),
                    header.counter()
                );
                self.traffic.frames_rejected += 1;
                (Received::Rejected, None)
            }
            Opened::Plaintext { plaintext, newest } => {
                let received =
                    self.handle_authenticated(header.message_type(), plaintext, now, actions);
                (Received::Authenticated { newest }, received)
            }
        }
    }

    /// Returns the receiver IDs of the live sessions.
    pub(crate) fn receiver_ids(&self) -> [Option<u32>; 2] {
        self.slots.receiver_ids()
    }

    /// Acts on a message that has already authenticated under a session of
    /// this link. Nothing before this point may refresh liveness.
    pub(crate) fn handle_authenticated(
        &mut self,
        message_type: MessageType,
        plaintext: Vec<u8>,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> Option<usize> {
        self.record_activity(now);
        self.traffic.last_received = Some(now);

        match message_type {
            MessageType::Data => return self.deliver(plaintext, actions),
            MessageType::Keepalive if plaintext.is_empty() => {
                self.send(MessageType::KeepaliveResponse, &[], now, actions);
            }
            MessageType::KeepaliveResponse if plaintext.is_empty() => {}
            other => log::debug!("dropped {other:?} with an unexpected payload"),
        }

        None
    }

    /// Passes an inner packet on only if it is an IPv4 or IPv6 packet from
    /// an allowed address.
    fn deliver(&mut self, packet: Vec<u8>, actions: &mut Vec<Action>) -> Option<usize> {
        let source = match packet::addresses(&packet) {
            Ok(addresses) => addresses.source,
            Err(error) => {
                log::debug!("dropped inbound inner packet: {error}");
                return None;
            }
        };

        if !self
            .allowed_ips
            .iter()
            .any(|network| network.contains(source))
        {
            log::debug!("dropped inbound inner packet: source {source} is not an allowed IP");
            return None;
        }

        let length = packet.len();
        actions.push(Action::DeliverPacket(packet));
        Some(length)
    }

    pub(crate) fn record_received(&mut self, length: usize) {
        self.traffic.packets_received += 1;
        self.traffic.bytes_received += length as u64;
    }

    /// Protects and queues one message. Returns whether it was sent.
    fn send(
        &mut self,
        message_type: MessageType,
        plaintext: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> bool {
        match self.slots.seal(message_type, plaintext, now) {
            Some(Ok(datagram)) => {
                actions.push(Action::SendDatagram(datagram));
                true
            }
            Some(Err(error)) => {
                log::debug!("could not send {message_type:?}: {error}");
                false
            }
            None => {
                log::trace!("dropped outbound {message_type:?}: no session");
                false
            }
        }
    }

    /// Protects one inner packet read from the local network device.
    pub(crate) fn send_inner_packet(
        &mut self,
        packet: &[u8],
        now: Instant,
        actions: &mut Vec<Action>,
    ) {
        // The peer would discard anything else; do not spend bandwidth on it.
        if let Err(error) = packet::addresses(packet) {
            log::trace!("dropped outbound inner packet: {error}");
            return;
        }

        if self.send(MessageType::Data, packet, now, actions) {
            self.traffic.packets_sent += 1;
            self.traffic.bytes_sent += packet.len() as u64;
        }
    }

    /// An extra outbound probe is neither evidence of life nor a missed reply.
    pub(crate) fn probe_path(&mut self, now: Instant, actions: &mut Vec<Action>) -> bool {
        // Leave expiry (including the loss event) to handle_timeout.
        self.next_probe.is_some_and(|due| now < due)
            && self
                .slots
                .current_age(now)
                .is_some_and(|age| age < self.timers.session_hard_expiry)
            && self.send(MessageType::Keepalive, &[], now, actions)
    }

    /// Expires sessions and probes a quiet peer. Reports the loss of the
    /// link's sessions so the owner can react.
    pub(crate) fn handle_timeout(
        &mut self,
        now: Instant,
        actions: &mut Vec<Action>,
    ) -> Option<LinkLoss> {
        if self.slots.expire(now) {
            self.slots.clear();
            self.next_probe = None;

            return Some(LinkLoss::SessionExpired);
        }

        if !self.slots.has_current() {
            self.next_probe = None;

            return None;
        }

        if self.next_probe.is_some_and(|probe| now >= probe) {
            match self.liveness.on_interval_elapsed() {
                LivenessAction::SendKeepalive => {
                    self.send(MessageType::Keepalive, &[], now, actions);
                    self.next_probe = Some(now + self.timers.keepalive_interval);
                }
                LivenessAction::PeerTimedOut => {
                    self.slots.clear();
                    self.next_probe = None;

                    return Some(LinkLoss::PeerUnreachable);
                }
            }
        }

        None
    }

    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        match (self.slots.next_deadline(), self.next_probe) {
            (Some(deadline), Some(probe)) => Some(deadline.min(probe)),
            (deadline, probe) => deadline.or(probe),
        }
    }
}
