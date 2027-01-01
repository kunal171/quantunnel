//! The session slots one peer relationship holds.
//!
//! A rekey replaces the session while traffic is flowing. Frames sealed under
//! the old keys may still be in flight when the new session takes over, so
//! the replaced session is kept for a short grace period as *previous*: it
//! still opens frames, but nothing is sent with it.

use std::time::{Duration, Instant};

use crate::crypto::traffic::TrafficError;
use crate::handshake::EstablishedSession;
use crate::wire::header::{Header, MessageType};

struct Slot {
    session: EstablishedSession,
    established: Instant,
    /// Set when the session was replaced; it is dropped at this time.
    retire_at: Option<Instant>,
}

impl Slot {
    fn deadline(&self, hard_expiry: Duration) -> Instant {
        let expiry = self.established + hard_expiry;

        self.retire_at.map_or(expiry, |retire| retire.min(expiry))
    }

    fn owns(&self, receiver_id: u32) -> bool {
        self.session.receiver.local_receiver_id() == receiver_id
    }
}

/// The result of offering a traffic datagram to the slots.
pub(crate) enum Opened {
    /// The datagram authenticated.
    Plaintext {
        /// The decrypted contents.
        plaintext: Vec<u8>,
        /// Whether this is the newest frame the peer has sent on the current
        /// session: only such a frame says where the peer is now. A late
        /// frame, or one on the session being retired, may have been sent
        /// from an address the peer has since left.
        newest: bool,
    },
    /// No live session answers to the datagram's receiver ID.
    UnknownReceiver,
    /// A session owns the receiver ID but rejected the datagram.
    Rejected(TrafficError),
}

/// The current session and, briefly after a rekey, the one it replaced.
pub(crate) struct SessionSlots {
    current: Option<Slot>,
    previous: Option<Slot>,
    hard_expiry: Duration,
    grace: Duration,
}

impl SessionSlots {
    pub(crate) const fn new(hard_expiry: Duration, grace: Duration) -> Self {
        Self {
            current: None,
            previous: None,
            hard_expiry,
            grace,
        }
    }

    /// Makes `session` current. The session it replaces, if any, becomes
    /// previous for the grace period. Returns whether one was replaced.
    pub(crate) fn install(&mut self, session: EstablishedSession, now: Instant) -> bool {
        self.expire(now);

        let replaced = self.current.take().map(|mut old| {
            old.retire_at = Some(now + self.grace);
            old
        });
        let was_replaced = replaced.is_some();

        // An older previous session is dropped even if its grace has not run
        // out: two rekeys within one grace period leave only the newest pair.
        if was_replaced {
            self.previous = replaced;
        }

        self.current = Some(Slot {
            session,
            established: now,
            retire_at: None,
        });

        was_replaced
    }

    /// Drops every slot whose time is up. Returns whether the current
    /// session was among them.
    pub(crate) fn expire(&mut self, now: Instant) -> bool {
        let hard_expiry = self.hard_expiry;
        let expired = |slot: &Option<Slot>| {
            slot.as_ref()
                .is_some_and(|slot| now >= slot.deadline(hard_expiry))
        };

        if expired(&self.previous) {
            self.previous = None;
        }

        if expired(&self.current) {
            self.current = None;
            return true;
        }

        false
    }

    /// Drops both sessions at once.
    pub(crate) fn clear(&mut self) {
        self.current = None;
        self.previous = None;
    }

    pub(crate) const fn has_current(&self) -> bool {
        self.current.is_some()
    }

    /// Returns how long the current session has existed.
    pub(crate) fn current_age(&self, now: Instant) -> Option<Duration> {
        self.current
            .as_ref()
            .map(|slot| now.saturating_duration_since(slot.established))
    }

    /// Returns when the current session was installed.
    pub(crate) fn current_established(&self) -> Option<Instant> {
        self.current.as_ref().map(|slot| slot.established)
    }

    /// Returns the earliest time at which [`Self::expire`] has work to do.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        [&self.current, &self.previous]
            .into_iter()
            .flatten()
            .map(|slot| slot.deadline(self.hard_expiry))
            .min()
    }

    /// Authenticates a traffic datagram with whichever live session owns its
    /// receiver ID.
    pub(crate) fn open(&mut self, header: &Header, payload: &[u8], now: Instant) -> Opened {
        self.expire(now);

        let slot = [(&mut self.current, true), (&mut self.previous, false)]
            .into_iter()
            .find_map(|(slot, is_current)| {
                slot.as_mut()
                    .filter(|slot| slot.owns(header.receiver_id()))
                    .map(|slot| (slot, is_current))
            });
        let Some((slot, is_current)) = slot else {
            return Opened::UnknownReceiver;
        };
        let highest = slot.session.receiver.highest_counter();

        match slot.session.receiver.open(header, payload) {
            Ok(plaintext) => Opened::Plaintext {
                plaintext,
                newest: is_current && highest.is_none_or(|highest| header.counter() > highest),
            },
            Err(error) => Opened::Rejected(error),
        }
    }

    /// Returns the receiver IDs the live sessions answer to: current first,
    /// then previous.
    pub(crate) fn receiver_ids(&self) -> [Option<u32>; 2] {
        [&self.current, &self.previous].map(|slot| {
            slot.as_ref()
                .map(|slot| slot.session.receiver.local_receiver_id())
        })
    }

    /// Protects a message with the current session, if there is a live one.
    pub(crate) fn seal(
        &mut self,
        message_type: MessageType,
        plaintext: &[u8],
        now: Instant,
    ) -> Option<Result<Vec<u8>, TrafficError>> {
        self.expire(now);

        self.current
            .as_mut()
            .map(|slot| slot.session.sender.seal(message_type, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Opened, SessionSlots};
    use crate::crypto::identity::IdentityId;
    use crate::crypto::kem::{
        MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, SharedSecret,
    };
    use crate::crypto::schedule::HandshakeStart;
    use crate::crypto::session_keys::SessionRole;
    use crate::crypto::traffic::traffic_pair;
    use crate::handshake::EstablishedSession;
    use crate::wire::header::{MessageType, decode_datagram};

    const HARD_EXPIRY: Duration = Duration::from_secs(180);
    const GRACE: Duration = Duration::from_secs(10);

    /// Builds the two ends of a session whose keys depend on `seed`.
    fn session_pair(seed: u8) -> (EstablishedSession, EstablishedSession) {
        // Derive deterministic fixture keys through the public schedule.
        let a = SharedSecret::from_bytes([seed; 32]);
        let b = SharedSecret::from_bytes([seed ^ 0xff; 32]);
        let id = IdentityId::from_bytes([seed; 32]);
        let keys = HandshakeStart::new()
            .client_hello(1, &[seed; 32], &[seed; MLKEM_ENCAPSULATION_KEY_LENGTH])
            .server_hello(2, &[seed; 32], &[seed; MLKEM_CIPHERTEXT_LENGTH], &a, &b)
            .client_auth(&id, &id, &[seed; MLKEM_CIPHERTEXT_LENGTH], &a, &b)
            .server_auth(&[seed; MLKEM_CIPHERTEXT_LENGTH], &a, &b);
        let client_id = 0x1000 + u32::from(seed);
        let server_id = 0x2000 + u32::from(seed);
        let peer = id;
        let (client_tx, client_rx) = traffic_pair(SessionRole::Client, &keys, client_id, server_id);
        let (server_tx, server_rx) = traffic_pair(SessionRole::Server, &keys, server_id, client_id);

        (
            EstablishedSession {
                sender: client_tx,
                receiver: client_rx,
                peer,
            },
            EstablishedSession {
                sender: server_tx,
                receiver: server_rx,
                peer,
            },
        )
    }

    fn slots() -> SessionSlots {
        SessionSlots::new(HARD_EXPIRY, GRACE)
    }

    fn opens(slots: &mut SessionSlots, datagram: &[u8], now: Instant) -> bool {
        let (header, payload) = decode_datagram(datagram).unwrap();

        matches!(slots.open(&header, payload, now), Opened::Plaintext { .. })
    }

    /// Opens a datagram that must authenticate and says whether it was the
    /// newest frame on the current session.
    fn newest(slots: &mut SessionSlots, datagram: &[u8], now: Instant) -> bool {
        let (header, payload) = decode_datagram(datagram).unwrap();

        match slots.open(&header, payload, now) {
            Opened::Plaintext { newest, .. } => newest,
            _ => panic!("the datagram should have opened"),
        }
    }

    #[test]
    fn only_a_frame_ahead_of_every_earlier_one_on_the_current_session_is_newest() {
        let start = Instant::now();
        let mut slots = slots();
        let (mut old_remote, old_local) = session_pair(1);
        let (mut new_remote, new_local) = session_pair(2);

        slots.install(old_local, start);

        let first = old_remote.sender.seal(MessageType::Data, b"1").unwrap();
        let second = old_remote.sender.seal(MessageType::Data, b"2").unwrap();
        let third = old_remote.sender.seal(MessageType::Data, b"3").unwrap();

        assert!(newest(&mut slots, &second, start));
        // Arrives late: authentic, but not where the peer is now.
        assert!(!newest(&mut slots, &first, start));
        assert!(newest(&mut slots, &third, start));

        // After a rekey the old session no longer says where the peer is.
        slots.install(new_local, start);

        let late = old_remote.sender.seal(MessageType::Data, b"4").unwrap();
        let fresh = new_remote.sender.seal(MessageType::Data, b"1").unwrap();

        assert!(!newest(&mut slots, &late, start));
        assert!(newest(&mut slots, &fresh, start));
    }

    #[test]
    fn receiver_ids_follow_the_live_sessions() {
        let start = Instant::now();
        let mut slots = slots();
        let (_, first) = session_pair(1);
        let (_, second) = session_pair(2);

        assert_eq!(slots.receiver_ids(), [None, None]);

        slots.install(first, start);
        assert_eq!(slots.receiver_ids(), [Some(0x2001), None]);

        slots.install(second, start);
        assert_eq!(slots.receiver_ids(), [Some(0x2002), Some(0x2001)]);

        slots.expire(start + GRACE);
        assert_eq!(slots.receiver_ids(), [Some(0x2002), None]);

        slots.clear();
        assert_eq!(slots.receiver_ids(), [None, None]);
    }

    #[test]
    fn empty_slots_neither_seal_nor_open() {
        let now = Instant::now();
        let mut slots = slots();
        let (mut remote, _) = session_pair(1);
        let datagram = remote.sender.seal(MessageType::Data, b"x").unwrap();
        let (header, payload) = decode_datagram(&datagram).unwrap();

        assert!(slots.seal(MessageType::Data, b"x", now).is_none());
        assert!(matches!(
            slots.open(&header, payload, now),
            Opened::UnknownReceiver
        ));
        assert!(slots.next_deadline().is_none());
    }

    #[test]
    fn current_session_seals_and_opens_until_hard_expiry() {
        let start = Instant::now();
        let mut slots = slots();
        let (mut remote, local) = session_pair(1);

        assert!(!slots.install(local, start));
        assert_eq!(slots.next_deadline(), Some(start + HARD_EXPIRY));

        let almost = start + HARD_EXPIRY - Duration::from_millis(1);
        let first = remote.sender.seal(MessageType::Data, b"a").unwrap();
        let second = remote.sender.seal(MessageType::Data, b"b").unwrap();

        assert!(opens(&mut slots, &first, almost));
        assert!(slots.seal(MessageType::Data, b"reply", almost).is_some());

        let expired = start + HARD_EXPIRY;

        assert!(!opens(&mut slots, &second, expired));
        assert!(slots.seal(MessageType::Data, b"reply", expired).is_none());
        assert!(!slots.has_current());
    }

    #[test]
    fn replaced_session_opens_during_grace_but_never_sends() {
        let start = Instant::now();
        let mut slots = slots();
        let (mut old_remote, old_local) = session_pair(1);
        let (mut new_remote, new_local) = session_pair(2);

        slots.install(old_local, start);

        let rekey = start + Duration::from_secs(120);

        assert!(slots.install(new_local, rekey));
        assert_eq!(slots.current_age(rekey), Some(Duration::ZERO));
        assert_eq!(slots.next_deadline(), Some(rekey + GRACE));

        // Outbound traffic uses the new keys at once.
        let sent = slots
            .seal(MessageType::Data, b"out", rekey)
            .unwrap()
            .unwrap();
        let (header, payload) = decode_datagram(&sent).unwrap();

        assert!(new_remote.receiver.open(&header, payload).is_ok());

        // A late frame under the old keys still opens inside the grace period.
        let late = old_remote.sender.seal(MessageType::Data, b"late").unwrap();
        let later = old_remote.sender.seal(MessageType::Data, b"later").unwrap();

        assert!(opens(
            &mut slots,
            &late,
            rekey + GRACE - Duration::from_millis(1)
        ));
        assert!(!opens(&mut slots, &later, rekey + GRACE));

        let fresh = new_remote.sender.seal(MessageType::Data, b"new").unwrap();

        assert!(opens(&mut slots, &fresh, rekey + GRACE));
    }

    #[test]
    fn previous_session_never_outlives_its_own_hard_expiry() {
        let start = Instant::now();
        let mut slots = slots();
        let (mut old_remote, old_local) = session_pair(1);
        let (_, new_local) = session_pair(2);

        slots.install(old_local, start);

        // Replaced one second before it would have expired anyway.
        let rekey = start + HARD_EXPIRY - Duration::from_secs(1);

        slots.install(new_local, rekey);

        let late = old_remote.sender.seal(MessageType::Data, b"late").unwrap();

        assert_eq!(slots.next_deadline(), Some(start + HARD_EXPIRY));
        assert!(!opens(&mut slots, &late, start + HARD_EXPIRY));
    }

    #[test]
    fn expire_reports_only_the_loss_of_the_current_session() {
        let start = Instant::now();
        let mut slots = slots();
        let (_, first) = session_pair(1);
        let (_, second) = session_pair(2);

        slots.install(first, start);
        slots.install(second, start + Duration::from_secs(1));

        assert!(!slots.expire(start + Duration::from_secs(1) + GRACE));
        assert!(slots.has_current());
        assert!(slots.expire(start + Duration::from_secs(1) + HARD_EXPIRY));
        assert!(!slots.has_current());
    }

    #[test]
    fn clear_drops_everything() {
        let start = Instant::now();
        let mut slots = slots();
        let (_, first) = session_pair(1);
        let (_, second) = session_pair(2);

        slots.install(first, start);
        slots.install(second, start);
        slots.clear();

        assert!(!slots.has_current());
        assert!(slots.next_deadline().is_none());
    }
}
