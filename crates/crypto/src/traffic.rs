//! Traffic protection for an established version 2 session.
//!
//! A session has two independent halves. `TrafficSender` owns the sending
//! key, the peer's receiver ID, and the counter that keeps nonces unique.
//! `TrafficReceiver` owns the receiving key, the local receiver ID, and the
//! replay window. Splitting them lets an event loop hand each half to the code
//! path that needs it without sharing mutable state.
//!
//! Only Data, Keepalive, and KeepaliveResponse use these keys. The header is
//! authenticated as associated data, so a datagram whose type, receiver ID,
//! counter, or length was altered does not open.

use std::{error::Error, fmt};

use zeroize::Zeroizing;

use super::packet_crypto::{AUTHENTICATION_TAG_LENGTH, decrypt_packet, encrypt_packet};
use super::replay_window::{ReplayError, ReplayWindow};
use super::send_counter::SendCounter;
use super::session_keys::{SESSION_KEY_LENGTH, SessionKeys, SessionRole};
use quantunnel_wire::header::{Header, MAX_PAYLOAD_SIZE, MessageType};

/// Largest plaintext one traffic datagram can carry.
pub const MAX_TRAFFIC_PLAINTEXT: usize = MAX_PAYLOAD_SIZE - AUTHENTICATION_TAG_LENGTH;

/// Failures while protecting or opening a traffic datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficError {
    /// The message type is a handshake type, which traffic keys never protect.
    NotTraffic(MessageType),
    /// The plaintext would not fit in one datagram after its tag is added.
    PlaintextTooLarge {
        /// Plaintext bytes supplied by the caller.
        actual: usize,
        /// Largest plaintext accepted.
        maximum: usize,
    },
    /// Every counter for this key was used; the session must be replaced.
    CounterExhausted,
    /// The datagram is addressed to a different session.
    WrongReceiver {
        /// Receiver ID carried by the datagram.
        received: u32,
        /// Receiver ID this session answers to.
        expected: u32,
    },
    /// The payload did not authenticate under this session's key.
    AuthenticationFailed,
    /// The counter was already accepted or is too old.
    Replayed(ReplayError),
}

impl fmt::Display for TrafficError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTraffic(message_type) => write!(
                formatter,
                "{message_type:?} is not protected by traffic keys"
            ),
            Self::PlaintextTooLarge { actual, maximum } => write!(
                formatter,
                "plaintext contains {actual} bytes, but the maximum is {maximum}"
            ),
            Self::CounterExhausted => write!(formatter, "send counter is exhausted"),
            Self::WrongReceiver { received, expected } => write!(
                formatter,
                "datagram is addressed to receiver {received:#010x}, not {expected:#010x}"
            ),
            Self::AuthenticationFailed => write!(formatter, "traffic authentication failed"),
            Self::Replayed(error) => write!(formatter, "traffic rejected as a replay: {error}"),
        }
    }
}

impl Error for TrafficError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Replayed(error) => Some(error),
            _ => None,
        }
    }
}

/// The sending half of a session.
pub struct TrafficSender {
    remote_receiver_id: u32,
    key: Zeroizing<[u8; SESSION_KEY_LENGTH]>,
    counter: SendCounter,
}

impl TrafficSender {
    /// Builds a sender that addresses datagrams to `remote_receiver_id`.
    pub fn new(remote_receiver_id: u32, key: &[u8; SESSION_KEY_LENGTH]) -> Self {
        Self {
            remote_receiver_id,
            key: Zeroizing::new(*key),
            counter: SendCounter::new(),
        }
    }

    /// Returns the receiver ID the peer chose for this session.
    pub const fn remote_receiver_id(&self) -> u32 {
        self.remote_receiver_id
    }

    /// Protects `plaintext` and returns a complete datagram.
    ///
    /// Each call consumes one counter, so sealing the same plaintext twice
    /// produces two different datagrams and never reuses a nonce.
    pub fn seal(
        &mut self,
        message_type: MessageType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TrafficError> {
        if !message_type.is_traffic() {
            return Err(TrafficError::NotTraffic(message_type));
        }

        if plaintext.len() > MAX_TRAFFIC_PLAINTEXT {
            return Err(TrafficError::PlaintextTooLarge {
                actual: plaintext.len(),
                maximum: MAX_TRAFFIC_PLAINTEXT,
            });
        }

        let counter = self
            .counter
            .take_next()
            .map_err(|_| TrafficError::CounterExhausted)?;
        let header = Header::new(
            message_type,
            self.remote_receiver_id,
            counter,
            plaintext.len() + AUTHENTICATION_TAG_LENGTH,
        )
        .expect("plaintext length was checked against the datagram limit");
        let ciphertext = encrypt_packet(&self.key, counter, plaintext, &header.encode())
            .expect("ChaCha20-Poly1305 accepts every plaintext within the datagram limit");

        Ok(header.to_datagram(&ciphertext))
    }
}

/// The receiving half of a session.
pub struct TrafficReceiver {
    local_receiver_id: u32,
    key: Zeroizing<[u8; SESSION_KEY_LENGTH]>,
    window: ReplayWindow,
}

impl TrafficReceiver {
    /// Builds a receiver that answers to `local_receiver_id`.
    pub fn new(local_receiver_id: u32, key: &[u8; SESSION_KEY_LENGTH]) -> Self {
        Self {
            local_receiver_id,
            key: Zeroizing::new(*key),
            window: ReplayWindow::new(),
        }
    }

    /// Returns the receiver ID this side chose for the session.
    pub const fn local_receiver_id(&self) -> u32 {
        self.local_receiver_id
    }

    /// Returns the largest counter of any datagram this receiver has opened.
    ///
    /// A datagram that opens with a larger counter is the newest the peer has
    /// sent, which is what makes its source address trustworthy as the peer's
    /// current address: an attacker replaying an older datagram from another
    /// address cannot produce one.
    pub const fn highest_counter(&self) -> Option<u64> {
        self.window.highest()
    }

    /// Replay-checks, authenticates, and decrypts one decoded datagram.
    ///
    /// The counter is recorded only after authentication succeeds, so forged
    /// datagrams cannot advance the replay window.
    pub fn open(&mut self, header: &Header, payload: &[u8]) -> Result<Vec<u8>, TrafficError> {
        if !header.message_type().is_traffic() {
            return Err(TrafficError::NotTraffic(header.message_type()));
        }

        if header.receiver_id() != self.local_receiver_id {
            return Err(TrafficError::WrongReceiver {
                received: header.receiver_id(),
                expected: self.local_receiver_id,
            });
        }

        self.window
            .check(header.counter())
            .map_err(TrafficError::Replayed)?;

        let plaintext = decrypt_packet(&self.key, header.counter(), payload, &header.encode())
            .map_err(|_| TrafficError::AuthenticationFailed)?;

        self.window
            .check_and_record(header.counter())
            .map_err(TrafficError::Replayed)?;

        Ok(plaintext)
    }
}

/// Splits session keys into the two halves used by `role`.
///
/// `local_receiver_id` is the ID this side announced; `remote_receiver_id` is
/// the one the peer announced.
pub fn traffic_pair(
    role: SessionRole,
    keys: &SessionKeys,
    local_receiver_id: u32,
    remote_receiver_id: u32,
) -> (TrafficSender, TrafficReceiver) {
    (
        TrafficSender::new(remote_receiver_id, keys.send_key(role)),
        TrafficReceiver::new(local_receiver_id, keys.receive_key(role)),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_TRAFFIC_PLAINTEXT, TrafficError, TrafficReceiver, TrafficSender, traffic_pair,
    };
    use crate::replay_window::ReplayError;
    use crate::session_keys::{SessionKeys, SessionRole};
    use quantunnel_wire::header::{HEADER_SIZE, MAX_DATAGRAM_SIZE, MessageType, decode_datagram};

    const CLIENT_ID: u32 = 0x1111_1111;
    const SERVER_ID: u32 = 0x2222_2222;

    fn pairs() -> (
        (TrafficSender, TrafficReceiver),
        (TrafficSender, TrafficReceiver),
    ) {
        let keys = SessionKeys::from_directional_keys([7_u8; 32], [9_u8; 32]);

        (
            traffic_pair(SessionRole::Client, &keys, CLIENT_ID, SERVER_ID),
            traffic_pair(SessionRole::Server, &keys, SERVER_ID, CLIENT_ID),
        )
    }

    fn open(receiver: &mut TrafficReceiver, datagram: &[u8]) -> Result<Vec<u8>, TrafficError> {
        let (header, payload) = decode_datagram(datagram).expect("datagram should decode");

        receiver.open(&header, payload)
    }

    #[test]
    fn data_travels_in_both_directions() {
        let ((mut client_tx, mut client_rx), (mut server_tx, mut server_rx)) = pairs();

        let up = client_tx.seal(MessageType::Data, b"to the server").unwrap();
        let down = server_tx.seal(MessageType::Data, b"to the client").unwrap();

        assert_eq!(open(&mut server_rx, &up).unwrap(), b"to the server");
        assert_eq!(open(&mut client_rx, &down).unwrap(), b"to the client");
    }

    #[test]
    fn sealed_datagrams_carry_the_peer_receiver_id_and_rising_counters() {
        let ((mut client_tx, _), _) = pairs();

        let first = client_tx.seal(MessageType::Keepalive, &[]).unwrap();
        let second = client_tx.seal(MessageType::Keepalive, &[]).unwrap();
        let (first_header, first_payload) = decode_datagram(&first).unwrap();
        let (second_header, _) = decode_datagram(&second).unwrap();

        assert_eq!(first_header.receiver_id(), SERVER_ID);
        assert_eq!(first_header.counter(), 1);
        assert_eq!(second_header.counter(), 2);
        assert_eq!(first_payload.len(), 16);
        assert_ne!(first, second);
    }

    #[test]
    fn a_direction_cannot_open_its_own_datagrams() {
        let ((mut client_tx, _), _) = pairs();
        let keys = SessionKeys::from_directional_keys([7_u8; 32], [9_u8; 32]);
        // A receiver holding the opposite direction's key, addressed correctly.
        let mut wrong_direction =
            TrafficReceiver::new(SERVER_ID, keys.receive_key(SessionRole::Client));

        let datagram = client_tx.seal(MessageType::Data, b"payload").unwrap();

        assert_eq!(
            open(&mut wrong_direction, &datagram),
            Err(TrafficError::AuthenticationFailed)
        );
    }

    #[test]
    fn replayed_datagram_is_rejected() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();
        let mut datagram = client_tx.seal(MessageType::Data, b"once").unwrap();

        assert!(open(&mut server_rx, &datagram).is_ok());
        // Once accepted, the counter is rejected before checking the tag.
        *datagram.last_mut().unwrap() ^= 1;
        assert_eq!(
            open(&mut server_rx, &datagram),
            Err(TrafficError::Replayed(ReplayError::Duplicate))
        );
    }

    #[test]
    fn highest_counter_ignores_forged_and_replayed_datagrams() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();
        let first = client_tx.seal(MessageType::Data, b"one").unwrap();
        let second = client_tx.seal(MessageType::Data, b"two").unwrap();
        let mut forged = client_tx.seal(MessageType::Data, b"three").unwrap();

        *forged.last_mut().unwrap() ^= 1;

        assert_eq!(server_rx.highest_counter(), None);

        open(&mut server_rx, &second).unwrap();
        assert_eq!(server_rx.highest_counter(), Some(2));

        open(&mut server_rx, &first).unwrap();
        assert!(open(&mut server_rx, &forged).is_err());
        assert!(open(&mut server_rx, &second).is_err());
        assert_eq!(server_rx.highest_counter(), Some(2));
    }

    #[test]
    fn reordered_datagrams_are_accepted() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();
        let first = client_tx.seal(MessageType::Data, b"first").unwrap();
        let second = client_tx.seal(MessageType::Data, b"second").unwrap();

        assert_eq!(open(&mut server_rx, &second).unwrap(), b"second");
        assert_eq!(open(&mut server_rx, &first).unwrap(), b"first");
    }

    #[test]
    fn every_altered_byte_fails_authentication_or_decoding() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();
        let datagram = client_tx.seal(MessageType::Data, b"integrity").unwrap();

        for index in 0..datagram.len() {
            let mut altered = datagram.clone();
            altered[index] ^= 0x01;

            let accepted = decode_datagram(&altered)
                .ok()
                .and_then(|(header, payload)| server_rx.open(&header, payload).ok());

            assert!(accepted.is_none(), "altered byte {index} was accepted");
        }

        // Forgeries must not have advanced the replay window.
        assert_eq!(open(&mut server_rx, &datagram).unwrap(), b"integrity");
    }

    #[test]
    fn wrong_receiver_id_is_rejected_before_decryption() {
        let ((mut client_tx, mut client_rx), _) = pairs();
        let datagram = client_tx.seal(MessageType::Data, b"misrouted").unwrap();

        assert_eq!(
            open(&mut client_rx, &datagram),
            Err(TrafficError::WrongReceiver {
                received: SERVER_ID,
                expected: CLIENT_ID,
            })
        );
    }

    #[test]
    fn handshake_types_are_never_sealed_or_opened() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();

        assert_eq!(
            client_tx.seal(MessageType::ClientAuth, &[]).err(),
            Some(TrafficError::NotTraffic(MessageType::ClientAuth))
        );

        let header =
            quantunnel_wire::header::Header::new(MessageType::ServerAuth, SERVER_ID, 0, 16)
                .unwrap();

        assert_eq!(
            server_rx.open(&header, &[0_u8; 16]),
            Err(TrafficError::NotTraffic(MessageType::ServerAuth))
        );
    }

    #[test]
    fn largest_plaintext_fills_one_datagram_and_one_more_byte_is_refused() {
        let ((mut client_tx, _), (_, mut server_rx)) = pairs();
        let largest = vec![0xab_u8; MAX_TRAFFIC_PLAINTEXT];

        let datagram = client_tx.seal(MessageType::Data, &largest).unwrap();

        assert_eq!(datagram.len(), MAX_DATAGRAM_SIZE);
        assert_eq!(open(&mut server_rx, &datagram).unwrap(), largest);
        assert_eq!(
            client_tx
                .seal(MessageType::Data, &vec![0_u8; MAX_TRAFFIC_PLAINTEXT + 1])
                .err(),
            Some(TrafficError::PlaintextTooLarge {
                actual: MAX_TRAFFIC_PLAINTEXT + 1,
                maximum: MAX_TRAFFIC_PLAINTEXT,
            })
        );
    }

    #[test]
    fn a_refused_seal_does_not_consume_a_counter() {
        let ((mut client_tx, _), _) = pairs();

        assert!(client_tx.seal(MessageType::ClientHello, &[]).is_err());

        let datagram = client_tx.seal(MessageType::Data, &[]).unwrap();
        let (header, _) = decode_datagram(&datagram).unwrap();

        assert_eq!(header.counter(), 1);
        assert_eq!(datagram.len(), HEADER_SIZE + 16);
    }
}
