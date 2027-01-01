#![warn(missing_docs)]
//! The version 2 hybrid post-quantum handshake as two in-memory state machines.
//!
//! ```text
//! client                                   server
//!   ClientHello  ───────────────────────────▶
//!   ◀───────────────────────────  ServerHello
//!   ClientAuth   ───────────────────────────▶
//!   ◀───────────────────────────  ServerAuth      client now trusts the server
//!   first traffic frame  ───────────────────▶     server now trusts the client
//! ```
//!
//! `Initiator` and `Responder` take datagrams and return datagrams. They
//! own no socket and no clock, so the caller decides when to retransmit and
//! when to give up, and every transition can be tested in memory.
//!
//! A server that is short of room for new handshakes answers a ClientHello
//! with a CookieReply first; the client repeats its hello with the cookie,
//! which proves it receives at the address it sends from. See `cookie`.
//!
//! Three rules hold in every state:
//!
//! - A datagram that is malformed, misaddressed, unauthenticated, or simply
//!   unexpected is ignored and changes nothing. UDP delivers strays, and an
//!   attacker can send anything, so neither may end a handshake.
//! - A repeated message gets the cached reply, byte for byte. Handshake
//!   payloads are encrypted under a key that is used exactly once, so a reply
//!   is never encrypted a second time with different contents.
//! - Nothing is trusted early. The client trusts the server when ServerAuth
//!   opens. The server trusts the client only when a frame protected by the
//!   traffic keys authenticates, and sends no traffic before that.

use std::{error::Error, fmt};

use identity::IdentityId;
/// Identity types for callers using the handshake without the full SDK.
pub use quantunnel_crypto::identity;
use quantunnel_crypto::kem::KemError;
use quantunnel_crypto::packet_crypto::{AUTHENTICATION_TAG_LENGTH, decrypt_packet, encrypt_packet};
use quantunnel_crypto::schedule::HandshakeKey;
use quantunnel_crypto::traffic::{TrafficReceiver, TrafficSender};
use quantunnel_wire::header::{
    HANDSHAKE_COUNTER, Header, MessageType, UNASSIGNED_RECEIVER_ID, WireError,
};
use quantunnel_wire::messages::InvalidLength;

/// Proof of address ownership demanded by a loaded server.
pub mod cookie;
/// The client side of the handshake.
pub mod initiator;
/// The server side of the handshake.
pub mod responder;

pub use cookie::CookieJar;
pub use initiator::{Initiator, InitiatorEvent};
pub use responder::{AcceptError, Responder, ResponderEvent};

/// Why a datagram was ignored without changing any state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// The bytes are not a version 2 datagram.
    Malformed(WireError),
    /// The message type is not one this state machine handles in its current state.
    UnexpectedMessage(MessageType),
    /// The datagram is addressed to a different receiver ID.
    WrongReceiver,
    /// A handshake message carried a counter other than zero.
    UnexpectedCounter,
    /// The payload length does not match its message type.
    InvalidPayload(InvalidLength),
    /// The peer announced the reserved receiver ID zero.
    InvalidSenderId,
    /// A public key supplied by the peer or configured for it was rejected.
    InvalidKey(KemError),
    /// The payload did not authenticate.
    AuthenticationFailed,
    /// The client claimed an identity this server has no peer for.
    UnknownPeer(IdentityId),
    /// The message belongs to some other handshake than the one in progress.
    DifferentHandshake,
    /// The client already answered as many distinct ServerHellos as it allows.
    TooManyServerHellos,
    /// The client is already sending this cookie.
    RepeatedCookie,
    /// The client already accepted as many distinct cookies as it allows.
    TooManyCookies,
    /// The handshake already completed.
    Finished,
}

impl fmt::Display for IgnoreReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => write!(formatter, "malformed datagram: {error}"),
            Self::UnexpectedMessage(message_type) => {
                write!(formatter, "unexpected {message_type:?} message")
            }
            Self::WrongReceiver => write!(formatter, "addressed to a different receiver ID"),
            Self::UnexpectedCounter => {
                write!(formatter, "handshake message with a nonzero counter")
            }
            Self::InvalidPayload(error) => write!(formatter, "{error}"),
            Self::InvalidSenderId => write!(formatter, "peer announced receiver ID zero"),
            Self::InvalidKey(error) => write!(formatter, "rejected public key: {error}"),
            Self::AuthenticationFailed => write!(formatter, "payload did not authenticate"),
            Self::UnknownPeer(identity) => write!(formatter, "unknown peer {identity}"),
            Self::DifferentHandshake => write!(formatter, "message from a different handshake"),
            Self::TooManyServerHellos => {
                write!(formatter, "too many distinct ServerHello messages")
            }
            Self::RepeatedCookie => write!(formatter, "cookie is already in use"),
            Self::TooManyCookies => write!(formatter, "too many distinct cookies"),
            Self::Finished => write!(formatter, "handshake already finished"),
        }
    }
}

impl Error for IgnoreReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Malformed(error) => Some(error),
            Self::InvalidPayload(error) => Some(error),
            Self::InvalidKey(error) => Some(error),
            _ => None,
        }
    }
}

impl From<WireError> for IgnoreReason {
    fn from(error: WireError) -> Self {
        Self::Malformed(error)
    }
}

impl From<InvalidLength> for IgnoreReason {
    fn from(error: InvalidLength) -> Self {
        Self::InvalidPayload(error)
    }
}

impl From<KemError> for IgnoreReason {
    fn from(error: KemError) -> Self {
        Self::InvalidKey(error)
    }
}

/// The two traffic halves a completed handshake produces.
pub struct EstablishedSession {
    /// Protects outgoing traffic.
    pub sender: TrafficSender,
    /// Opens incoming traffic.
    pub receiver: TrafficReceiver,
    /// The authenticated identity of the other side.
    pub peer: IdentityId,
}

/// Draws a random receiver ID, never the reserved value zero.
fn random_receiver_id() -> Result<u32, getrandom::Error> {
    loop {
        let mut bytes = [0_u8; 4];

        getrandom::fill(&mut bytes)?;

        let id = u32::from_be_bytes(bytes);

        if id != UNASSIGNED_RECEIVER_ID {
            return Ok(id);
        }
    }
}

/// Rejects a handshake header that is not addressed to `local_receiver_id`
/// or does not carry the fixed handshake counter.
fn check_handshake_header(header: &Header, local_receiver_id: u32) -> Result<(), IgnoreReason> {
    if header.receiver_id() != local_receiver_id {
        return Err(IgnoreReason::WrongReceiver);
    }

    if header.counter() != HANDSHAKE_COUNTER {
        return Err(IgnoreReason::UnexpectedCounter);
    }

    Ok(())
}

/// Builds an unencrypted handshake datagram.
fn plain_handshake_datagram(
    message_type: MessageType,
    receiver_id: u32,
    payload: &[u8],
) -> Vec<u8> {
    Header::new(message_type, receiver_id, HANDSHAKE_COUNTER, payload.len())
        .expect("handshake payloads are far below the datagram limit")
        .to_datagram(payload)
}

/// Encrypts a handshake body and returns the complete datagram.
///
/// The nonce is fixed, so each `key` must protect exactly one plaintext.
/// Callers cache the returned bytes and resend them instead of sealing again.
fn seal_handshake_datagram(
    message_type: MessageType,
    receiver_id: u32,
    key: &HandshakeKey,
    plaintext: &[u8],
) -> Vec<u8> {
    let header = Header::new(
        message_type,
        receiver_id,
        HANDSHAKE_COUNTER,
        plaintext.len() + AUTHENTICATION_TAG_LENGTH,
    )
    .expect("handshake payloads are far below the datagram limit");
    let ciphertext = encrypt_packet(
        key.as_bytes(),
        HANDSHAKE_COUNTER,
        plaintext,
        &header.encode(),
    )
    .expect("ChaCha20-Poly1305 accepts every handshake body");

    header.to_datagram(&ciphertext)
}

/// Authenticates and decrypts a handshake body against its own header.
fn open_handshake_payload(header: &Header, payload: &[u8], key: &HandshakeKey) -> Option<Vec<u8>> {
    decrypt_packet(key.as_bytes(), HANDSHAKE_COUNTER, payload, &header.encode()).ok()
}

#[cfg(test)]
mod tests;
