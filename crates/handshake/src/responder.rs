//! The server side of the version 2 handshake.

use std::{error::Error, fmt, sync::Arc};

use super::{
    EstablishedSession, IgnoreReason, check_handshake_header, open_handshake_payload,
    plain_handshake_datagram, random_receiver_id, seal_handshake_datagram,
};
use quantunnel_crypto::identity::{IdentityId, PrivateIdentity, PublicIdentity};
use quantunnel_crypto::kem::{MlKemPublicKey, X25519Secret};
use quantunnel_crypto::schedule::{EphemeralKeysAgreed, HandshakeStart};
use quantunnel_crypto::session_keys::SessionRole;
use quantunnel_crypto::traffic::traffic_pair;
use quantunnel_wire::header::{Header, MessageType, UNASSIGNED_RECEIVER_ID, decode_datagram};
use quantunnel_wire::messages::{
    CLIENT_HELLO_LENGTH, CLIENT_HELLO_WITH_COOKIE_LENGTH, ClientAuthBody, ClientHello,
    ServerAuthBody, ServerHello,
};

/// Returns the part of a ClientHello payload that identifies a handshake:
/// everything except the optional cookie.
///
/// A client that is asked for a cookie repeats the same hello with the cookie
/// appended. Both copies belong to one handshake and lead to the same keys.
fn hello_without_cookie(payload: &[u8]) -> Option<&[u8]> {
    matches!(
        payload.len(),
        CLIENT_HELLO_LENGTH | CLIENT_HELLO_WITH_COOKIE_LENGTH
    )
    .then(|| &payload[..CLIENT_HELLO_LENGTH])
}

/// Why a datagram did not start a handshake.
#[derive(Debug)]
pub enum AcceptError {
    /// The datagram is not an acceptable ClientHello.
    Ignored(IgnoreReason),
    /// The operating system could not supply randomness.
    Random(getrandom::Error),
}

impl fmt::Display for AcceptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ignored(reason) => write!(formatter, "ClientHello ignored: {reason}"),
            Self::Random(error) => write!(formatter, "could not gather randomness: {error}"),
        }
    }
}

impl Error for AcceptError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ignored(reason) => Some(reason),
            Self::Random(error) => Some(error),
        }
    }
}

impl From<IgnoreReason> for AcceptError {
    fn from(reason: IgnoreReason) -> Self {
        Self::Ignored(reason)
    }
}

impl From<getrandom::Error> for AcceptError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

/// What the caller must do after giving the responder a datagram.
pub enum ResponderEvent {
    /// The datagram was dropped; nothing changed.
    Ignored(IgnoreReason),
    /// Send this datagram to the client.
    Send(Vec<u8>),
    /// A frame under the traffic keys authenticated: the client is who it
    /// claimed to be and the session is usable.
    Established {
        /// The traffic halves for this session.
        session: EstablishedSession,
        /// Type of the frame that confirmed the client.
        message_type: MessageType,
        /// Decrypted contents of that frame, to be handled like any other.
        plaintext: Vec<u8>,
    },
}

enum State {
    /// ServerHello was sent; the client has not identified itself.
    AwaitClientAuth {
        ephemeral_x25519: X25519Secret,
        schedule: EphemeralKeysAgreed,
    },
    /// ServerAuth was sent; the client has not yet proven it holds its keys.
    AwaitConfirmation {
        /// The ClientAuth payload, kept to recognise a repeat.
        client_auth: Vec<u8>,
        /// The ServerAuth datagram sent in answer, resent on a repeat.
        server_auth: Vec<u8>,
        session: EstablishedSession,
    },
    /// The session was handed to the caller.
    Finished,
}

/// The server's state machine for one client handshake.
pub struct Responder {
    identity: Arc<PrivateIdentity>,
    local_receiver_id: u32,
    remote_receiver_id: u32,
    /// The ClientHello payload without its cookie, kept to recognise a repeat.
    client_hello: Vec<u8>,
    /// The ServerHello datagram sent in answer, resent on a repeat.
    server_hello: Vec<u8>,
    client_ephemeral_x25519: [u8; 32],
    state: State,
}

impl Responder {
    /// Starts a handshake from a ClientHello and returns the ServerHello to send.
    pub fn accept(
        identity: Arc<PrivateIdentity>,
        datagram: &[u8],
    ) -> Result<(Self, Vec<u8>), AcceptError> {
        let (header, payload) = decode_datagram(datagram).map_err(IgnoreReason::from)?;

        if header.message_type() != MessageType::ClientHello {
            return Err(IgnoreReason::UnexpectedMessage(header.message_type()).into());
        }

        check_handshake_header(&header, UNASSIGNED_RECEIVER_ID)?;

        let client_hello = ClientHello::decode(payload).map_err(IgnoreReason::from)?;

        if client_hello.sender_id == UNASSIGNED_RECEIVER_ID {
            return Err(IgnoreReason::InvalidSenderId.into());
        }

        let client_ephemeral_mlkem = MlKemPublicKey::from_bytes(&client_hello.ephemeral_mlkem)
            .map_err(IgnoreReason::from)?;
        let ephemeral_x25519 = X25519Secret::generate();
        let ephemeral_x25519_secret = ephemeral_x25519
            .diffie_hellman(&client_hello.ephemeral_x25519)
            .map_err(IgnoreReason::from)?;
        let local_receiver_id = random_receiver_id()?;
        let (ephemeral_ciphertext, ephemeral_mlkem_secret) = client_ephemeral_mlkem.encapsulate();

        let server_hello = ServerHello {
            sender_id: local_receiver_id,
            ephemeral_x25519: ephemeral_x25519.public_key(),
            ephemeral_ciphertext,
        };
        let schedule = HandshakeStart::new()
            .client_hello(
                client_hello.sender_id,
                &client_hello.ephemeral_x25519,
                &client_hello.ephemeral_mlkem,
            )
            .server_hello(
                server_hello.sender_id,
                &server_hello.ephemeral_x25519,
                &server_hello.ephemeral_ciphertext,
                &ephemeral_x25519_secret,
                &ephemeral_mlkem_secret,
            );
        let server_hello = plain_handshake_datagram(
            MessageType::ServerHello,
            client_hello.sender_id,
            &server_hello.encode(),
        );

        Ok((
            Self {
                identity,
                local_receiver_id,
                remote_receiver_id: client_hello.sender_id,
                client_hello: payload[..CLIENT_HELLO_LENGTH].to_vec(),
                server_hello: server_hello.clone(),
                client_ephemeral_x25519: client_hello.ephemeral_x25519,
                state: State::AwaitClientAuth {
                    ephemeral_x25519,
                    schedule,
                },
            },
            server_hello,
        ))
    }

    /// Returns the receiver ID the client must address this handshake by.
    pub const fn local_receiver_id(&self) -> u32 {
        self.local_receiver_id
    }

    /// Reports whether the session was handed to the caller.
    pub const fn is_finished(&self) -> bool {
        matches!(self.state, State::Finished)
    }

    /// Reports whether `datagram` is the ClientHello that started this handshake.
    ///
    /// A server uses this to route a repeated ClientHello to the handshake it
    /// already has instead of starting another. A copy that differs only in
    /// its cookie is the same hello.
    pub fn started_by(&self, datagram: &[u8]) -> bool {
        decode_datagram(datagram).is_ok_and(|(header, payload)| {
            header.message_type() == MessageType::ClientHello
                && hello_without_cookie(payload) == Some(self.client_hello.as_slice())
        })
    }

    /// Processes one datagram received from the network.
    ///
    /// `find_peer` maps the identity ID a client claims to that peer's pinned
    /// public keys, or `None` when no such peer is configured.
    pub fn handle_datagram<'peer>(
        &mut self,
        datagram: &[u8],
        find_peer: impl FnOnce(&IdentityId) -> Option<&'peer PublicIdentity>,
    ) -> ResponderEvent {
        match self.process(datagram, find_peer) {
            Ok(event) => event,
            Err(reason) => ResponderEvent::Ignored(reason),
        }
    }

    fn process<'peer>(
        &mut self,
        datagram: &[u8],
        find_peer: impl FnOnce(&IdentityId) -> Option<&'peer PublicIdentity>,
    ) -> Result<ResponderEvent, IgnoreReason> {
        let (header, payload) = decode_datagram(datagram)?;

        if self.is_finished() {
            return Err(IgnoreReason::Finished);
        }

        match header.message_type() {
            MessageType::ClientHello => self.on_client_hello(&header, payload),
            MessageType::ClientAuth => self.on_client_auth(&header, payload, find_peer),
            message_type if message_type.is_traffic() => self.on_traffic(&header, payload),
            other => Err(IgnoreReason::UnexpectedMessage(other)),
        }
    }

    fn on_client_hello(
        &self,
        header: &Header,
        payload: &[u8],
    ) -> Result<ResponderEvent, IgnoreReason> {
        check_handshake_header(header, UNASSIGNED_RECEIVER_ID)?;

        if hello_without_cookie(payload) != Some(self.client_hello.as_slice()) {
            return Err(IgnoreReason::DifferentHandshake);
        }

        Ok(ResponderEvent::Send(self.server_hello.clone()))
    }

    fn on_client_auth<'peer>(
        &mut self,
        header: &Header,
        payload: &[u8],
        find_peer: impl FnOnce(&IdentityId) -> Option<&'peer PublicIdentity>,
    ) -> Result<ResponderEvent, IgnoreReason> {
        check_handshake_header(header, self.local_receiver_id)?;

        let (ephemeral_x25519, schedule) = match &self.state {
            State::AwaitClientAuth {
                ephemeral_x25519,
                schedule,
            } => (ephemeral_x25519, schedule),
            // A repeat gets the same ServerAuth. Sealing a second one would
            // reuse the single-use ServerAuth key.
            State::AwaitConfirmation {
                client_auth,
                server_auth,
                ..
            } => {
                return if payload == client_auth.as_slice() {
                    Ok(ResponderEvent::Send(server_auth.clone()))
                } else {
                    Err(IgnoreReason::DifferentHandshake)
                };
            }
            State::Finished => return Err(IgnoreReason::Finished),
        };

        let plaintext = open_handshake_payload(header, payload, &schedule.client_auth_key())
            .ok_or(IgnoreReason::AuthenticationFailed)?;
        let body = ClientAuthBody::decode(&plaintext)?;
        let peer = find_peer(&body.client_identity)
            .ok_or(IgnoreReason::UnknownPeer(body.client_identity))?;

        // The claimed ID selects the keys; the keys, not the claim, are what
        // the rest of the handshake binds to.
        let client_identity = peer.id();

        if client_identity != body.client_identity {
            return Err(IgnoreReason::UnknownPeer(body.client_identity));
        }

        // Every step that can fail runs before the state is replaced.
        let server_static_x25519_secret = self
            .identity
            .diffie_hellman(&self.client_ephemeral_x25519)?;
        let client_static_x25519_secret =
            ephemeral_x25519.diffie_hellman(peer.x25519_public_key())?;

        let State::AwaitClientAuth { schedule, .. } =
            std::mem::replace(&mut self.state, State::Finished)
        else {
            unreachable!("the state was matched as AwaitClientAuth above");
        };

        let server_static_mlkem_secret = self.identity.decapsulate(&body.server_static_ciphertext);
        let proven = schedule.client_auth(
            &client_identity,
            &self.identity.public().id(),
            &body.server_static_ciphertext,
            &server_static_x25519_secret,
            &server_static_mlkem_secret,
        );

        let (client_static_ciphertext, client_static_mlkem_secret) = peer.encapsulate();
        let server_auth = seal_handshake_datagram(
            MessageType::ServerAuth,
            self.remote_receiver_id,
            &proven.server_auth_key(),
            &ServerAuthBody {
                client_static_ciphertext,
            }
            .encode(),
        );
        let keys = proven.server_auth(
            &client_static_ciphertext,
            &client_static_x25519_secret,
            &client_static_mlkem_secret,
        );
        let (sender, receiver) = traffic_pair(
            SessionRole::Server,
            &keys,
            self.local_receiver_id,
            self.remote_receiver_id,
        );

        self.state = State::AwaitConfirmation {
            client_auth: payload.to_vec(),
            server_auth: server_auth.clone(),
            session: EstablishedSession {
                sender,
                receiver,
                peer: client_identity,
            },
        };

        Ok(ResponderEvent::Send(server_auth))
    }

    fn on_traffic(
        &mut self,
        header: &Header,
        payload: &[u8],
    ) -> Result<ResponderEvent, IgnoreReason> {
        let State::AwaitConfirmation { session, .. } = &mut self.state else {
            return Err(IgnoreReason::UnexpectedMessage(header.message_type()));
        };

        if header.receiver_id() != self.local_receiver_id {
            return Err(IgnoreReason::WrongReceiver);
        }

        // Only the client named in ClientAuth can derive the traffic keys, so
        // a frame that opens proves it holds that identity's private keys.
        let plaintext = session
            .receiver
            .open(header, payload)
            .map_err(|_| IgnoreReason::AuthenticationFailed)?;

        let State::AwaitConfirmation { session, .. } =
            std::mem::replace(&mut self.state, State::Finished)
        else {
            unreachable!("the state was matched as AwaitConfirmation above");
        };

        Ok(ResponderEvent::Established {
            session,
            message_type: header.message_type(),
            plaintext,
        })
    }
}
