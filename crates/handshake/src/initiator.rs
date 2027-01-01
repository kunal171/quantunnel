//! The client side of the version 2 handshake.

use std::sync::Arc;

use super::{
    EstablishedSession, IgnoreReason, check_handshake_header, open_handshake_payload,
    plain_handshake_datagram, random_receiver_id, seal_handshake_datagram,
};
use quantunnel_crypto::identity::{PrivateIdentity, PublicIdentity};
use quantunnel_crypto::kem::{MlKemSecretKey, SharedSecret, X25519Secret};
use quantunnel_crypto::schedule::{HandshakeStart, ServerProven};
use quantunnel_crypto::session_keys::SessionRole;
use quantunnel_crypto::traffic::traffic_pair;
use quantunnel_wire::header::{Header, MessageType, UNASSIGNED_RECEIVER_ID, decode_datagram};
use quantunnel_wire::messages::{
    ClientAuthBody, ClientHello, CookieReply, ServerAuthBody, ServerHello,
};

/// Distinct cookies one handshake will adopt.
///
/// CookieReply is not authenticated either. Each one the client adopts makes
/// it send a ClientHello, so the number is bounded; a client that runs out
/// keeps retransmitting with the last cookie and starts over when the attempt
/// times out.
pub const MAX_COOKIES: usize = 4;

/// Distinct ServerHello messages one handshake will answer.
///
/// ServerHello is not authenticated, so a forged or corrupted one can arrive
/// before the real one. Answering a few lets the real server still win;
/// bounding the number bounds the work a forger can cause.
pub const MAX_SERVER_HELLOS: usize = 4;

/// What the caller must do after giving the initiator a datagram.
pub enum InitiatorEvent {
    /// The datagram was dropped; nothing changed.
    Ignored(IgnoreReason),
    /// Send this datagram to the server.
    Send(Vec<u8>),
    /// The server proved its identity and the session is usable.
    Established {
        /// The traffic halves for this session.
        session: EstablishedSession,
        /// A protected Keepalive to send at once.
        ///
        /// The server accepts the client only when it sees a frame under the
        /// traffic keys. Until the client receives any authenticated frame
        /// back, it must keep sending fresh Keepalives from `session.sender`.
        confirmation: Vec<u8>,
    },
}

/// One answered ServerHello, waiting for the matching ServerAuth.
struct Attempt {
    /// The ServerHello payload, kept to recognise a repeat.
    server_hello: Vec<u8>,
    /// Receiver ID the server chose.
    remote_receiver_id: u32,
    /// Key schedule through ClientAuth.
    schedule: ServerProven,
    /// X25519(client static, server ephemeral), computed ahead of ServerAuth.
    client_static_x25519_secret: SharedSecret,
    /// The ClientAuth datagram sent in answer, resent on a repeat.
    client_auth: Vec<u8>,
}

/// The client's handshake state machine.
pub struct Initiator {
    identity: Arc<PrivateIdentity>,
    server: Arc<PublicIdentity>,
    local_receiver_id: u32,
    ephemeral_x25519: X25519Secret,
    ephemeral_mlkem: MlKemSecretKey,
    hello: ClientHello,
    client_hello: Vec<u8>,
    attempts: Vec<Attempt>,
    cookies_adopted: usize,
    finished: bool,
}

impl Initiator {
    /// Generates fresh ephemeral keys and returns the ClientHello to send.
    ///
    /// `server` is the pinned identity the client expects; the handshake only
    /// completes with the holder of the matching private keys.
    pub fn start(
        identity: Arc<PrivateIdentity>,
        server: Arc<PublicIdentity>,
    ) -> Result<(Self, Vec<u8>), getrandom::Error> {
        let local_receiver_id = random_receiver_id()?;
        let ephemeral_x25519 = X25519Secret::generate();
        let ephemeral_mlkem = MlKemSecretKey::generate()?;
        let hello = ClientHello {
            sender_id: local_receiver_id,
            ephemeral_x25519: ephemeral_x25519.public_key(),
            ephemeral_mlkem: ephemeral_mlkem.public_key().to_bytes(),
            cookie: None,
        };
        let client_hello = plain_handshake_datagram(
            MessageType::ClientHello,
            UNASSIGNED_RECEIVER_ID,
            &hello.encode(),
        );

        Ok((
            Self {
                identity,
                server,
                local_receiver_id,
                ephemeral_x25519,
                ephemeral_mlkem,
                hello,
                client_hello: client_hello.clone(),
                attempts: Vec::new(),
                cookies_adopted: 0,
                finished: false,
            },
            client_hello,
        ))
    }

    /// Returns the receiver ID the server must address this client by.
    pub const fn local_receiver_id(&self) -> u32 {
        self.local_receiver_id
    }

    /// Reports whether the handshake completed.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Returns the datagrams to send again when no progress was made.
    ///
    /// This is the ClientHello, with the cookie if the server asked for one,
    /// followed by every ClientAuth sent so far. A finished handshake has
    /// nothing to resend.
    ///
    /// The hello is repeated even after a ServerHello was answered. A server
    /// that still holds the handshake answers the repeat from its cache, and
    /// one that has dropped it, because it restarted or the handshake took
    /// too long, starts over at once instead of leaving the client to send a
    /// ClientAuth nobody is waiting for until the attempt times out.
    pub fn retransmit(&self) -> Vec<Vec<u8>> {
        if self.finished {
            return Vec::new();
        }

        std::iter::once(self.client_hello.clone())
            .chain(
                self.attempts
                    .iter()
                    .map(|attempt| attempt.client_auth.clone()),
            )
            .collect()
    }

    /// Processes one datagram received from the network.
    pub fn handle_datagram(&mut self, datagram: &[u8]) -> InitiatorEvent {
        match self.process(datagram) {
            Ok(event) => event,
            Err(reason) => InitiatorEvent::Ignored(reason),
        }
    }

    fn process(&mut self, datagram: &[u8]) -> Result<InitiatorEvent, IgnoreReason> {
        let (header, payload) = decode_datagram(datagram)?;

        if self.finished {
            return Err(IgnoreReason::Finished);
        }

        match header.message_type() {
            MessageType::ServerHello => self.on_server_hello(&header, payload),
            MessageType::ServerAuth => self.on_server_auth(&header, payload),
            MessageType::CookieReply => self.on_cookie_reply(&header, payload),
            other => Err(IgnoreReason::UnexpectedMessage(other)),
        }
    }

    /// Repeats the ClientHello with the cookie the server asked for.
    ///
    /// The cookie is not part of the handshake transcript, so the ephemeral
    /// keys and everything derived from them stay as they are.
    fn on_cookie_reply(
        &mut self,
        header: &Header,
        payload: &[u8],
    ) -> Result<InitiatorEvent, IgnoreReason> {
        check_handshake_header(header, self.local_receiver_id)?;

        let cookie = CookieReply::decode(payload)?.cookie;

        // The retransmission timer already resends the hello with this
        // cookie; answering every repeat would let one reply trigger many.
        if self.hello.cookie == Some(cookie) {
            return Err(IgnoreReason::RepeatedCookie);
        }

        if self.cookies_adopted >= MAX_COOKIES {
            return Err(IgnoreReason::TooManyCookies);
        }

        self.cookies_adopted += 1;
        self.hello.cookie = Some(cookie);
        self.client_hello = plain_handshake_datagram(
            MessageType::ClientHello,
            UNASSIGNED_RECEIVER_ID,
            &self.hello.encode(),
        );

        Ok(InitiatorEvent::Send(self.client_hello.clone()))
    }

    fn on_server_hello(
        &mut self,
        header: &Header,
        payload: &[u8],
    ) -> Result<InitiatorEvent, IgnoreReason> {
        check_handshake_header(header, self.local_receiver_id)?;

        let server_hello = ServerHello::decode(payload)?;

        if server_hello.sender_id == UNASSIGNED_RECEIVER_ID {
            return Err(IgnoreReason::InvalidSenderId);
        }

        // A repeat gets the same ClientAuth. Sealing a second one would reuse
        // the single-use ClientAuth key with a different ciphertext inside.
        if let Some(attempt) = self
            .attempts
            .iter()
            .find(|attempt| attempt.server_hello == payload)
        {
            return Ok(InitiatorEvent::Send(attempt.client_auth.clone()));
        }

        if self.attempts.len() >= MAX_SERVER_HELLOS {
            return Err(IgnoreReason::TooManyServerHellos);
        }

        // Every step that can fail runs before any state is touched.
        let ephemeral_x25519_secret = self
            .ephemeral_x25519
            .diffie_hellman(&server_hello.ephemeral_x25519)?;
        let server_static_x25519_secret = self
            .ephemeral_x25519
            .diffie_hellman(self.server.x25519_public_key())?;
        let client_static_x25519_secret = self
            .identity
            .diffie_hellman(&server_hello.ephemeral_x25519)?;

        let ephemeral_mlkem_secret = self
            .ephemeral_mlkem
            .decapsulate(&server_hello.ephemeral_ciphertext);
        let (server_static_ciphertext, server_static_mlkem_secret) = self.server.encapsulate();

        let agreed = HandshakeStart::new()
            .client_hello(
                self.hello.sender_id,
                &self.hello.ephemeral_x25519,
                &self.hello.ephemeral_mlkem,
            )
            .server_hello(
                server_hello.sender_id,
                &server_hello.ephemeral_x25519,
                &server_hello.ephemeral_ciphertext,
                &ephemeral_x25519_secret,
                &ephemeral_mlkem_secret,
            );

        let client_identity = self.identity.public().id();
        let body = ClientAuthBody {
            client_identity,
            server_static_ciphertext,
        };
        let client_auth = seal_handshake_datagram(
            MessageType::ClientAuth,
            server_hello.sender_id,
            &agreed.client_auth_key(),
            &body.encode(),
        );
        let schedule = agreed.client_auth(
            &client_identity,
            &self.server.id(),
            &server_static_ciphertext,
            &server_static_x25519_secret,
            &server_static_mlkem_secret,
        );

        self.attempts.push(Attempt {
            server_hello: payload.to_vec(),
            remote_receiver_id: server_hello.sender_id,
            schedule,
            client_static_x25519_secret,
            client_auth: client_auth.clone(),
        });

        Ok(InitiatorEvent::Send(client_auth))
    }

    fn on_server_auth(
        &mut self,
        header: &Header,
        payload: &[u8],
    ) -> Result<InitiatorEvent, IgnoreReason> {
        check_handshake_header(header, self.local_receiver_id)?;

        if self.attempts.is_empty() {
            return Err(IgnoreReason::UnexpectedMessage(MessageType::ServerAuth));
        }

        // Only the real server can derive an attempt's ServerAuth key, so the
        // attempt whose key opens this payload is the authenticated one.
        let opened = self
            .attempts
            .iter()
            .enumerate()
            .find_map(|(index, attempt)| {
                open_handshake_payload(header, payload, &attempt.schedule.server_auth_key())
                    .map(|plaintext| (index, plaintext))
            });
        let (index, plaintext) = opened.ok_or(IgnoreReason::AuthenticationFailed)?;
        let body = ServerAuthBody::decode(&plaintext)?;

        let attempt = self.attempts.swap_remove(index);
        let client_static_mlkem_secret = self.identity.decapsulate(&body.client_static_ciphertext);
        let keys = attempt.schedule.server_auth(
            &body.client_static_ciphertext,
            &attempt.client_static_x25519_secret,
            &client_static_mlkem_secret,
        );
        let (mut sender, receiver) = traffic_pair(
            SessionRole::Client,
            &keys,
            self.local_receiver_id,
            attempt.remote_receiver_id,
        );
        let confirmation = sender
            .seal(MessageType::Keepalive, &[])
            .expect("a new session can always seal an empty keepalive");

        self.attempts.clear();
        self.finished = true;

        Ok(InitiatorEvent::Established {
            session: EstablishedSession {
                sender,
                receiver,
                peer: self.server.id(),
            },
            confirmation,
        })
    }
}
