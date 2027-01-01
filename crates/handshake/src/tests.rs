//! End-to-end tests that drive an [`Initiator`] against a [`Responder`].

use std::sync::Arc;

use super::cookie::cookie_reply;
use super::initiator::{MAX_COOKIES, MAX_SERVER_HELLOS};
use super::{
    AcceptError, EstablishedSession, IgnoreReason, Initiator, InitiatorEvent, Responder,
    ResponderEvent, plain_handshake_datagram,
};
use quantunnel_crypto::identity::{PrivateIdentity, PublicIdentity};
use quantunnel_crypto::kem::{KemError, X25519Secret};
use quantunnel_wire::header::{HEADER_SIZE, MessageType, decode_datagram};
use quantunnel_wire::messages::{
    CLIENT_AUTH_SEALED_LENGTH, CLIENT_HELLO_LENGTH, CLIENT_HELLO_WITH_COOKIE_LENGTH, COOKIE_LENGTH,
    SERVER_AUTH_SEALED_LENGTH, SERVER_HELLO_LENGTH, ServerHello,
};

struct Peers {
    client: Arc<PrivateIdentity>,
    server: Arc<PrivateIdentity>,
    client_public: PublicIdentity,
    server_public: Arc<PublicIdentity>,
}

impl Peers {
    fn generate() -> Self {
        let client = PrivateIdentity::generate().expect("client identity");
        let server = PrivateIdentity::generate().expect("server identity");

        Self {
            client_public: client.public().clone(),
            server_public: Arc::new(server.public().clone()),
            client: Arc::new(client),
            server: Arc::new(server),
        }
    }

    fn start(&self) -> (Initiator, Vec<u8>) {
        Initiator::start(Arc::clone(&self.client), Arc::clone(&self.server_public))
            .expect("initiator should start")
    }

    fn accept(&self, client_hello: &[u8]) -> (Responder, Vec<u8>) {
        Responder::accept(Arc::clone(&self.server), client_hello)
            .expect("responder should accept the ClientHello")
    }

    /// Looks a claimed identity up the way a one-peer server would.
    fn respond(&self, responder: &mut Responder, datagram: &[u8]) -> ResponderEvent {
        let known = &self.client_public;

        responder.handle_datagram(datagram, |claimed| {
            (*claimed == known.id()).then_some(known)
        })
    }
}

fn client_sends(event: InitiatorEvent) -> Vec<u8> {
    match event {
        InitiatorEvent::Send(datagram) => datagram,
        InitiatorEvent::Ignored(reason) => panic!("initiator ignored the datagram: {reason}"),
        InitiatorEvent::Established { .. } => panic!("initiator established unexpectedly"),
    }
}

fn client_ignores(event: InitiatorEvent) -> IgnoreReason {
    match event {
        InitiatorEvent::Ignored(reason) => reason,
        InitiatorEvent::Send(_) => panic!("initiator answered a datagram it should ignore"),
        InitiatorEvent::Established { .. } => panic!("initiator established unexpectedly"),
    }
}

fn client_establishes(event: InitiatorEvent) -> (EstablishedSession, Vec<u8>) {
    match event {
        InitiatorEvent::Established {
            session,
            confirmation,
        } => (session, confirmation),
        InitiatorEvent::Ignored(reason) => panic!("initiator ignored ServerAuth: {reason}"),
        InitiatorEvent::Send(_) => panic!("initiator sent instead of establishing"),
    }
}

fn server_sends(event: ResponderEvent) -> Vec<u8> {
    match event {
        ResponderEvent::Send(datagram) => datagram,
        ResponderEvent::Ignored(reason) => panic!("responder ignored the datagram: {reason}"),
        ResponderEvent::Established { .. } => panic!("responder established unexpectedly"),
    }
}

fn server_ignores(event: ResponderEvent) -> IgnoreReason {
    match event {
        ResponderEvent::Ignored(reason) => reason,
        ResponderEvent::Send(_) => panic!("responder answered a datagram it should ignore"),
        ResponderEvent::Established { .. } => panic!("responder established unexpectedly"),
    }
}

fn server_establishes(event: ResponderEvent) -> (EstablishedSession, MessageType, Vec<u8>) {
    match event {
        ResponderEvent::Established {
            session,
            message_type,
            plaintext,
        } => (session, message_type, plaintext),
        ResponderEvent::Ignored(reason) => panic!("responder ignored the confirmation: {reason}"),
        ResponderEvent::Send(_) => panic!("responder sent instead of establishing"),
    }
}

fn accept_error(server: &Arc<PrivateIdentity>, datagram: &[u8]) -> IgnoreReason {
    match Responder::accept(Arc::clone(server), datagram) {
        Err(AcceptError::Ignored(reason)) => reason,
        Err(AcceptError::Random(error)) => panic!("randomness failed: {error}"),
        Ok(_) => panic!("responder accepted a datagram it should ignore"),
    }
}

/// Every datagram of one completed handshake, plus both sessions.
struct Completed {
    client_hello: Vec<u8>,
    server_hello: Vec<u8>,
    client_auth: Vec<u8>,
    server_auth: Vec<u8>,
    confirmation: Vec<u8>,
    client: EstablishedSession,
    server: EstablishedSession,
}

fn complete(peers: &Peers) -> Completed {
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (server, message_type, plaintext) =
        server_establishes(peers.respond(&mut responder, &confirmation));

    assert_eq!(message_type, MessageType::Keepalive);
    assert!(plaintext.is_empty());
    assert!(initiator.is_finished());
    assert!(responder.is_finished());

    Completed {
        client_hello,
        server_hello,
        client_auth,
        server_auth,
        confirmation,
        client,
        server,
    }
}

fn assert_sessions_interoperate(client: &mut EstablishedSession, server: &mut EstablishedSession) {
    let up = client
        .sender
        .seal(MessageType::Data, b"client to server")
        .unwrap();
    let (header, payload) = decode_datagram(&up).unwrap();

    assert_eq!(
        server.receiver.open(&header, payload).unwrap(),
        b"client to server"
    );

    let down = server
        .sender
        .seal(MessageType::Data, b"server to client")
        .unwrap();
    let (header, payload) = decode_datagram(&down).unwrap();

    assert_eq!(
        client.receiver.open(&header, payload).unwrap(),
        b"server to client"
    );
}

/// Returns copies of `datagram` with one bit flipped at spread-out positions.
fn tampered_copies(datagram: &[u8]) -> Vec<Vec<u8>> {
    let last = datagram.len() - 1;

    [
        1,
        2,
        6,
        14,
        HEADER_SIZE,
        HEADER_SIZE + 4,
        datagram.len() / 2,
        last,
    ]
    .into_iter()
    .map(|index| {
        let mut copy = datagram.to_vec();
        copy[index] ^= 0x01;
        copy
    })
    .collect()
}

#[test]
fn handshake_completes_and_both_sessions_interoperate() {
    let peers = Peers::generate();
    let mut completed = complete(&peers);

    assert_eq!(completed.client.peer, peers.server_public.id());
    assert_eq!(completed.server.peer, peers.client_public.id());
    assert_sessions_interoperate(&mut completed.client, &mut completed.server);
}

#[test]
fn messages_have_the_designed_sizes_and_addresses() {
    let peers = Peers::generate();
    let (initiator, client_hello) = peers.start();
    let (responder, _) = peers.accept(&client_hello);
    let completed = complete(&peers);

    assert_eq!(
        completed.client_hello.len(),
        HEADER_SIZE + CLIENT_HELLO_LENGTH
    );
    assert_eq!(
        completed.server_hello.len(),
        HEADER_SIZE + SERVER_HELLO_LENGTH
    );
    assert_eq!(
        completed.client_auth.len(),
        HEADER_SIZE + CLIENT_AUTH_SEALED_LENGTH
    );
    assert_eq!(
        completed.server_auth.len(),
        HEADER_SIZE + SERVER_AUTH_SEALED_LENGTH
    );
    assert_eq!(completed.confirmation.len(), HEADER_SIZE + 16);

    let (hello_header, _) = decode_datagram(&client_hello).unwrap();

    assert_eq!(hello_header.receiver_id(), 0);
    assert_ne!(initiator.local_receiver_id(), 0);
    assert_ne!(responder.local_receiver_id(), 0);

    for handshake_message in [
        &completed.client_hello,
        &completed.server_hello,
        &completed.client_auth,
        &completed.server_auth,
    ] {
        assert_eq!(decode_datagram(handshake_message).unwrap().0.counter(), 0);
    }

    assert_eq!(
        decode_datagram(&completed.confirmation)
            .unwrap()
            .0
            .counter(),
        1
    );
}

#[test]
fn two_handshakes_between_the_same_peers_share_nothing() {
    let peers = Peers::generate();
    let first = complete(&peers);
    let second = complete(&peers);

    assert_ne!(first.client_hello, second.client_hello);
    assert_ne!(first.server_hello, second.server_hello);
    assert_ne!(first.client_auth, second.client_auth);
    assert_ne!(first.server_auth, second.server_auth);
}

#[test]
fn client_rejects_a_server_that_is_not_the_pinned_one() {
    let peers = Peers::generate();
    let impostor = Arc::new(PrivateIdentity::generate().unwrap());
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) =
        Responder::accept(Arc::clone(&impostor), &client_hello).unwrap();
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    assert_eq!(
        client_ignores(initiator.handle_datagram(&server_auth)),
        IgnoreReason::AuthenticationFailed
    );
    assert!(!initiator.is_finished());
}

#[test]
fn server_ignores_a_client_it_has_no_peer_for_and_keeps_waiting() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    assert_eq!(
        server_ignores(responder.handle_datagram(&client_auth, |_| None)),
        IgnoreReason::UnknownPeer(peers.client_public.id())
    );

    // The refusal changed nothing: the same message still works once known.
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    client_establishes(initiator.handle_datagram(&server_auth));
}

#[test]
fn server_refuses_a_lookup_that_returns_some_other_peer() {
    let peers = Peers::generate();
    let other = PrivateIdentity::generate().unwrap();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    assert_eq!(
        server_ignores(responder.handle_datagram(&client_auth, |_| Some(other.public()))),
        IgnoreReason::UnknownPeer(peers.client_public.id())
    );
}

#[test]
fn a_client_without_the_claimed_private_keys_is_never_confirmed() {
    let peers = Peers::generate();
    // The thief knows the victim's public keys and claims the victim's ID
    // by having the server resolve its own ID to the victim, which is the
    // strongest position a client without the private keys can reach.
    let thief = Arc::new(PrivateIdentity::generate().unwrap());
    let thief_public = thief.public().clone();
    let (mut initiator, client_hello) =
        Initiator::start(Arc::clone(&thief), Arc::clone(&peers.server_public)).unwrap();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    // The server knows the thief only under the thief's own keys.
    let server_auth = server_sends(responder.handle_datagram(&client_auth, |claimed| {
        (*claimed == thief_public.id()).then_some(&thief_public)
    }));
    let (mut thief_session, _) = client_establishes(initiator.handle_datagram(&server_auth));

    // A second server handshake for the real client is waiting for
    // confirmation; traffic from the thief's session cannot confirm it.
    let (mut victim_initiator, victim_hello) = peers.start();
    let (mut victim_responder, victim_server_hello) = peers.accept(&victim_hello);
    let victim_auth = client_sends(victim_initiator.handle_datagram(&victim_server_hello));

    server_sends(peers.respond(&mut victim_responder, &victim_auth));

    let forged = thief_session
        .sender
        .seal(MessageType::Keepalive, &[])
        .unwrap();
    let (forged_header, forged_payload) = decode_datagram(&forged).unwrap();
    let readdressed = quantunnel_wire::header::Header::new(
        forged_header.message_type(),
        victim_responder.local_receiver_id(),
        forged_header.counter(),
        forged_payload.len(),
    )
    .unwrap()
    .to_datagram(forged_payload);

    assert_eq!(
        server_ignores(peers.respond(&mut victim_responder, &forged)),
        IgnoreReason::WrongReceiver
    );
    assert_eq!(
        server_ignores(peers.respond(&mut victim_responder, &readdressed)),
        IgnoreReason::AuthenticationFailed
    );
    assert!(!victim_responder.is_finished());
}

#[test]
fn repeated_messages_get_the_identical_cached_reply() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);

    assert!(responder.started_by(&client_hello));
    assert_eq!(
        server_sends(peers.respond(&mut responder, &client_hello)),
        server_hello
    );

    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    assert_eq!(
        client_sends(initiator.handle_datagram(&server_hello)),
        client_auth
    );

    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    assert_eq!(
        server_sends(peers.respond(&mut responder, &client_auth)),
        server_auth
    );
    // A late ClientHello repeat is still answered while unconfirmed.
    assert_eq!(
        server_sends(peers.respond(&mut responder, &client_hello)),
        server_hello
    );

    let (_, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));

    assert_eq!(
        client_ignores(initiator.handle_datagram(&server_auth)),
        IgnoreReason::Finished
    );

    server_establishes(peers.respond(&mut responder, &confirmation));

    for stale in [&client_hello, &client_auth, &confirmation] {
        assert_eq!(
            server_ignores(peers.respond(&mut responder, stale)),
            IgnoreReason::Finished
        );
    }
}

#[test]
fn retransmit_follows_the_handshake() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();

    assert_eq!(initiator.retransmit(), vec![client_hello.clone()]);

    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    // The hello is still repeated: a server that dropped the handshake
    // would otherwise never hear of it again.
    assert_eq!(
        initiator.retransmit(),
        vec![client_hello.clone(), client_auth.clone()]
    );

    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    client_establishes(initiator.handle_datagram(&server_auth));

    assert!(initiator.retransmit().is_empty());
}

#[test]
fn tampered_client_hello_cannot_complete_and_the_original_still_can() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();

    for tampered in tampered_copies(&client_hello) {
        // Some flips are rejected outright; the rest start a handshake the
        // real client can never continue.
        if let Ok((mut stray, stray_hello)) =
            Responder::accept(Arc::clone(&peers.server), &tampered)
        {
            assert!(!stray.started_by(&client_hello));

            match initiator.handle_datagram(&stray_hello) {
                InitiatorEvent::Send(client_auth) => {
                    assert!(matches!(
                        peers.respond(&mut stray, &client_auth),
                        ResponderEvent::Ignored(_)
                    ));
                }
                InitiatorEvent::Ignored(_) => {}
                InitiatorEvent::Established { .. } => panic!("established from a tampered hello"),
            }
        }
    }

    // The initiator may have spent its ServerHello allowance on the strays,
    // exactly as it would under attack, so finish with a fresh one.
    let (mut initiator, client_hello) = if initiator.retransmit().len() >= MAX_SERVER_HELLOS {
        peers.start()
    } else {
        (initiator, client_hello)
    };
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    client_establishes(initiator.handle_datagram(&server_auth));
}

#[test]
fn tampered_server_hello_cannot_complete_and_the_original_still_can() {
    let peers = Peers::generate();
    for tampered_index in 0..8 {
        let (mut initiator, client_hello) = peers.start();
        let (mut responder, server_hello) = peers.accept(&client_hello);
        let tampered = &tampered_copies(&server_hello)[tampered_index];

        match initiator.handle_datagram(tampered) {
            InitiatorEvent::Send(client_auth) => {
                assert!(matches!(
                    peers.respond(&mut responder, &client_auth),
                    ResponderEvent::Ignored(_)
                ));
            }
            InitiatorEvent::Ignored(_) => {}
            InitiatorEvent::Established { .. } => panic!("established from a tampered hello"),
        }

        let client_auth = client_sends(initiator.handle_datagram(&server_hello));
        let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
        let (mut client, confirmation) =
            client_establishes(initiator.handle_datagram(&server_auth));
        let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

        assert_sessions_interoperate(&mut client, &mut server);
    }
}

#[test]
fn tampered_client_auth_is_ignored_and_the_original_still_completes() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    for tampered in tampered_copies(&client_auth) {
        assert!(matches!(
            peers.respond(&mut responder, &tampered),
            ResponderEvent::Ignored(_)
        ));
    }

    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (mut client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

    assert_sessions_interoperate(&mut client, &mut server);
}

#[test]
fn tampered_server_auth_is_ignored_and_the_original_still_completes() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    for tampered in tampered_copies(&server_auth) {
        assert!(matches!(
            initiator.handle_datagram(&tampered),
            InitiatorEvent::Ignored(_)
        ));
    }

    let (mut client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

    assert_sessions_interoperate(&mut client, &mut server);
}

#[test]
fn tampered_confirmation_is_ignored_and_the_original_still_confirms() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (_, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));

    for tampered in tampered_copies(&confirmation) {
        assert!(matches!(
            peers.respond(&mut responder, &tampered),
            ResponderEvent::Ignored(_)
        ));
    }

    assert!(!responder.is_finished());
    server_establishes(peers.respond(&mut responder, &confirmation));
}

#[test]
fn the_first_frame_may_be_data_and_later_keepalives_use_fresh_counters() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (mut client, _lost_confirmation) =
        client_establishes(initiator.handle_datagram(&server_auth));

    // The first confirmation is lost; a later data frame confirms instead.
    let data = client
        .sender
        .seal(MessageType::Data, b"inner packet")
        .unwrap();

    assert_eq!(decode_datagram(&data).unwrap().0.counter(), 2);

    let (_, message_type, plaintext) = server_establishes(peers.respond(&mut responder, &data));

    assert_eq!(message_type, MessageType::Data);
    assert_eq!(plaintext, b"inner packet");
}

#[test]
fn messages_recorded_from_one_handshake_are_ignored_by_another() {
    let peers = Peers::generate();
    let recorded = complete(&peers);
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);

    assert!(matches!(
        initiator.handle_datagram(&recorded.server_hello),
        InitiatorEvent::Ignored(IgnoreReason::WrongReceiver)
    ));
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &recorded.client_hello)),
        IgnoreReason::DifferentHandshake
    );
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &recorded.client_auth)),
        IgnoreReason::WrongReceiver
    );

    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    assert!(matches!(
        initiator.handle_datagram(&recorded.server_auth),
        InitiatorEvent::Ignored(IgnoreReason::WrongReceiver)
    ));

    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));

    assert_eq!(
        server_ignores(peers.respond(&mut responder, &recorded.confirmation)),
        IgnoreReason::WrongReceiver
    );

    // A replayed ClientHello starts a handshake nobody can finish: the old
    // ClientAuth does not open under the new ephemeral keys.
    let (mut replayed, _) = peers.accept(&recorded.client_hello);
    let readdressed = {
        let (header, payload) = decode_datagram(&recorded.client_auth).unwrap();

        quantunnel_wire::header::Header::new(
            header.message_type(),
            replayed.local_receiver_id(),
            0,
            payload.len(),
        )
        .unwrap()
        .to_datagram(payload)
    };

    assert_eq!(
        server_ignores(peers.respond(&mut replayed, &readdressed)),
        IgnoreReason::AuthenticationFailed
    );

    let (_, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));

    server_establishes(peers.respond(&mut responder, &confirmation));
}

#[test]
fn messages_are_ignored_in_states_that_do_not_expect_them() {
    let peers = Peers::generate();
    let recorded = complete(&peers);
    let (mut initiator, client_hello) = peers.start();

    // Wrong direction, and ServerAuth before any ServerHello.
    assert_eq!(
        client_ignores(initiator.handle_datagram(&client_hello)),
        IgnoreReason::UnexpectedMessage(MessageType::ClientHello)
    );

    let early_server_auth = {
        let (_, payload) = decode_datagram(&recorded.server_auth).unwrap();

        quantunnel_wire::header::Header::new(
            MessageType::ServerAuth,
            initiator.local_receiver_id(),
            0,
            payload.len(),
        )
        .unwrap()
        .to_datagram(payload)
    };

    assert_eq!(
        client_ignores(initiator.handle_datagram(&early_server_auth)),
        IgnoreReason::UnexpectedMessage(MessageType::ServerAuth)
    );
    assert!(matches!(
        initiator.handle_datagram(&[2, 1, 0]),
        InitiatorEvent::Ignored(IgnoreReason::Malformed(_))
    ));

    let (mut responder, server_hello) = peers.accept(&client_hello);

    // Traffic before ClientAuth, and a server message sent to the server.
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &recorded.confirmation)),
        IgnoreReason::UnexpectedMessage(MessageType::Keepalive)
    );
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &server_hello)),
        IgnoreReason::UnexpectedMessage(MessageType::ServerHello)
    );
    assert!(matches!(
        peers.respond(&mut responder, &[]),
        ResponderEvent::Ignored(IgnoreReason::Malformed(_))
    ));
    assert_eq!(
        accept_error(&peers.server, &server_hello),
        IgnoreReason::UnexpectedMessage(MessageType::ServerHello)
    );
}

#[test]
fn handshake_messages_with_a_nonzero_counter_are_ignored() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (_, server_hello) = peers.accept(&client_hello);
    let with_counter = |datagram: &[u8]| {
        let (header, payload) = decode_datagram(datagram).unwrap();

        quantunnel_wire::header::Header::new(
            header.message_type(),
            header.receiver_id(),
            1,
            payload.len(),
        )
        .unwrap()
        .to_datagram(payload)
    };

    assert_eq!(
        accept_error(&peers.server, &with_counter(&client_hello)),
        IgnoreReason::UnexpectedCounter
    );
    assert_eq!(
        client_ignores(initiator.handle_datagram(&with_counter(&server_hello))),
        IgnoreReason::UnexpectedCounter
    );
}

#[test]
fn keys_that_contribute_nothing_and_reserved_ids_are_rejected() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (_, payload) = decode_datagram(&client_hello).unwrap();

    // All-zero X25519 key in ClientHello.
    let mut zero_key = payload.to_vec();
    zero_key[4..36].fill(0);

    assert_eq!(
        accept_error(
            &peers.server,
            &plain_handshake_datagram(MessageType::ClientHello, 0, &zero_key)
        ),
        IgnoreReason::InvalidKey(KemError::NonContributoryPublicKey)
    );

    // ML-KEM key whose coefficients are out of range.
    let mut bad_mlkem = payload.to_vec();
    bad_mlkem[36..].fill(0xff);

    assert_eq!(
        accept_error(
            &peers.server,
            &plain_handshake_datagram(MessageType::ClientHello, 0, &bad_mlkem)
        ),
        IgnoreReason::InvalidKey(KemError::InvalidEncapsulationKey)
    );

    // Receiver ID zero announced by the client.
    let mut zero_id = payload.to_vec();
    zero_id[..4].fill(0);

    assert_eq!(
        accept_error(
            &peers.server,
            &plain_handshake_datagram(MessageType::ClientHello, 0, &zero_id)
        ),
        IgnoreReason::InvalidSenderId
    );

    // Truncated ClientHello.
    assert!(matches!(
        accept_error(
            &peers.server,
            &plain_handshake_datagram(MessageType::ClientHello, 0, &payload[1..])
        ),
        IgnoreReason::InvalidPayload(_)
    ));

    let forged_hello = |sender_id: u32, key: [u8; 32]| {
        plain_handshake_datagram(
            MessageType::ServerHello,
            initiator.local_receiver_id(),
            &ServerHello {
                sender_id,
                ephemeral_x25519: key,
                ephemeral_ciphertext: [0x5a; 1088],
            }
            .encode(),
        )
    };
    let zero_key_hello = forged_hello(7, [0; 32]);
    let zero_id_hello = forged_hello(0, X25519Secret::generate().public_key());

    assert_eq!(
        client_ignores(initiator.handle_datagram(&zero_key_hello)),
        IgnoreReason::InvalidKey(KemError::NonContributoryPublicKey)
    );
    assert_eq!(
        client_ignores(initiator.handle_datagram(&zero_id_hello)),
        IgnoreReason::InvalidSenderId
    );
    // Neither rejection used up a ServerHello slot.
    assert_eq!(initiator.retransmit(), vec![client_hello]);
}

#[test]
fn forged_server_hellos_are_bounded_and_do_not_block_the_real_server() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (mut responder, server_hello) = peers.accept(&client_hello);
    let forged_hello = |initiator: &Initiator, sender_id: u32| {
        plain_handshake_datagram(
            MessageType::ServerHello,
            initiator.local_receiver_id(),
            &ServerHello {
                sender_id,
                ephemeral_x25519: X25519Secret::generate().public_key(),
                ephemeral_ciphertext: [sender_id as u8; 1088],
            }
            .encode(),
        )
    };

    // Forgeries arrive first, leaving one slot.
    for sender_id in 1..MAX_SERVER_HELLOS as u32 {
        let forged = forged_hello(&initiator, sender_id);
        let answer = client_sends(initiator.handle_datagram(&forged));

        // The answer to a forgery is addressed to the forger's ID and is
        // useless to the real server.
        assert!(matches!(
            peers.respond(&mut responder, &answer),
            ResponderEvent::Ignored(_)
        ));
    }

    let client_auth = client_sends(initiator.handle_datagram(&server_hello));

    // The hello and one ClientAuth per answered ServerHello.
    assert_eq!(initiator.retransmit().len(), 1 + MAX_SERVER_HELLOS);
    assert_eq!(
        client_ignores(initiator.handle_datagram(&forged_hello(&initiator, 99))),
        IgnoreReason::TooManyServerHellos
    );

    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (mut client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

    assert_sessions_interoperate(&mut client, &mut server);
}

/// Finishes a handshake whose ClientHello the caller already has.
fn finish(peers: &Peers, initiator: &mut Initiator, client_hello: &[u8]) {
    let (mut responder, server_hello) = peers.accept(client_hello);
    let client_auth = client_sends(initiator.handle_datagram(&server_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (mut client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

    assert_sessions_interoperate(&mut client, &mut server);
}

#[test]
fn cookie_reply_makes_the_client_repeat_its_hello_with_the_cookie() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let reply = cookie_reply(initiator.local_receiver_id(), [0x5a; COOKIE_LENGTH]);
    let with_cookie = client_sends(initiator.handle_datagram(&reply));

    let (_, plain) = decode_datagram(&client_hello).unwrap();
    let (header, payload) = decode_datagram(&with_cookie).unwrap();

    assert_eq!(header.message_type(), MessageType::ClientHello);
    assert_eq!(payload.len(), CLIENT_HELLO_WITH_COOKIE_LENGTH);
    // Same ephemeral keys and receiver ID; only the cookie is appended.
    assert_eq!(&payload[..CLIENT_HELLO_LENGTH], plain);
    assert_eq!(&payload[CLIENT_HELLO_LENGTH..], [0x5a; COOKIE_LENGTH]);
    assert_eq!(initiator.retransmit(), vec![with_cookie.clone()]);

    finish(&peers, &mut initiator, &with_cookie);
}

#[test]
fn hello_with_and_without_a_cookie_produce_the_same_keys() {
    // The server may answer either copy; the transcript must not depend on
    // which one it saw.
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let reply = cookie_reply(initiator.local_receiver_id(), [7; COOKIE_LENGTH]);

    client_sends(initiator.handle_datagram(&reply));
    finish(&peers, &mut initiator, &client_hello);
}

#[test]
fn repeated_and_misaddressed_cookie_replies_are_ignored() {
    let peers = Peers::generate();
    let (mut initiator, _) = peers.start();
    let id = initiator.local_receiver_id();
    let reply = cookie_reply(id, [1; COOKIE_LENGTH]);

    assert_eq!(
        client_ignores(initiator.handle_datagram(&cookie_reply(id ^ 1, [1; COOKIE_LENGTH]))),
        IgnoreReason::WrongReceiver
    );
    assert_eq!(
        client_ignores(initiator.handle_datagram(&cookie_reply(0, [1; COOKIE_LENGTH]))),
        IgnoreReason::WrongReceiver
    );

    let mut short = plain_handshake_datagram(MessageType::CookieReply, id, &[1; 31]);

    assert!(matches!(
        client_ignores(initiator.handle_datagram(&short)),
        IgnoreReason::InvalidPayload(_)
    ));

    short[6] = 1;
    assert!(matches!(
        client_ignores(initiator.handle_datagram(&short)),
        IgnoreReason::UnexpectedCounter
    ));

    client_sends(initiator.handle_datagram(&reply));
    assert_eq!(
        client_ignores(initiator.handle_datagram(&reply)),
        IgnoreReason::RepeatedCookie
    );
}

#[test]
fn distinct_cookies_are_bounded_per_handshake() {
    let peers = Peers::generate();
    let (mut initiator, _) = peers.start();
    let id = initiator.local_receiver_id();

    for round in 0..MAX_COOKIES {
        client_sends(initiator.handle_datagram(&cookie_reply(id, [round as u8; COOKIE_LENGTH])));
    }

    let last = initiator.retransmit();

    assert_eq!(
        client_ignores(initiator.handle_datagram(&cookie_reply(id, [0xff; COOKIE_LENGTH]))),
        IgnoreReason::TooManyCookies
    );
    assert_eq!(initiator.retransmit(), last);

    // The handshake still completes with the last cookie it adopted.
    finish(&peers, &mut initiator, &last[0]);
}

#[test]
fn cookie_reply_after_the_handshake_finished_is_ignored() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let id = initiator.local_receiver_id();

    finish(&peers, &mut initiator, &client_hello);

    assert_eq!(
        client_ignores(initiator.handle_datagram(&cookie_reply(id, [1; COOKIE_LENGTH]))),
        IgnoreReason::Finished
    );
}

#[test]
fn responder_treats_a_hello_with_a_cookie_as_the_same_hello() {
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let reply = cookie_reply(initiator.local_receiver_id(), [3; COOKIE_LENGTH]);
    let with_cookie = client_sends(initiator.handle_datagram(&reply));

    for (first, repeat) in [(&client_hello, &with_cookie), (&with_cookie, &client_hello)] {
        let (mut responder, server_hello) = peers.accept(first);

        assert!(responder.started_by(first));
        assert!(responder.started_by(repeat));
        assert_eq!(
            server_sends(peers.respond(&mut responder, repeat)),
            server_hello
        );
    }

    // A different hello is still a different handshake.
    let (_, other) = peers.start();
    let (mut responder, _) = peers.accept(&client_hello);

    assert!(!responder.started_by(&other));
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &other)),
        IgnoreReason::DifferentHandshake
    );
}

#[test]
fn client_recovers_when_the_server_lost_the_handshake_after_its_hello() {
    // The server answers the hello and then forgets the handshake, as after
    // a restart. The retransmitted hello starts a second one and the client,
    // which answers a new ServerHello while it waits, completes it.
    let peers = Peers::generate();
    let (mut initiator, client_hello) = peers.start();
    let (lost, server_hello) = peers.accept(&client_hello);
    let stale_auth = client_sends(initiator.handle_datagram(&server_hello));

    drop(lost);

    let resent = initiator.retransmit();

    assert_eq!(resent, vec![client_hello.clone(), stale_auth.clone()]);

    let (mut responder, second_hello) = peers.accept(&resent[0]);

    // The ClientAuth for the forgotten handshake means nothing to the new one.
    assert_eq!(
        server_ignores(peers.respond(&mut responder, &stale_auth)),
        IgnoreReason::WrongReceiver
    );

    let client_auth = client_sends(initiator.handle_datagram(&second_hello));
    let server_auth = server_sends(peers.respond(&mut responder, &client_auth));
    let (mut client, confirmation) = client_establishes(initiator.handle_datagram(&server_auth));
    let (mut server, _, _) = server_establishes(peers.respond(&mut responder, &confirmation));

    assert_sessions_interoperate(&mut client, &mut server);
}
