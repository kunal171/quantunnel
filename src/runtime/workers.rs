//! The two worker threads that feed the UDP transport.
//!
//! One reads inner packets from TUN; the other is the only code that
//! consumes cryptographic send counters.

use std::io::{self, Read};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};

use tun::Reader;

use crate::crypto::session::CryptoSender;
use crate::tunnel::outbound::OutboundMessage;

// The largest possible IPv4 packet: its total-length field is 16 bits.
const PACKET_BUFFER_SIZE: usize = 65_535;

/// Replaceable sender slot shared by the lifecycle supervisor and send worker.
pub(super) type SharedCryptoSender = Arc<Mutex<Option<CryptoSender>>>;

/// Replaces or removes the only sender allowed to consume session counters.
pub(super) fn set_outbound_session(
    shared_sender: &SharedCryptoSender,
    sender: Option<CryptoSender>,
) -> io::Result<()> {
    let mut current_sender = shared_sender
        .lock()
        .map_err(|_| io::Error::other("outbound crypto session lock was poisoned"))?;

    *current_sender = sender;

    Ok(())
}

/// Reads inner IP packets from TUN and queues owned copies for encryption.
pub(super) fn read_tun_packets(
    mut reader: Reader,
    outbound_sender: SyncSender<OutboundMessage>,
) -> io::Result<()> {
    let mut buffer = vec![0_u8; PACKET_BUFFER_SIZE];

    loop {
        let packet_length = reader.read(&mut buffer)?;

        let message = OutboundMessage::Data(buffer[..packet_length].to_vec());

        outbound_sender.send(message).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "outbound sender disconnected")
        })?;
    }
}

/// Protects and sends every queued message using one monotonically
/// increasing cryptographic counter.
pub(super) fn send_outbound_messages(
    socket: UdpSocket,
    peer_address: SocketAddr,
    shared_crypto_sender: SharedCryptoSender,
    outbound_receiver: Receiver<OutboundMessage>,
) -> io::Result<()> {
    loop {
        let message = outbound_receiver.recv().map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "outbound queue disconnected")
        })?;

        let (message_type, payload) = message.into_parts();

        let payload_length = payload.len();

        // Keep the lock through UDP send. Once the supervisor clears this
        // slot, no old-session frame can race with a new handshake datagram.
        let mut current_sender = shared_crypto_sender
            .lock()
            .map_err(|_| io::Error::other("outbound crypto session lock was poisoned"))?;

        let Some(crypto_sender) = current_sender.as_mut() else {
            eprintln!(
                "Dropping {message_type:?} payload_length={payload_length}: \
                 tunnel is reconnecting"
            );
            continue;
        };

        let frame = crypto_sender
            .protect(message_type, payload)
            .map_err(io::Error::other)?;

        let counter = frame.counter();
        let encoded_frame = frame.encode();

        match socket.send(&encoded_frame) {
            Ok(sent_length) if sent_length == encoded_frame.len() => {
                println!(
                    "direction=send peer={peer_address} \
                     type={message_type:?} counter={counter} \
                     payload_length={payload_length} \
                     frame_length={sent_length}"
                );
            }

            Ok(sent_length) => {
                eprintln!(
                    "Dropping {message_type:?} counter={counter}: \
                     sent {sent_length} of {} bytes",
                    encoded_frame.len()
                );
            }

            Err(error) => {
                eprintln!(
                    "Dropping {message_type:?} \
                     counter={counter}: send failed: {error}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SharedCryptoSender, set_outbound_session};
    use crate::crypto::{
        key_derivation::{SessionRole, derive_session_keys},
        session::CryptoSession,
    };
    use crate::wire::frame::MessageType;
    use std::sync::{Arc, Mutex};

    #[test]
    fn replaces_an_expired_outbound_session() {
        let old_keys = derive_session_keys(b"old secret", b"old salt").unwrap();
        let (old_sender, _) = CryptoSession::new(41, SessionRole::Client, old_keys).into_split();
        let shared_sender: SharedCryptoSender = Arc::new(Mutex::new(Some(old_sender)));

        set_outbound_session(&shared_sender, None).unwrap();
        assert!(shared_sender.lock().unwrap().is_none());

        let new_keys = derive_session_keys(b"new secret", b"new salt").unwrap();
        let (new_sender, _) = CryptoSession::new(42, SessionRole::Client, new_keys).into_split();

        set_outbound_session(&shared_sender, Some(new_sender)).unwrap();

        let protected = shared_sender
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .protect(MessageType::Keepalive, Vec::new())
            .unwrap();

        assert_eq!(protected.session_id(), 42);
        assert_eq!(protected.counter(), 1);
    }
}
