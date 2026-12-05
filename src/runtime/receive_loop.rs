//! The established-session receive loop.
//!
//! Every inbound datagram is authenticated before it can refresh liveness,
//! mutate replay state, or reach the kernel through TUN.

use std::io::{self, Write};
use std::net::UdpSocket;
use std::num::NonZeroU8;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;

use tun::Writer;

use crate::crypto::session::CryptoReceiver;
use crate::handshake::udp::ServerConfirmationCache;
use crate::net::cidr::Ipv4Cidr;
use crate::net::ipv4::decode_ipv4_header;
use crate::net::transport::RECEIVE_BUFFER_SIZE;
use crate::tunnel::keepalive::{KeepaliveAction, classify_authenticated_keepalive};
use crate::tunnel::liveness::{LivenessAction, LivenessTracker};
use crate::tunnel::outbound::OutboundMessage;
use crate::wire::frame::{Frame, MessageType};

/// Consecutive unanswered probes allowed before discarding a session.
const MAX_MISSED_KEEPALIVES: u8 = 3;

/// Normal reasons for returning control from the established receive loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceiveLoopExit {
    /// Authenticated traffic remained absent through the configured probes.
    PeerTimedOut,
    /// Ctrl+C requested an orderly lifecycle transition.
    Shutdown,
}

/// Authenticates inbound frames, handles keepalive controls, and writes
/// allowed inner IP packets to TUN.
pub(super) fn udp_to_tun(
    socket: &UdpSocket,
    writer: &mut Writer,
    allowed_ips: &[Ipv4Cidr],
    mut receiver: CryptoReceiver,
    mut confirmation_cache: Option<ServerConfirmationCache>,
    outbound_sender: &SyncSender<OutboundMessage>,
    shutdown_requested: &AtomicBool,
) -> io::Result<ReceiveLoopExit> {
    let mut liveness = LivenessTracker::new(
        NonZeroU8::new(MAX_MISSED_KEEPALIVES)
            .expect("maximum missed keepalives must be greater than zero"),
    );

    let mut buffer = [0_u8; RECEIVE_BUFFER_SIZE];

    loop {
        if shutdown_requested.load(Ordering::Relaxed) {
            return Ok(ReceiveLoopExit::Shutdown);
        }

        let received_length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && shutdown_requested.load(Ordering::Relaxed) =>
            {
                return Ok(ReceiveLoopExit::Shutdown);
            }
            // The peer is not running yet; keep waiting for it.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                match liveness.on_interval_elapsed() {
                    LivenessAction::SendKeepalive => {
                        outbound_sender
                            .send(OutboundMessage::Keepalive)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "outbound tunnel sender stopped",
                                )
                            })?;

                        println!("No authenticated traffic; queued keepalive");
                        continue;
                    }
                    LivenessAction::PeerTimedOut => {
                        println!("Peer missed the authenticated keepalive limit");
                        return Ok(ReceiveLoopExit::PeerTimedOut);
                    }
                }
            }
            Err(error) => return Err(error),
        };

        if let Some(cache) = &mut confirmation_cache
            && let Some(response) = cache.response_for(&buffer[..received_length])
        {
            socket.send(response)?;

            println!("Resent HandshakeComplete for duplicate ClientAuth");

            continue;
        }

        // Structural decoding is safe before decryption, but none of these
        // peer-controlled header fields are trusted until unprotect succeeds.
        let protected_frame = match Frame::decode(&buffer[..received_length]) {
            Ok(frame) => frame,
            Err(error) => {
                eprintln!("Rejected malformed frame: {error}");
                continue;
            }
        };

        // Authentication happens before replay-window mutation and before the
        // decrypted payload reaches IPv4 validation or the kernel's TUN input.
        let frame = match receiver.unprotect(&protected_frame) {
            Ok(frame) => frame,
            Err(error) => {
                eprintln!(
                    "Rejected protected frame counter={}: {error}",
                    protected_frame.counter()
                );
                continue;
            }
        };

        liveness.record_authenticated_activity();

        if matches!(
            frame.message_type(),
            MessageType::Keepalive | MessageType::KeepaliveResponse
        ) {
            let action = match classify_authenticated_keepalive(&frame) {
                Ok(action) => action,

                Err(error) => {
                    eprintln!("Rejected keepalive counter={}: {error}", frame.counter());
                    continue;
                }
            };

            // An authenticated post-handshake control frame proves that the
            // peer entered the established session.
            confirmation_cache = None;

            match action {
                KeepaliveAction::SendResponse => {
                    outbound_sender
                        .send(OutboundMessage::KeepaliveResponse)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "outbound sender disconnected",
                            )
                        })?;

                    println!("Queued KeepaliveResponse for counter={}", frame.counter());
                }

                KeepaliveAction::ResponseReceived => {
                    println!(
                        "Received authenticated KeepaliveResponse \
                        counter={}",
                        frame.counter()
                    );
                }
            }

            continue;
        }

        if frame.message_type() != MessageType::Data {
            eprintln!("Ignoring unexpected {:?} frame", frame.message_type());
            continue;
        }

        // Authenticated Data proves the client received HandshakeComplete.
        confirmation_cache = None;

        // The peer may only send from its allowed addresses; anything else
        // would let it inject spoofed traffic into this side's network.
        let source = match decode_ipv4_header(frame.payload()) {
            Ok(header) => header.source(),
            Err(error) => {
                eprintln!("Dropping packet {}: {error}", frame.counter());
                continue;
            }
        };

        if !allowed_ips.iter().any(|network| network.contains(source)) {
            eprintln!(
                "Dropping packet {}: source {source} is not an allowed IP",
                frame.counter()
            );
            continue;
        }

        // The payload came from the network, so the kernel may still reject it.
        match writer.write_all(frame.payload()) {
            Ok(()) => println!(
                "direction=receive counter={} packet_length={}",
                frame.counter(),
                frame.payload().len()
            ),
            Err(error) => eprintln!(
                "Dropping packet {}: TUN write failed: {error}",
                frame.counter()
            ),
        }
    }
}
