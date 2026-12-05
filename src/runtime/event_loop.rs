//! The single task that connects a tunnel endpoint to a socket, a device,
//! a clock, and a shutdown signal.

use std::future::{Future, pending};
use std::io;
use std::time::Instant;

use tokio::net::UdpSocket;

use super::device::PacketDevice;
use crate::tunnel::{Action, Endpoint, Event};
use crate::wire::v2::header::MAX_DATAGRAM_SIZE;

/// The largest possible IPv4 packet: its total-length field is 16 bits.
const PACKET_BUFFER_SIZE: usize = 65_535;

/// Sleeps until `deadline`, or forever when there is none.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => pending().await,
    }
}

/// Runs `endpoint` until `shutdown` completes.
///
/// `socket` must already be connected to the peer's address. All tunnel
/// state lives in `endpoint` and is touched only by this task, so nothing is
/// locked or shared. `on_event` is called for every [`Event`] as it happens.
///
/// Returns an error only when the socket or the device fails in a way that
/// cannot be retried. A datagram that cannot be sent, a packet the device
/// refuses, and anything a peer sends are logged and skipped.
pub async fn drive<E, D>(
    endpoint: &mut E,
    socket: &UdpSocket,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    mut on_event: impl FnMut(Event),
) -> io::Result<()>
where
    E: Endpoint,
    D: PacketDevice,
{
    // One byte more than the protocol allows, so an oversized datagram is
    // seen as oversized instead of being silently truncated to a valid size.
    let mut datagram = vec![0_u8; MAX_DATAGRAM_SIZE + 1];
    let mut packet = vec![0_u8; PACKET_BUFFER_SIZE];

    tokio::pin!(shutdown);

    loop {
        let actions = tokio::select! {
            () = &mut shutdown => return Ok(()),

            received = socket.recv(&mut datagram) => match received {
                Ok(length) => endpoint.handle_datagram(&datagram[..length], Instant::now()),
                // An ICMP error for an earlier send: the peer is not
                // listening yet. Retransmission timers take care of it.
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    log::trace!("peer is not accepting datagrams yet");
                    continue;
                }
                Err(error) => return Err(error),
            },

            read = device.recv(&mut packet) => {
                let length = read?;

                endpoint.handle_inner_packet(&packet[..length], Instant::now())
            }

            () = sleep_until(endpoint.next_timeout()) => endpoint.handle_timeout(Instant::now()),
        };

        for action in actions {
            match action {
                Action::SendDatagram(bytes) => {
                    if let Err(error) = socket.send(&bytes).await {
                        log::debug!("could not send a datagram: {error}");
                    }
                }
                Action::DeliverPacket(bytes) => {
                    if let Err(error) = device.send(&bytes).await {
                        log::debug!("device refused an inner packet: {error}");
                    }
                }
                Action::Event(event) => {
                    log::info!("{event}");
                    on_event(event);
                }
            }
        }
    }
}
