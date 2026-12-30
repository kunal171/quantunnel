//! The single task that connects a tunnel endpoint to a socket, a device,
//! a clock, and a shutdown signal.
//!
//! `drive` runs an endpoint that has one fixed peer address, which is what a
//! client is. `serve` runs a server, whose peers come and go at addresses it
//! learns. The `_with_queries` variants also answer questions about the
//! tunnel from other tasks; see `super::queries`.

use std::future::{Future, pending};
use std::io;
use std::time::Instant;

use tokio::net::UdpSocket;

use super::device::PacketDevice;
use super::queries::Queries;
use crate::crypto::identity::IdentityId;
use crate::tunnel::renewal::{Path, RenewalPlan};
use crate::tunnel::{Action, ClientTunnel, Endpoint, Event, ServerAction, ServerTunnel};
use crate::wire::header::{MAX_DATAGRAM_SIZE, MessageType, decode_datagram};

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
    on_event: impl FnMut(Event),
) -> io::Result<()>
where
    E: Endpoint,
    D: PacketDevice,
{
    drive_with_queries(
        endpoint,
        socket,
        device,
        shutdown,
        on_event,
        Queries::none(),
    )
    .await
}

/// [`drive`], and in addition runs each question or change from `queries`
/// against `endpoint` between two steps of the loop.
pub async fn drive_with_queries<E, D>(
    endpoint: &mut E,
    socket: &UdpSocket,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    on_event: impl FnMut(Event),
    queries: Queries<E>,
) -> io::Result<()>
where
    E: Endpoint,
    D: PacketDevice,
{
    drive_inner(endpoint, socket, device, shutdown, on_event, queries, None).await
}

/// Drives a client with an optional second route for key renewal.
///
/// Connect both sockets to the same server on distinct local endpoints. The
/// caller must authorize both routes, including any firewall exceptions.
/// The server can associate both addresses with this client. The first
/// handshake stays on the primary. Planning starts after an establishment
/// or rekey event observed by this driver, so attaching mid-attempt never
/// redirects a retransmission. After a timeout the next fresh attempt uses
/// the primary until a session is confirmed. An auxiliary receive error
/// disables that socket for the rest of this run. Data always uses the primary.
pub async fn drive_with_renewal<D: PacketDevice>(
    client: &mut ClientTunnel,
    primary: &UdpSocket,
    auxiliary: &UdpSocket,
    plan: RenewalPlan,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    on_event: impl FnMut(Event),
) -> io::Result<()> {
    if primary.peer_addr()? != auxiliary.peer_addr()?
        || primary.local_addr()? == auxiliary.local_addr()?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "renewal needs distinct local sockets connected to the same server",
        ));
    }
    let route = RenewalRoute {
        socket: auxiliary,
        plan,
        armed: false,
        active: false,
        failed: false,
    };
    drive_inner(
        client,
        primary,
        device,
        shutdown,
        on_event,
        Queries::none(),
        Some(route),
    )
    .await
}

struct RenewalRoute<'a> {
    socket: &'a UdpSocket,
    plan: RenewalPlan,
    armed: bool,
    active: bool,
    failed: bool,
}

impl RenewalRoute<'_> {
    fn event(&mut self, event: Event) {
        match event {
            Event::Established { .. } | Event::Rekeyed => {
                self.active = false;
                self.armed = !self.failed;
            }
            Event::HandshakeTimedOut => {
                self.active = false;
                self.armed = false;
            }
            // A pending attempt can outlive the previous session. Keep its
            // socket choices until it succeeds or times out.
            Event::SessionExpired | Event::PeerUnreachable => self.armed = false,
            Event::Roamed { .. } => {}
        }
    }

    fn use_auxiliary(&mut self, bytes: &[u8]) -> bool {
        let Ok((header, _)) = decode_datagram(bytes) else {
            return false;
        };
        let kind = header.message_type();
        if self.armed && kind == MessageType::ClientHello {
            self.active = true;
        }
        self.active && self.plan.outbound(kind) == Path::Auxiliary
    }

    fn accepts(&self, bytes: &[u8]) -> bool {
        let Ok((header, _)) = decode_datagram(bytes) else {
            return false;
        };
        let request = match header.message_type() {
            MessageType::CookieReply | MessageType::ServerHello => MessageType::ClientHello,
            MessageType::ServerAuth => MessageType::ClientAuth,
            _ => return false,
        };
        self.active && self.plan.outbound(request) == Path::Auxiliary
    }
}

async fn drive_inner<E, D>(
    endpoint: &mut E,
    socket: &UdpSocket,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    mut on_event: impl FnMut(Event),
    mut queries: Queries<E>,
    mut renewal: Option<RenewalRoute<'_>>,
) -> io::Result<()>
where
    E: Endpoint,
    D: PacketDevice,
{
    // One byte more than the protocol allows, so an oversized datagram is
    // seen as oversized instead of being silently truncated to a valid size.
    let mut datagram = vec![0_u8; MAX_DATAGRAM_SIZE + 1];
    let mut packet = vec![0_u8; PACKET_BUFFER_SIZE];
    let mut reply = renewal
        .as_ref()
        .map(|_| vec![0; MAX_DATAGRAM_SIZE + 1])
        .unwrap_or_default();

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

            received = async {
                match renewal.as_ref() {
                    Some(route) if route.active && !route.failed => route.socket.recv(&mut reply).await,
                    _ => pending().await,
                }
            } => {
                let route = renewal.as_mut().expect("only a configured route can receive");
                match received {
                    Ok(n) if route.accepts(&reply[..n]) => endpoint.handle_datagram(&reply[..n], Instant::now()),
                    Ok(_) => continue,
                    Err(error) => {
                        log::warn!("auxiliary receive failed, using primary on the next attempt: {error}");
                        route.failed = true;
                        route.armed = false;
                        continue;
                    }
                }
            }

            read = device.recv(&mut packet) => {
                let length = read?;

                endpoint.handle_inner_packet(&packet[..length], Instant::now())
            }

            () = sleep_until(endpoint.next_timeout()) => endpoint.handle_timeout(Instant::now()),

            query = queries.next() => {
                query(&mut *endpoint);
                continue;
            }
        };

        for action in actions {
            match action {
                Action::SendDatagram(bytes) => {
                    let outbound = if let Some(route) = &mut renewal
                        && route.use_auxiliary(&bytes)
                    {
                        // Never move an in-flight exchange across sockets.
                        if route.failed {
                            continue;
                        }
                        route.socket
                    } else {
                        socket
                    };
                    if let Err(error) = outbound.send(&bytes).await {
                        log::debug!("could not send a datagram: {error}");
                    }
                }
                Action::DeliverPacket(bytes) => {
                    if let Err(error) = device.send(&bytes).await {
                        log::debug!("device refused an inner packet: {error}");
                    }
                }
                Action::Event(event) => {
                    if let Some(route) = &mut renewal {
                        route.event(event);
                    }
                    log::info!("{event}");
                    on_event(event);
                }
            }
        }
    }
}

/// Runs `server` until `shutdown` completes.
///
/// `socket` must be bound and must not be connected: datagrams arrive from
/// every peer and each reply goes to the address the server learned for that
/// peer. All server state lives in `server` and is touched only by this
/// task. `on_event` is called for every [`Event`] with the peer it concerns.
///
/// Returns an error only when the socket or the device fails in a way that
/// cannot be retried. A datagram that cannot be sent, a packet the device
/// refuses, and anything a peer sends are logged and skipped.
pub async fn serve<D>(
    server: &mut ServerTunnel,
    socket: &UdpSocket,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    on_event: impl FnMut(IdentityId, Event),
) -> io::Result<()>
where
    D: PacketDevice,
{
    serve_with_queries(server, socket, device, shutdown, on_event, Queries::none()).await
}

/// [`serve`], and in addition runs each question or change from `queries`
/// against `server` between two steps of the loop, which is how peers are
/// added and removed while it runs.
pub async fn serve_with_queries<D>(
    server: &mut ServerTunnel,
    socket: &UdpSocket,
    device: &mut D,
    shutdown: impl Future<Output = ()>,
    mut on_event: impl FnMut(IdentityId, Event),
    mut queries: Queries<ServerTunnel>,
) -> io::Result<()>
where
    D: PacketDevice,
{
    let mut datagram = vec![0_u8; MAX_DATAGRAM_SIZE + 1];
    let mut packet = vec![0_u8; PACKET_BUFFER_SIZE];

    tokio::pin!(shutdown);

    loop {
        let actions = tokio::select! {
            () = &mut shutdown => return Ok(()),

            received = socket.recv_from(&mut datagram) => match received {
                Ok((length, source)) => {
                    server.handle_datagram(source, &datagram[..length], Instant::now())
                }
                // Some systems report an ICMP error for an earlier send on
                // the next receive. One peer being gone is not a failure of
                // the socket.
                Err(error) if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) => {
                    log::trace!("a peer is not accepting datagrams: {error}");
                    continue;
                }
                Err(error) => return Err(error),
            },

            read = device.recv(&mut packet) => {
                let length = read?;

                server.handle_inner_packet(&packet[..length], Instant::now())
            }

            () = sleep_until(server.next_timeout()) => server.handle_timeout(Instant::now()),

            query = queries.next() => {
                query(&mut *server);
                continue;
            }
        };

        for action in actions {
            match action {
                ServerAction::SendDatagram {
                    destination,
                    datagram,
                } => {
                    if let Err(error) = socket.send_to(&datagram, destination).await {
                        log::debug!("could not send a datagram to {destination}: {error}");
                    }
                }
                ServerAction::DeliverPacket(bytes) => {
                    if let Err(error) = device.send(&bytes).await {
                        log::debug!("device refused an inner packet: {error}");
                    }
                }
                ServerAction::Event { peer, event } => on_event(peer, event),
            }
        }
    }
}
