//! A client and a server on real UDP sockets, with packet devices supplied
//! by this program instead of a TUN interface.
//!
//! This is the shape of an embedding: the library runs the protocol and the
//! timers, and the host decides where inner packets come from and go to.
//! Needs no privileges.
//!
//!     cargo run --example custom_device

use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::runtime::{PacketDevice, drive, serve};
use quantunnel::tunnel::{ClientTunnel, Limits, ServerPeer, ServerTunnel, Timers};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

/// A packet device backed by two channels. Whatever holds the other ends is
/// "the network stack": it could be a userspace TCP/IP stack, a proxy, or a
/// TUN interface on another platform.
struct ChannelDevice {
    outbound: mpsc::Receiver<Vec<u8>>,
    inbound: mpsc::Sender<Vec<u8>>,
}

/// The application's ends of a [`ChannelDevice`].
struct Application {
    send: mpsc::Sender<Vec<u8>>,
    receive: mpsc::Receiver<Vec<u8>>,
}

fn channel_device() -> (ChannelDevice, Application) {
    let (send, outbound) = mpsc::channel(16);
    let (inbound, receive) = mpsc::channel(16);

    (
        ChannelDevice { outbound, inbound },
        Application { send, receive },
    )
}

impl PacketDevice for ChannelDevice {
    // `recv` must be cancel-safe; receiving from a channel is.
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.outbound.recv().await {
            Some(packet) => {
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            }
            // The application went away; behave like an idle interface.
            None => std::future::pending().await,
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.inbound
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// Builds a minimal IPv4 packet.
fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0_u8; 20];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet.extend_from_slice(payload);

    packet
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let client_inner = Ipv4Addr::new(10, 210, 0, 2);
    let server_inner = Ipv4Addr::new(10, 210, 0, 1);

    let server_identity = Arc::new(PrivateIdentity::generate()?);
    let client_identity = Arc::new(PrivateIdentity::generate()?);

    // The server's socket is unconnected: it learns where its peers are.
    let server_socket = UdpSocket::bind("127.0.0.1:0").await?;
    // The client's socket is connected to the one server it talks to.
    let client_socket = UdpSocket::bind("127.0.0.1:0").await?;
    client_socket.connect(server_socket.local_addr()?).await?;

    let mut server = ServerTunnel::new(
        server_identity.clone(),
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )?;

    server.add_peer(ServerPeer {
        identity: client_identity.public().clone(),
        allowed_ips: vec!["10.210.0.2/32".parse()?],
    })?;

    let mut client = ClientTunnel::new(
        client_identity,
        Arc::new(server_identity.public().clone()),
        vec!["10.210.0.1/32".parse()?],
        Timers::default(),
        Instant::now(),
    );

    let (mut client_device, mut client_application) = channel_device();
    let (mut server_device, mut server_application) = channel_device();
    let (stop_client, client_stopped) = oneshot::channel::<()>();
    let (stop_server, server_stopped) = oneshot::channel::<()>();

    let application = async {
        let up = ipv4_packet(client_inner, server_inner, b"ping");
        let down = ipv4_packet(server_inner, client_inner, b"pong");

        // Packets sent before the handshake finishes are dropped, as on any
        // network, so the application retries until one arrives.
        let received = loop {
            client_application.send.send(up.clone()).await.unwrap();

            let wait = Duration::from_millis(100);

            if let Ok(Some(packet)) = timeout(wait, server_application.receive.recv()).await {
                break packet;
            }
        };

        println!(
            "server application received {:?}",
            String::from_utf8_lossy(&received[20..])
        );

        server_application.send.send(down).await.unwrap();

        let received = client_application.receive.recv().await.unwrap();

        println!(
            "client application received {:?}",
            String::from_utf8_lossy(&received[20..])
        );

        // Completing the shutdown futures ends both event loops.
        let _ = stop_client.send(());
        let _ = stop_server.send(());
    };

    let (client_result, server_result, ()) = tokio::join!(
        drive(
            &mut client,
            &client_socket,
            &mut client_device,
            async {
                let _ = client_stopped.await;
            },
            |event| println!("client: {event}"),
        ),
        serve(
            &mut server,
            &server_socket,
            &mut server_device,
            async {
                let _ = server_stopped.await;
            },
            |peer, event| println!("server: peer {peer}: {event}"),
        ),
        application,
    );

    client_result?;
    server_result?;

    Ok(())
}
