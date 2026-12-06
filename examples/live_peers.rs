//! Enrols and revokes peers on a server while it is running.
//!
//! The server's state belongs to the task that runs its event loop. Another
//! task changes it by sending a closure through a `QueryHandle`; the loop
//! runs the closure between two of its steps, so nothing is locked.
//! Needs no privileges.
//!
//!     cargo run --example live_peers

use std::error::Error;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::runtime::{PacketDevice, queries, serve_with_queries};
use quantunnel::tunnel::{Limits, ServerPeer, ServerTunnel, Timers};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

/// A device with no traffic; this example is only about the peer table.
struct IdleDevice;

impl PacketDevice for IdleDevice {
    async fn recv(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        std::future::pending().await
    }

    async fn send(&mut self, _packet: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let mut server = ServerTunnel::new(
        Arc::new(PrivateIdentity::generate()?),
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )?;
    let mut device = IdleDevice;
    let (stop, stopped) = oneshot::channel::<()>();

    // ANCHOR: control
    // The handle goes to whatever manages peers: an API handler, a database
    // watcher, a signal handler. It is cheap to clone.
    let (control, queries) = queries::channel::<ServerTunnel>(16);

    let serving = serve_with_queries(
        &mut server,
        &socket,
        &mut device,
        async {
            let _ = stopped.await;
        },
        |peer, event| println!("peer {peer}: {event}"),
        queries,
    );
    // ANCHOR_END: control

    let managing = async {
        let laptop = PrivateIdentity::generate()?.public().clone();
        let laptop_id = laptop.id();

        // ANCHOR: change
        // Enrol a peer. The closure runs inside the server's event loop.
        let added = control
            .change(move |server| {
                server.add_peer(ServerPeer {
                    identity: laptop,
                    allowed_ips: vec!["10.210.0.2/32".parse().expect("a valid network")],
                })
            })
            .await
            .ok_or("the server has stopped")?;

        added?;

        // Read without changing anything.
        let enrolled = control.ask(|server| server.peers().count()).await;
        println!("{enrolled:?} peer enrolled");

        // Revoke it. Its sessions end before the next datagram is handled.
        let removed = control
            .change(move |server| server.remove_peer(&laptop_id))
            .await;
        println!("removed: {removed:?}");
        // ANCHOR_END: change

        let _ = stop.send(());

        Ok::<(), Box<dyn Error>>(())
    };

    let (served, managed) = tokio::join!(serving, managing);

    served?;
    managed
}
