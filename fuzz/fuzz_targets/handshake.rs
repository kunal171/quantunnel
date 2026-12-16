#![no_main]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use quantunnel::crypto::identity::{PRIVATE_IDENTITY_LENGTH, PrivateIdentity};
use quantunnel::tunnel::{
    Action, ClientTunnel, Endpoint, Limits, ServerAction, ServerPeer, ServerTunnel, Timers,
};

static CLIENT: LazyLock<Arc<PrivateIdentity>> = LazyLock::new(|| {
    Arc::new(PrivateIdentity::from_bytes(
        &mut [1; PRIVATE_IDENTITY_LENGTH],
    ))
});
static SERVER: LazyLock<Arc<PrivateIdentity>> = LazyLock::new(|| {
    Arc::new(PrivateIdentity::from_bytes(
        &mut [2; PRIVATE_IDENTITY_LENGTH],
    ))
});

fn client_datagrams(queue: &mut VecDeque<Vec<u8>>, actions: Vec<Action>) {
    queue.extend(actions.into_iter().filter_map(|action| match action {
        Action::SendDatagram(bytes) => Some(bytes),
        _ => None,
    }));
}

fn server_datagrams(queue: &mut VecDeque<Vec<u8>>, actions: Vec<ServerAction>) {
    queue.extend(actions.into_iter().filter_map(|action| match action {
        ServerAction::SendDatagram { datagram, .. } => Some(datagram),
        _ => None,
    }));
}

fuzz_target!(|steps: &[u8]| {
    let mut now = Instant::now();
    let source = SocketAddr::from(([192, 0, 2, 1], 51820));
    let timers = Timers::default();
    let mut client = ClientTunnel::new(
        Arc::clone(&CLIENT),
        Arc::new(SERVER.public().clone()),
        vec!["10.0.0.1/32".parse().unwrap()],
        timers,
        now,
    );
    let mut server =
        ServerTunnel::new(Arc::clone(&SERVER), timers, Limits::default(), now).unwrap();
    server
        .add_peer(ServerPeer {
            identity: CLIENT.public().clone(),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
        })
        .unwrap();
    let (mut to_server, mut to_client) = (VecDeque::new(), VecDeque::new());
    client_datagrams(&mut to_server, client.handle_timeout(now));

    for &step in steps.iter().take(64) {
        match step % 6 {
            0 => {
                if let Some(bytes) = to_server.pop_front() {
                    server_datagrams(&mut to_client, server.handle_datagram(source, &bytes, now));
                }
            }
            1 => {
                if let Some(bytes) = to_client.pop_front() {
                    client_datagrams(&mut to_server, client.handle_datagram(&bytes, now));
                }
            }
            2 => {
                to_server.pop_front();
            }
            3 => {
                to_client.pop_front();
            }
            4 => {
                now += Duration::from_millis(100 * u64::from(step));
                client_datagrams(&mut to_server, client.handle_timeout(now));
                server_datagrams(&mut to_client, server.handle_timeout(now));
            }
            _ => {
                if to_client.len() > 1 {
                    to_client.rotate_left(1);
                }
            }
        }
    }
});
