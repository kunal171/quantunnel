use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::tunnel::{
    Action, ClientTunnel, Endpoint, Limits, ServerAction, ServerPeer, ServerTunnel, Timers,
    TunnelState,
};

const SOURCE: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::new(192, 0, 2, 1),
    51820,
));

struct Pair {
    client: ClientTunnel,
    server: ServerTunnel,
}

impl Pair {
    fn new(client: &Arc<PrivateIdentity>, server: &Arc<PrivateIdentity>, now: Instant) -> Self {
        let timers = Timers::default();
        let mut endpoint = ServerTunnel::new(Arc::clone(server), timers, Limits::default(), now)
            .expect("create server");
        endpoint
            .add_peer(ServerPeer {
                identity: client.public().clone(),
                allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            })
            .expect("enroll client");
        Self {
            client: ClientTunnel::new(
                Arc::clone(client),
                Arc::new(server.public().clone()),
                vec!["10.0.0.1/32".parse().unwrap()],
                timers,
                now,
            ),
            server: endpoint,
        }
    }

    fn handshake(&mut self, now: Instant) {
        let mut actions = self.client.handle_timeout(now);
        for _ in 0..3 {
            let outbound = client_datagram(actions);
            let inbound = self
                .server
                .handle_datagram(SOURCE, &outbound, now)
                .into_iter()
                .find_map(|action| match action {
                    ServerAction::SendDatagram { datagram, .. } => Some(datagram),
                    _ => None,
                })
                .expect("server handshake datagram");
            actions = self.client.handle_datagram(&inbound, now);
        }
        assert_eq!(self.client.state(), TunnelState::Established);
    }

    fn send(&mut self, packet: &[u8], now: Instant) -> Vec<u8> {
        let datagram = client_datagram(self.client.handle_inner_packet(packet, now));
        self.server
            .handle_datagram(SOURCE, &datagram, now)
            .into_iter()
            .find_map(|action| match action {
                ServerAction::DeliverPacket(packet) => Some(packet),
                _ => None,
            })
            .expect("deliver packet")
    }
}

fn client_datagram(actions: Vec<Action>) -> Vec<u8> {
    actions
        .into_iter()
        .find_map(|action| match action {
            Action::SendDatagram(bytes) => Some(bytes),
            _ => None,
        })
        .expect("client datagram")
}

fn packet(size: u16) -> Vec<u8> {
    let mut bytes = vec![0; usize::from(size)];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&size.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&[10, 0, 0, 2]);
    bytes[16..20].copy_from_slice(&[10, 0, 0, 1]);
    bytes
}

fn timed_handshake(pair: &mut Pair, now: Instant) -> Duration {
    let start = Instant::now();
    pair.handshake(now);
    start.elapsed()
}

fn main() {
    const HANDSHAKES: u32 = 200;
    const PACKETS: u32 = 100_000;

    let client = Arc::new(PrivateIdentity::generate().expect("client identity"));
    let server = Arc::new(PrivateIdentity::generate().expect("server identity"));
    let now = Instant::now();

    let mut established = Pair::new(&client, &server, now);
    established.handshake(now);
    let mut handshake = Duration::ZERO;
    let mut rekey = Duration::ZERO;
    for _ in 0..HANDSHAKES {
        let mut pair = Pair::new(&client, &server, now);
        handshake += timed_handshake(&mut pair, now);
        rekey += timed_handshake(&mut pair, now + Timers::default().rekey_after);
    }
    println!(
        "handshake  {:8.1} us/operation",
        handshake.as_secs_f64() * 1e6 / f64::from(HANDSHAKES)
    );
    println!(
        "rekey      {:8.1} us/operation",
        rekey.as_secs_f64() * 1e6 / f64::from(HANDSHAKES)
    );

    for size in [64, 1200] {
        let input = packet(size);
        assert_eq!(established.send(&input, now), input);
        let start = Instant::now();
        for _ in 0..PACKETS {
            black_box(established.send(black_box(&input), now));
        }
        let elapsed = start.elapsed().as_secs_f64();
        let packets_per_second = f64::from(PACKETS) / elapsed;
        let megabits_per_second = packets_per_second * f64::from(size) * 8.0 / 1e6;
        println!(
            "{size:4} byte IP packet  {packets_per_second:10.0} packets/s  {megabits_per_second:8.1} Mbit/s"
        );
    }
}
