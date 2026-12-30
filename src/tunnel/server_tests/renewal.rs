//! Two local paths to one server. Each run starts with an established
//! session, then applies the specified limits to the first renewal.
use super::*;
use crate::tunnel::renewal::{Capacity, HelloFit, Path, RenewalPlan};
use std::net::UdpSocket;

const WIDE: Capacity = Capacity {
    up: 1500,
    down: 1500,
};

#[derive(Clone, Copy, Debug)]
enum Policy {
    Primary,
    WholeHandshake,
    ConditionalWhole,
    Planned,
}

struct Sockets {
    primary: UdpSocket,
    auxiliary: UdpSocket,
    server: UdpSocket,
}

impl Sockets {
    fn new() -> Self {
        let bind = |ip| {
            let socket = UdpSocket::bind((ip, 0)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            socket
        };
        Self {
            primary: bind("127.0.0.2"),
            auxiliary: bind("127.0.0.3"),
            server: bind("127.0.0.1"),
        }
    }

    fn transfer(&self, auxiliary: bool, up: bool, packet: &[u8]) -> bool {
        let client = if auxiliary {
            &self.auxiliary
        } else {
            &self.primary
        };
        let (from, to) = if up {
            (client, &self.server)
        } else {
            (&self.server, client)
        };
        from.send_to(packet, to.local_addr().unwrap()).unwrap();
        let mut buf = [0; 2048];
        match to.recv_from(&mut buf) {
            Ok((size, source)) => {
                assert_eq!(source, from.local_addr().unwrap());
                assert_eq!(&buf[..size], packet);
                true
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(e) => panic!("{e}"),
        }
    }
}

#[derive(Default, Debug)]
struct ResultRow {
    renewed: bool,
    auxiliary_bytes: usize,
    dropped: usize,
    challenged: bool,
}

fn trial(primary: Capacity, loaded: bool, policy: Policy, sockets: Option<&Sockets>) -> ResultRow {
    run(primary, loaded, policy, sockets, Fault::None)
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    AuxiliaryDown,
    AfterHello,
    DropOnce(MessageType),
}

fn run(
    primary: Capacity,
    loaded: bool,
    policy: Policy,
    sockets: Option<&Sockets>,
    fault: Fault,
) -> ResultRow {
    let plan = RenewalPlan::choose(primary, Some(WIDE)).unwrap();
    let mut net = Net::new(Limits {
        max_pending_handshakes: 4,
        ..Limits::default()
    });
    net.add_client(&["10.210.0.2/32"], Ipv4Addr::new(10, 210, 0, 2));
    let mut helper = address("203.0.113.1:4555");
    if let Some(io) = sockets {
        net.clients[0].address = io.primary.local_addr().unwrap();
        helper = io.auxiliary.local_addr().unwrap();
    }
    let home = net.clients[0].address;
    net.start(0);
    net.pump();
    assert_eq!(net.server_endpoint(0), Some(home));
    net.advance(net.timers.rekey_after - seconds(1));
    if loaded {
        // Three concurrently enrolling clients have yet to process ServerHello.
        for n in 3..=5 {
            let index =
                net.add_client(&[&format!("10.210.0.{n}/32")], Ipv4Addr::new(10, 210, 0, n));
            net.start(index);
            let (source, hello) = net.to_server.pop_front().unwrap();
            net.server_receives(source, &hello);
        }
        net.to_clients.clear();
    }
    assert_eq!(net.server.is_under_load(), loaded);
    net.now += seconds(1);
    net.start(0);
    let mut row = ResultRow::default();
    // Send actual inner traffic while a renewal is pending.
    let inner = net.clients[0].inner;
    let up_packet = ipv4_packet(inner, SERVER_INNER, b"up");
    let actions = net.clients[0]
        .tunnel
        .handle_inner_packet(&up_packet, net.now);
    net.apply_client(0, actions);
    let down_packet = ipv4_packet(SERVER_INNER, inner, b"down");
    let actions = net.server.handle_inner_packet(&down_packet, net.now);
    net.apply_server(actions);
    let mut hello_arrived = false;
    let mut retried = false;
    for _ in 0..64 {
        let (up, aux, packet) = if let Some((_, packet)) = net.to_server.pop_front() {
            let kind = message_type(&packet);
            let aux = match policy {
                Policy::Primary => false,
                Policy::WholeHandshake => !kind.is_traffic(),
                Policy::ConditionalWhole => {
                    primary.hello_fit() != HelloFit::Both && !kind.is_traffic()
                }
                Policy::Planned => plan.outbound(kind) == Path::Auxiliary,
            };
            (true, aux, packet)
        } else if let Some((dest, packet)) = net.to_clients.pop_front() {
            assert!(dest == home || dest == helper);
            (false, dest == helper, packet)
        } else if matches!(fault, Fault::DropOnce(_)) && !retried && row.dropped > 0 {
            retried = true;
            net.now += net.timers.handshake_retransmit_initial;
            net.start(0);
            continue;
        } else {
            break;
        };
        let kind = message_type(&packet);
        row.challenged |= kind == MessageType::CookieReply;
        if aux {
            assert!(!kind.is_traffic());
            row.auxiliary_bytes += packet.len();
        }
        let limit = if aux { WIDE } else { primary };
        let fits = packet.len() <= if up { limit.up } else { limit.down };
        if let Some(io) = sockets {
            assert_eq!(io.transfer(aux, up, &packet), fits, "{kind:?}");
        }
        let lost = match fault {
            Fault::None => false,
            Fault::AuxiliaryDown => aux,
            Fault::AfterHello => aux && hello_arrived,
            Fault::DropOnce(target) => target == kind && row.dropped == 0,
        };
        if !fits || lost {
            row.dropped += 1;
        } else if up {
            net.server_receives(if aux { helper } else { home }, &packet);
        } else {
            hello_arrived |= kind == MessageType::ServerHello;
            let actions = net.clients[0].tunnel.handle_datagram(&packet, net.now);
            net.apply_client(0, actions);
        }
        assert_eq!(net.server_endpoint(0), Some(home));
    }
    assert!(net.to_server.is_empty() && net.to_clients.is_empty());
    assert_eq!(net.server_delivered, [up_packet]);
    assert_eq!(net.clients[0].delivered, [down_packet]);
    row.renewed = net.clients[0].tunnel.traffic().rekeys == 1;
    assert_eq!(
        row.renewed,
        net.server_events_for(0).contains(&Event::Rekeyed)
    );
    row
}

#[test]
fn cookie_changes_which_path_can_renew() {
    let p = Capacity {
        up: 1252,
        down: 1252,
    };
    assert_eq!(p.hello_fit(), HelloFit::OrdinaryOnly);
    assert!(RenewalPlan::choose(p, None).is_none());
    assert!(RenewalPlan::choose(p, Some(p)).is_none());
    assert!(RenewalPlan::choose(Capacity { up: 31, down: 1500 }, Some(WIDE)).is_none());
    assert!(trial(p, false, Policy::Primary, None).renewed);
    let baseline = trial(p, true, Policy::Primary, None);
    assert!(baseline.challenged && !baseline.renewed);
    let planned = trial(p, true, Policy::Planned, None);
    assert!(planned.challenged && planned.renewed);
    assert_eq!(planned.auxiliary_bytes, 3692);
}

#[test]
#[ignore = "requires the isolated filter installed by scripts/renewal-lab.sh"]
fn renewal_udp_lab() {
    let p = Capacity {
        up: 1252,
        down: 1500,
    };
    for loaded in [false, true] {
        for policy in [
            Policy::Primary,
            Policy::WholeHandshake,
            Policy::ConditionalWhole,
            Policy::Planned,
        ] {
            let row = trial(p, loaded, policy, Some(&Sockets::new()));
            assert_eq!(row.renewed, !loaded || !matches!(policy, Policy::Primary));
            println!("UDP {loaded} {policy:?} {row:?}");
        }
    }
}

#[test]
#[ignore = "directional capacity grid"]
fn renewal_grid() {
    println!("up,down,loaded,policy,renewed,auxiliary_bytes,dropped,challenged");
    for up in [1100, 1151, 1152, 1235, 1236, 1252, 1267, 1268, 1452] {
        for down in [1100, 1119, 1120, 1139, 1140, 1252, 1452] {
            for loaded in [false, true] {
                for policy in [
                    Policy::Primary,
                    Policy::WholeHandshake,
                    Policy::ConditionalWhole,
                    Policy::Planned,
                ] {
                    let row = trial(Capacity { up, down }, loaded, policy, None);
                    let fits = up >= if loaded { 1268 } else { 1236 } && down >= 1140;
                    assert_eq!(row.renewed, fits || !matches!(policy, Policy::Primary));
                    println!(
                        "{up},{down},{loaded},{policy:?},{},{},{},{}",
                        row.renewed, row.auxiliary_bytes, row.dropped, row.challenged
                    );
                }
            }
        }
    }
}

#[test]
fn auxiliary_availability_matters() {
    let p = Capacity {
        up: 1252,
        down: 1252,
    };
    // During a quiet period a dead helper makes planning worse.
    assert!(run(p, false, Policy::Primary, None, Fault::AuxiliaryDown).renewed);
    assert!(!run(p, false, Policy::Planned, None, Fault::AuxiliaryDown).renewed);
    // After the hello exchange the primary can finish without the helper.
    assert!(run(p, true, Policy::Planned, None, Fault::AfterHello).renewed);
    assert!(!run(p, true, Policy::ConditionalWhole, None, Fault::AfterHello).renewed);
}

#[test]
fn a_lost_handshake_message_can_be_retried_across_two_sockets() {
    for kind in [
        MessageType::ClientHello,
        MessageType::CookieReply,
        MessageType::ServerHello,
        MessageType::ClientAuth,
        MessageType::ServerAuth,
    ] {
        let row = run(
            Capacity {
                up: 1252,
                down: 1252,
            },
            true,
            Policy::Planned,
            None,
            Fault::DropOnce(kind),
        );
        assert_eq!(row.dropped, 1);
        assert!(row.renewed, "{kind:?} {row:?}");
    }
}

#[test]
fn planner_matches_exhaustive_assignment_at_every_size_threshold() {
    // Independent v2 wire sizes. One representative per interval where
    // all packet-fit predicates are constant, including the unusable paths.
    let capacities: Vec<_> = [0, 32, 1152, 1236, 1268]
        .into_iter()
        .flat_map(|up| [0, 32, 1120, 1140].map(|down| Capacity { up, down }))
        .collect();
    for &home in &capacities {
        for &other in &capacities {
            let paths = [home, other];
            let actual = RenewalPlan::choose(home, Some(other));
            for hello_bytes in [2376, 3692] {
                let mut best = None;
                for (h, a) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                    if home.up.min(home.down) >= 32
                        && paths[h].up >= 1268
                        && paths[h].down >= 1140
                        && paths[a].up >= 1152
                        && paths[a].down >= 1120
                    {
                        let cost = h * hello_bytes + a * 2272;
                        best = Some(best.map_or(cost, |old: usize| old.min(cost)));
                    }
                }
                let chosen = actual.map(|plan| {
                    let uses_other = |kind| usize::from(plan.outbound(kind) == Path::Auxiliary);
                    uses_other(MessageType::ClientHello) * hello_bytes
                        + uses_other(MessageType::ClientAuth) * 2272
                });
                assert_eq!(chosen, best, "{paths:?}");
            }
        }
    }
}
