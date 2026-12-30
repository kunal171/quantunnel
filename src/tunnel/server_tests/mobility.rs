//! Reproduce with cargo test --release --lib mobility_sweep -- --ignored --nocapture
use super::*;

#[derive(Clone, Copy, Debug)]
enum Policy {
    Default,
    Once,
    IfQuiet,
    Twice,
    UntilDelivery,
    Recovery,
}

fn trial(policy: Policy, phase_ms: u64, outage_ms: u64, delayed: bool) -> (u64, usize) {
    let mut net = Net::connected(1);
    net.advance(Duration::from_millis(phase_ms));
    let inner = net.clients[0].inner;
    let old_packet = ipv4_packet(SERVER_INNER, inner, b"old");
    let new_packet = ipv4_packet(SERVER_INNER, inner, b"new");
    let mut old_frame = if delayed {
        let actions = net.server.handle_inner_packet(&old_packet, net.now);
        net.apply_server(actions);
        Some(net.to_clients.pop_front().unwrap().1)
    } else {
        None
    };
    let old_address = net.clients[0].address;
    net.clients[0].sent.clear();
    net.clients[0].address = address("203.0.113.10:53000");
    if matches!(policy, Policy::Recovery) {
        net.clients[0].recovery = Some(crate::tunnel::PathRecovery::new(
            net.clients[0].address,
            net.now,
        ));
    }
    let before = net.clients[0].tunnel.traffic().last_received;
    let mut recovered = None;
    // Use the same observation window even after service returns.
    for elapsed in (0..=21_000).step_by(100) {
        net.clients[0].offline = elapsed < outage_ms;
        if elapsed != 0 {
            net.advance(Duration::from_millis(100));
        }
        if elapsed == 200
            && let Some(frame) = old_frame.take()
        {
            // Already queued on the old socket before it went away.
            let actions = net.clients[0].tunnel.handle_datagram(&frame, net.now);
            if let Some(recovery) = &mut net.clients[0].recovery {
                recovery.observe(&old_address, &actions);
            }
            net.apply_client(0, actions);
            // Attribute this delivery to the old socket, never to the new one.
            net.clients[0].delivered.retain(|p| p != &old_packet);
            net.pump();
        }
        let quiet = net.clients[0].tunnel.traffic().last_received == before;
        let client = &mut net.clients[0];
        if let Some(recovery) = &mut client.recovery {
            let actions = recovery.poll(&mut client.tunnel, net.now);
            net.apply_client(0, actions);
            net.pump();
        } else if (elapsed == 0 && !matches!(policy, Policy::Default))
            || (elapsed == 1000
                && (matches!(policy, Policy::Twice)
                    || (matches!(policy, Policy::UntilDelivery) && recovered.is_none())
                    || (matches!(policy, Policy::IfQuiet) && quiet)))
        {
            let actions = net.clients[0].tunnel.notify_path_change(net.now);
            net.apply_client(0, actions);
            net.pump();
        }
        net.server_sends(inner, b"new");
        if net.clients[0].delivered.drain(..).any(|p| p == new_packet) {
            recovered.get_or_insert(elapsed);
        }
    }
    (
        recovered.expect("downlink never recovered"),
        net.clients[0].sent.iter().map(Vec::len).sum(),
    )
}

#[test]
fn delayed_old_delivery_can_suppress_a_needed_retry() {
    // The old packet also restarts the ordinary ten-second silence timer.
    assert_eq!(trial(Policy::IfQuiet, 1000, 500, true).0, 10200);
    assert_eq!(trial(Policy::UntilDelivery, 1000, 500, true).0, 1000);
    assert_eq!(trial(Policy::Recovery, 1000, 500, true).0, 1000);
    assert_eq!(trial(Policy::Twice, 1000, 500, true).0, 1000);
}

#[test]
#[ignore = "full mobility experiment"]
fn mobility_sweep() {
    println!("outage_ms,delayed,policy,p50_ms,p95_ms,max_ms,mean_client_bytes");
    for (outage, delayed) in [
        (0, false),
        (500, false),
        (500, true),
        (1500, false),
        (3500, false),
    ] {
        for policy in [
            Policy::Default,
            Policy::Once,
            Policy::IfQuiet,
            Policy::Twice,
            Policy::UntilDelivery,
            Policy::Recovery,
        ] {
            let mut times = Vec::new();
            let mut bytes = 0;
            for phase in (0..10000).step_by(100) {
                let (time, sent) = trial(policy, phase, outage, delayed);
                println!("phase,{outage},{delayed},{policy:?},{phase},{time},{sent}");
                times.push(time);
                bytes += sent;
            }
            times.sort_unstable();
            println!(
                "{outage},{delayed},{policy:?},{},{},{},{:.2}",
                times[49],
                times[94],
                times[99],
                bytes as f64 / 100.
            );
        }
    }
}

#[test]
fn a_late_poll_never_bursts_and_recovery_stops_after_three_attempts() {
    let mut net = Net::connected(1);
    let client = &mut net.clients[0].tunnel;
    let mut recovery = crate::tunnel::PathRecovery::new(1, net.now);
    for elapsed in [0, 4, 6] {
        let now = net.now + seconds(elapsed);
        assert_eq!(recovery.poll(client, now).len(), 1);
        assert!(recovery.poll(client, now).is_empty());
    }
    assert_eq!(recovery.next_timeout(), None);
    assert!(recovery.poll(client, net.now + seconds(9)).is_empty());
}

#[test]
fn recovery_saves_probes_on_success_and_falls_back_on_long_outages() {
    assert_eq!(
        trial(Policy::Recovery, 1000, 0, false),
        trial(Policy::Once, 1000, 0, false)
    );
    assert_eq!(trial(Policy::Recovery, 1000, 1500, false).0, 3000);
    assert_eq!(trial(Policy::Recovery, 1000, 3500, false).0, 9000);
}
