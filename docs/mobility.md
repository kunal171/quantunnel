# Recovering a quiet VPN client after a network change

Experimental SDK work on top of Quantunnel revision `7b5f2da`. The shipping CLI and desktop application do not automatically invoke it.

## Research question

A device receives alerts from a server but sends no application traffic. The device moves to another network. How quickly can it receive a **fresh inner IP packet** without starting another hybrid handshake or shortening the normal ten-second keepalive interval for every client?

Quantunnel already updates the server's destination on a newest authenticated current-session frame. The missing input is a reason for a quiet client to send one. A further complication arises when a packet that was waiting on the old socket reaches the event loop after the move. It is legitimate traffic and resets the normal silence timer, even when the server still sends to the old address.

## Prior work and scope

[WireGuard roaming](https://www.wireguard.com/#built-in-roaming) learns endpoints from authenticated traffic. [MOBIKE](https://www.rfc-editor.org/rfc/rfc4555.html) describes mobility signaling for IKEv2. [QUIC-HOA](https://ieeexplore.ieee.org/document/10900944/) studies the limitations of waiting for application traffic and loss detection during handover. [mQUIC](https://research.knu.ac.kr/en/publications/mquic-use-of-quic-for-handover-support-with-connection-migration-/) uses local network information to initiate migration. These precedents rule out a broad originality claim for proactively announcing a move.

The contribution here is a reproducible comparison of retry cancellation rules for a receive-only Quantunnel workload, including a delayed delivery counterexample and a bounded implementation. It makes no claim of new cryptography, priority over all prior work, independent review or superiority to another VPN. Unlike [QUIC path validation](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2), these probes do not provide a challenge tied to a particular path.

## SDK integration

1. When a trusted local event changes the outgoing socket, give the new socket a distinct generation number. Replace the previous recovery object with `PathRecovery::new(generation, now)`. Keep the same client and pinned server. Ignore duplicate local notifications.
2. Immediately call `recovery.poll(&mut client, now)` and transmit its actions from the selected socket. Continue servicing the earlier of the endpoint and recovery deadlines, servicing both when due. Polling late moves the next retry relative to the actual poll.
3. For each received datagram, call `client.handle_datagram`, then `recovery.observe(&receiving_generation, &actions)` before consuming the actions. Tag queued input at receipt. Using the currently selected generation for every packet defeats the distinction. If attribution is unavailable, skip observation and allow all three attempts.
4. When recovery has no deadline, discard it. A new move replaces the schedule. Callers needing one announcement can use `ClientTunnel::notify_path_change` directly.

The schedule allows one hint at 0, 1 and 3 seconds. These are engineering choices. The endpoint limits extra emissions to one per second across moves and skips them when a regular probe is due or a confirmed session is unavailable. Each emission is a fresh existing keepalive. The hint itself leaves liveness, session expiry and rekey timing untouched. An authenticated response still has its normal effect. A delivered packet on the selected socket cancels remaining hints. This saves traffic but cannot establish bidirectional reachability. With no inner traffic even a working path may use all three hints. Observers could infer change timing from the extra traffic.

## Experiment

The [harness](../crates/tunnel/src/tunnel/server_tests/mobility.rs) runs actual client and server state machines with fresh identities, a virtual clock, zero propagation delay and default timers. Each trial moves the client to a new address at one of 100 phases from 0 to 9,900 ms after establishment in 100 ms steps. A two-way outage drops traffic before the specified recovery instant. The delayed case also delivers one previously queued old-socket frame at 200 ms. Due timers run before hints, followed by a fresh server packet every 100 ms starting at the move. Only delivery of the new payload counts. No client application traffic is sent.

Six policies × five conditions × 100 phases give 3,000 trials. **Default** uses existing timers. **Once** sends one hint. **IfQuiet** retries at 1 s only if the authenticated receive timestamp is unchanged. **Twice** always retries. **UntilDelivery** skips that retry on new-path delivery. **Recovery** uses the SDK schedule with the additional 3 s opportunity.

| Outage | Queued old packet | Default p95 | IfQuiet p95 | UntilDelivery p95 | Recovery p95 | Mean client bytes, default → recovery |
|---|---|---:|---:|---:|---:|---:|
| None | No | 9.5 s | 0 s | 0 s | 0 s | 67.20 → 96.00 |
| 500 ms | No | 9.9 s | 1 s | 1 s | 1 s | 67.20 → 129.60 |
| 500 ms | Yes | 10.2 s | 10.2 s | 1 s | 1 s | 64.64 → 128.64 |
| 1.5 s | No | 10.9 s | 10.9 s | 10.9 s | 3 s | 67.20 → 132.80 |
| 3.5 s | No | 12.9 s | 12.9 s | 12.9 s | 12.9 s | 67.20 → 163.20 |

[All results](mobility-results.csv) use nearest-rank percentiles over the phase grid. Bytes count client UDP payloads emitted over 21 seconds including drops, ordinary probes and responses, excluding initial setup, IP/UDP headers and server traffic. Zero means delivery in the same simulation tick. The phase grid is deterministic and supplies no estimate of real-world prevalence.

**What changed the design.** At 500 ms outage the initial probe is lost. The queued packet at 200 ms makes the client appear active until 10.2 s. Looking only at that activity suppresses the 1 s retry. Tracking where delivery occurred preserves the retry. When the route works immediately, this rule saves 32 client bytes versus always sending twice. At 3.5 s all attempts miss and cost 96 additional bytes with no benefit. A future field trial should compare triggering on route readiness with triggering on the first change notification.

## Reproduce

```sh
cargo test --release --locked -p quantunnel-tunnel --lib mobility_sweep -- --ignored --nocapture
cargo test --locked -p quantunnel-tunnel --lib tunnel::server_tests
cargo test --locked --test tunnel_loopback a_silent_client_can_receive_on_a_new_udp_socket
```

The loopback test changes real UDP ports, discards the first probe and waits for a retry before a server push. A separate simulated test moves during a lost rekey initiation and checks delivery before and after rekey. Neither test measures radio handover. The next validation step is paired physical Wi-Fi and cellular trials with independent timing of local notification, route readiness, first delivery, loss, uplink cost and rekey completion. Include long outages, repeated moves, underlay delay, idle workloads and false notifications before choosing production defaults.
