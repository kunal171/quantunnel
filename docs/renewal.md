# Renewing a hybrid VPN session over two paths while keeping data on one

Experimental study for Quantunnel v2, based on commit `7b5f2da`. The [earlier mobility experiment](mobility.md) asks when delivery resumes. This study asks whether a working tunnel can complete its next key renewal. A positive answer to the first question leaves the second open.

## The specific hypothesis

A second, possibly metered, route to the same server can carry just the exchanges that exceed the primary route's directional limits. With fixed socket assignments per exchange, a client can plan for an optional cookie challenge before seeing server load. It can retain the original data endpoint throughout, including during confirmation, and minimize auxiliary UDP payload bytes within this model.

### Why an ordinary health check misses the problem

The following limits come from the [v2 codecs](../crates/wire/src/messages.rs) and include Quantunnel's header. They exclude UDP and IP headers.

| Exchange | Client → server | Server → client |
|---|---:|---:|
| Ordinary hello | 1,236 | 1,140 |
| Hello with challenge, in order | 1,236 then 1,268 | 48 then 1,140 |
| Authentication | 1,152 | 1,120 |
| Empty confirmation and response | 32 | 32 |

Suppose an uplink allows 1,252 UDP payload bytes and the return path allows at least 1,140. The normal handshake fits. If the server has more than half its pending handshake slots occupied, it can request proof of address ownership. The repeated hello then exceeds the limit by 16 bytes. Small application packets can still move on the existing session. The exact interval for this distinction is 1,236 through 1,267 uplink bytes inclusive.

### Algorithm and scope of the minimum

1. Require capacity for confirmation on the primary in both directions.
2. Assign the entire hello exchange to the primary if it fits even with the cookie. Otherwise require an approved auxiliary socket that fits. Keep the initial hello, optional retry and all retransmissions together. A cookie is bound to its source.
3. Independently assign authentication to the primary if both messages fit. Otherwise require the auxiliary.
4. Send all traffic frames, including the first protected confirmation, over the primary. Quantunnel replies to a handshake message at its source and installs the endpoint from the confirming frame. No server, crypto, wire-format or timer changes are required.

There are only four assignments of two indivisible exchanges to two paths. Under static capacities, no loss, and a requirement to handle either server load state, each exchange that cannot fit the primary must incur its entire auxiliary cost. Sending any additional exchange on the auxiliary only adds positive cost. The rule attains that lower bound. The [independent enumeration test](../crates/tunnel/src/tunnel/server_tests/renewal.rs) checks 400 pairs of capacity classes with both cost schedules. This argument does not cover adaptive replanning, network billing, energy costs, packet loss or latency.

An important limitation follows from the sizes. A path carrying the largest hello exchange also fits authentication. Splitting saves secondary traffic and shortens dependence on that route. It cannot combine two paths that both lack sufficient capacity for the hello.

## Measurements

The [experiment](../crates/tunnel/src/tunnel/server_tests/renewal.rs) drives real Rust endpoints with generated identities. Each trial establishes a session before imposing limits, advances the virtual clock to the first rekey, and sends a small inner packet each way during renewal. Three other clients awaiting responses occupy three of four pending slots for the loaded condition. The test checks both endpoints' rekey results, both inner deliveries, no auxiliary traffic frames, and an unchanged server-side data endpoint after each processed datagram.

The [504-row CSV](renewal-results.csv) covers nine uplink limits × seven downlink limits × two server conditions × four policies. A 1,500-byte auxiliary UDP payload ceiling deliberately fits every exchange. Rows record completion before a timed retry. A missed exchange is an incomplete first attempt, not a permanent disconnect. The boundary-heavy grid measures behavior at thresholds, not probabilities for Internet users.

| Policy | First renewals completed | Total auxiliary UDP payload bytes |
|---|---:|---:|
| Primary only | 21 / 126 | 0 |
| Always move both exchanges | 126 / 126 | 668,556 |
| Move both only if the primary cannot guarantee both hello forms | 126 / 126 | 604,884 |
| Plan each exchange separately | 126 / 126 | 473,108 |

Planning saved **21.8%** of auxiliary payload bytes against the conditional whole-handshake policy across this grid. In 58 cases it moved only the hello exchange, saving exactly 2,272 bytes each. Total handshake payload across both paths was unchanged for successful runs under the same load. Headers, provisioning, radio wakeups and retransmissions are outside that accounting.

### Linux UDP replication

[The script](../scripts/renewal-lab.sh) creates a disposable network namespace. Two distinct loopback source addresses reach one server socket. An nftables input rule drops primary UDP packets with UDP length above 1,260 bytes. This emulates a payload ceiling without depending on IP fragmentation behavior. Initial setup and the three pending clients use the in-memory harness. During renewal each datagram goes through UDP and is checked for exact bytes and observed source before processing. The clock remains virtual.

| Server | Primary only | Conditional whole handshake | Planned |
|---|---|---:|---:|
| Quiet | Completed, 0 auxiliary bytes | 4,648 bytes | 2,376 bytes |
| Challenging | Incomplete | 5,964 bytes | 3,692 bytes |

The eight runs included the unconditional whole-handshake control as well. The kernel counted one dropped IPv4 packet of 1,296 bytes. With a challenge, planning reduced auxiliary payload by **38.1%** versus moving both exchanges. With a quiet server the primary alone would have cost zero. The conservative plan paid 2,376 bytes for readiness.

### Failure controls

- With a dead auxiliary from the start and a quiet server, a 1,252-byte primary succeeded alone while the planned renewal stalled.
- With the auxiliary disappearing immediately after ServerHello, the planned renewal completed on that same primary. Moving both exchanges stalled.
- Under challenge, dropping the first occurrence of ClientHello, CookieReply, ServerHello, ClientAuth or ServerAuth in separate simulations allowed completion after a timed retry. This covers five single losses, excluding loss of the cookie-bearing retry itself.

## Related work and claim boundary

- [Lafourcade et al., USENIX Security 2025, Table 8](https://www.usenix.org/system/files/usenixsecurity25-lafourcade.pdf#page=15) compare handshake sizes for hybrid and post-quantum WireGuard designs. Large handshake messages are an established concern.
- [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-1) discusses large post-quantum payloads and additional IKEv2 exchanges. [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) specifies IKEv2 fragmentation. Our experiment carries intact datagrams.
- [MOBIKE](https://www.rfc-editor.org/rfc/rfc4555.html), [Multipath QUIC](https://www.rfc-editor.org/rfc/rfc10069.html), and [US12113773B2](https://patents.google.com/patent/US12113773B2/en) establish prior work on mobility and path selection. [QUIC-HOA](https://ieeexplore.ieee.org/document/10900944/) studies proactive handover.

The narrower candidate contribution is the joint rule for cookie-bound hello placement, independent authentication placement and primary-only confirmation during a live hybrid rekey, evaluated against an equal-readiness baseline. The sources reviewed did not establish an exact match. The search covered public papers, standards and selected patent records using terms around multipath handshakes, VPN rekey path selection, MTU, cookies and split control/data traffic. It cannot establish first use, patentability or freedom to operate.

## Integration and further validation

The experimental [Tokio driver](../book/src/sdk/event-loops.md#experimental-two-socket-renewal) implements planned routing for renewals after it observes session establishment or rekey. It keeps retries on the assigned socket until attempt timeout. The next attempt uses the primary. A receive error on the auxiliary disables it for the run. This behavior is separate from the first-attempt measurements above. Run `cargo test --locked --test tunnel_loopback renewal_` to exercise the driver.

The [SDK planner](../crates/tunnel/src/tunnel/renewal.rs) is opt-in. Supply conservative directional UDP capacities after encapsulation overhead. Use two authorized sockets connected to the same pinned server and feed both into the same client. Freeze one plan for an attempt. Use the decoded message type of locally produced send actions only. A missing plan means no guaranteed fit under these assumptions. It should never trigger disabling cookies, reducing cryptographic protection or sending plaintext. The Linux client and daemon use this driver only with an explicit [local renewal configuration](../book/src/guide/configuration.md#selective-multipath-rekeying).

The auxiliary leaks timing and can link the two source addresses. Routes must respect the deployment's firewall and kill-switch policy. A fit estimate does not prove reachability. The planner provides no path discovery, path validation, automatic fallback or independent security assurance. Before enabling it by default, test distinct physical networks, asymmetric latency, stale estimates, NAT rebinding, relay policies and real metered costs. Compare conservative placement against retrying on an alternate path at a fresh attempt boundary. Record whether the renewal finishes before hard expiry.

### Checking the SDK counters on loopback

Run `cargo test --locked --test tunnel_loopback renewal_ -- --nocapture`
five times. The following results were identical across all five runs on
Linux x86-64 with Rust 1.100.0 in the debug profile. Each case starts with
a primary handshake and injects an application packet during renewal.
The server independently sums UDP payload lengths by socket address.
The test checks those sums against the client snapshot, requires delivery
and renewal, and checks that the data endpoint stays on the primary.

| Primary upload limit (bytes) | Secondary exchanges | Sent (bytes) | Received (bytes) | Fallbacks |
|---:|---|---:|---:|---:|
| 1452 | None | 0 | 0 | 0 |
| 1252 | Hello | 1236 | 1140 | 0 |
| 1100 | Hello and authentication | 2388 | 2260 | 0 |
| 1252 | Hello, all requests discarded at server | 8652 | 0 | 1 |

Primary download limit was 1252 bytes and both secondary limits were 1452.
These limits are planner inputs. Loopback still lets the primary carry a
fresh handshake after the two-second attempt deadline. The loss case
spent seven hellos before recovery, so retry timing can dominate secondary
cost. Retry counts can vary with scheduling. These checks measure socket
accounting without a cookie challenge or distinct physical links. They
cannot estimate field savings or success on a genuinely constrained primary.

### Linux client on two virtual links

The [namespace lab](../scripts/renewal-linux.sh) creates two veth pairs to
a single pinned server in an isolated network namespace. It runs the Linux
CLI, TUN devices and a full-tunnel kill switch with the default timers.
The primary payload estimate is 1252 bytes in each direction and the
secondary estimate is 1452. The inner MTU is 1200. The test checks that
unrelated sockets cannot use either VPN firewall exception. It sends
a ping through the tunnel about once a second, reads the status socket
and counts secondary datagrams by message type at the server.

| Secondary condition | First confirmed rekey at client uptime | Secondary hellos | Sent / received UDP payload bytes | Fallbacks |
|---|---:|---:|---:|---:|
| Available | 120 s | 1 | 1236 / 1140 | 0 |
| Server drops all secondary hellos | 150 s | 6 | 7416 / 0 | 1 |

One local Linux x86-64 debug run per condition. Both completed before the
180 s hard expiry. The server reported the primary endpoint after renewal.
It observed no other client message types on the secondary port. All sampled
pings succeeded. The loss run paid the full 30 s attempt timeout.
These are functional checks with second-resolution polling. The lab
does not constrain link MTUs, force cookies, measure radio costs or
represent two independent physical providers. It exercises an available
primary that can carry the fallback.

Run on Linux with TUN, network and mount namespace support, iproute2,
iputils, nftables and Python 3. Unprivileged runs need user namespaces.

```sh
cargo build --locked -p quantunnel
scripts/renewal-linux.sh target/debug/quantunnel normal
scripts/renewal-linux.sh target/debug/quantunnel loss
```

## Reproduction

Run the following from the repository root. The UDP experiment needs Linux, iproute2, nftables and permission to create a network namespace.

```sh
cargo test --locked -p quantunnel-tunnel --lib tunnel::server_tests::renewal
cargo test --release --locked -p quantunnel-tunnel --lib renewal_grid -- --ignored --nocapture
scripts/renewal-lab.sh
```
