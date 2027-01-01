# Quantunnel

*A self-hosted Linux VPN and embeddable Rust tunnel*

**Technical white paper · Draft 0.4 · December 2026**

The historical deployment baseline is [commit 87ae421](https://github.com/kunal171/quantunnel/commit/87ae42188e010b5b16c2cbad79ce16edcd8c3e30). Sections 6–10 distinguish the deployment observations from the later SDK experiments and identify the exact replication snapshot.

### Abstract

Quantunnel connects enrolled Linux devices through a self-hosted server using encrypted IP packets over UDP. It can provide access to private services or serve as a device’s default internet route. Its custom handshake combines X25519 with ML-KEM-768 to address the risk that traffic recorded today could be decrypted using future quantum capabilities. The same tunnel implementation powers the command line, the Linux desktop application, and a Rust SDK with an I/O-independent protocol core. This paper describes the design goals, deployment model, and validation completed to date. The protocol and implementation await independent security review.

## 1. Problem and design goals

A small team or individual operating a private network needs a way to enroll devices, apply routing policy, and revoke access without rebuilding the network around each change. Quantunnel places those decisions with the operator of a shared server. Each enrolled device has a pinned public identity and an explicit set of permitted tunnel addresses.

Three goals guide the implementation.

- **Hybrid key establishment.** Incorporate a post-quantum key encapsulation mechanism alongside classical key agreement using existing Rust implementations.
- **Operable Linux networking.** Support installation, device enrollment, DNS and routing policy, recovery after disconnection, and inspection of running tunnels.
- **Reusable protocol state.** Let Rust applications drive the same tunnel logic with their own event loop and packet transport.

## 2. System architecture

| Component | Responsibility |
|---|---|
| Protocol core | Consumes datagrams, inner packets, and timestamps. Returns actions to send datagrams, deliver packets or report events. The caller reads the next deadline with `next_timeout()`. |
| Tokio runtime | Drives a client or server endpoint over UDP and a packet device, with a single task owning the endpoint’s mutable state. |
| Linux networking | Creates TUN interfaces and applies route, DNS, and firewall policy. |
| Daemon and user interfaces | The privileged daemon manages connections. Authorized users control it through a local Unix socket from the CLI or desktop app. |
| Rust SDK | Exposes a complete Linux tunnel, an event loop with a caller-supplied socket and packet device, and the protocol state machines directly. |

On a client, packets selected by the operating system’s routing policy enter the TUN interface. The runtime hands them to the protocol core and sends the resulting datagrams to the server. The server checks that a received packet’s source address belongs to the authenticated peer’s permitted addresses before delivering it to the network stack. On the return path, the inner destination address selects the peer. The [architecture guide](architecture.md) describes the component interfaces and lifecycle in detail.

## 3. Protocol and trust model

Quantunnel uses long-term public identities containing X25519 and ML-KEM-768 public keys. The client pins the server’s identity, and the server enrolls each client’s identity. The handshake combines ephemeral and identity-bound contributions, uses HKDF-SHA-256 for key derivation, and uses ChaCha20-Poly1305 for authenticated encryption. The protocol includes key confirmation, replay protection, and periodic rekeying. An authenticated client can change its network address during a session. The [protocol specification](protocol.md) gives the message sequence and wire format.

In the device-generated enrollment workflow, the device generates its private key and sends its public identity to the administrator. The administrator verifies the device identity with its owner and returns a public enrollment file containing network settings and the server identity. The user must authenticate the source of that file through a trusted channel. The join command checks that the local key matches the enrolled device identity. The legacy invite workflow puts the device private key in the invite and requires confidential delivery. Administrators can revoke peers while the server runs or enroll peers for a limited time. [Enrollment guide](../book/src/guide/invites.md)

The security design assumes trusted endpoints, correct initial identity pinning and a trusted server operator. An active server impersonator can learn the connecting device’s identity ID. Resolving a server hostname before connection can also disclose that name to the DNS resolver. In full-tunnel mode, the server forwards traffic after removing tunnel encryption. Application protocols such as HTTPS still determine protection beyond the VPN server. The security of the custom protocol remains subject to independent review. [Security properties and limits](../book/src/reference/security.md)

### 3.1 Threat model

Let C be an enrolled client and S its pinned server. A second enrolled client B may be malicious. The network adversary can observe both paths, record ciphertext for future analysis, originate traffic, impersonate addresses, and delay, drop, modify, duplicate or reorder packets. B knows its own keys and can choose inner addresses. The assets are the contents of inner packets between C and S, private keys, the binding between an identity and its allowed addresses, and the integrity of local routing policy.

We assume uncompromised C and S, trusted administrators, an authenticated enrollment channel, correct pins and address assignments, a working system random source, and correct platform and cryptographic implementations. The host OS and privileged daemon enforce policy. A hostile resolver may observe or redirect a lookup. An address returned by DNS supplies no identity assurance.

An adversary controlling delivery can prevent progress indefinitely. We make no guarantee against endpoint compromise, implementation side channels, operator inspection of forwarded traffic, traffic analysis or cross-path correlation. **An active server impersonator can learn the connecting device's identity ID. Preconnection DNS resolution can reveal the server hostname.** The second route can also link two network addresses to one device.

### 3.2 Security properties and evidence

| Intended property | Evidence available | Limit of that evidence |
|---|---|---|
| Only enrolled peers should exchange protected inner packets | The client pins S, the server checks enrollment, and both perform confirmation. [Handshake code](../crates/handshake/src/) | No published proof of mutual authentication or identity privacy for this handshake. |
| A packet delivered under B's identity should have a source in B's allowed networks | [Server tests](../crates/tunnel/src/tunnel/server_tests.rs) exercise address ownership and delayed or replayed frames | Selected executions cannot cover every interleaving, policy error or implementation defect. |
| Session traffic should remain confidential against later analysis of recordings | Hybrid key establishment is a design goal. [Protocol description](protocol.md) | Passing tests cannot establish post-quantum confidentiality, forward secrecy or the security of the composition. |
| User data and confirmation should stay on the primary during planned renewal | [UDP loopback tests](../tests/tunnel_loopback.rs) check socket sources and the server endpoint | Separate ports do not establish physical interface separation or operating-system leak protection. |
| Selected traffic should stay inside the tunnel during failure | Section 6 reports one direct DNS experiment | The result applies to the tested rule set, traffic type and observation windows. |

No security property of the complete protocol is claimed as formally established. Section 9 describes a narrower result about scheduling.

### 3.3 Protocol comparison

| Design | Key establishment and deployment | Comparison with this work |
|---|---|---|
| [WireGuard](https://www.wireguard.com/protocol/) | Noise-based handshake with Curve25519 and an optional preshared key for an IP tunnel | Roaming and periodic key replacement already exist. |
| [Rosenpass with WireGuard](https://rosenpass.eu/about/) | A separate key exchange supplies preshared keys to WireGuard | Quantunnel carries hybrid establishment inside its own handshake. |
| [Hybrid TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html) | X25519MLKEM768 is a hybrid key agreement group. TLS authenticates peers separately. | The primitive pairing has precedent. TLS protects a connection and leaves IP routing to the embedding system. |
| [IPsec with IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html) | Multiple exchanges can establish keys. [IKE fragmentation](https://www.rfc-editor.org/rfc/rfc7383.html) addresses large messages. | Quantunnel schedules intact exchanges across sockets. |
| Quantunnel v2 | Pinned identities, a custom hybrid exchange and encrypted IP traffic over UDP | The experiment measures secondary payload cost when the server may request a cookie. |

This is a comparison of architecture. No cross-protocol security ranking, latency benchmark or claim of first use follows from it.

## 4. Deployment and traffic policy

A split tunnel routes selected address ranges into the private network. A full tunnel installs routes covering IPv4, subject to more specific routes on the host. When configured, the DNS policy directs `systemd-resolved` to use the specified resolvers through the tunnel. Without that policy, the system retains its existing resolver settings.

A full tunnel can carry IPv6 when the client has a tunnel IPv6 address and the server’s allowed ranges include `::/0`. By default, Quantunnel blocks direct IPv6 outside the tunnel. The optional kill switch uses nftables to restrict outbound traffic during a connection, while reconnecting and after a crash. It permits the server’s UDP endpoint, loopback, the tunnel interface and DHCP. Enabling `allow_lan` also permits private and link-local IPv4 ranges. These rules take effect at tunnel startup and a clean disconnect removes them. [Full-tunnel guide](../book/src/guide/full-tunnel.md)

Operators can run the service through systemd with readiness notifications and a watchdog. The daemon can restore connections after reboot. Debian and RPM packages and a static CLI build support a range of Linux deployments. The desktop application provides connection status and a tray menu. [Installation guide](../book/src/guide/install.md)

## 5. Validation and evidence

| Evidence | Scope |
|---|---|
| Unit, simulation, and loopback tests | Configuration, protocol state transitions, loss and retransmission, real UDP transport, and the daemon control interface. |
| Linux integration checks | TUN interfaces, routing, nftables, systemd, and package installation in CI. |
| Fuzz workflow | Bounded runs for wire decoding, invite parsing and round trips, and handshake behavior under simulated delivery and timer changes. |
| In-process benchmark | Measures handshake and rekey processing time and packet throughput in memory. WAN throughput and latency require separate measurements. |

For the baseline, the [workspace CI](https://github.com/kunal171/quantunnel/actions/runs/49773700275) and [fuzz workflow](https://github.com/kunal171/quantunnel/actions/runs/49773700410) passed. For the earlier deployment study, local runs of `cargo test --workspace --locked` and `scripts/e2e.sh target/debug/quantunnel` passed 661 tests and 203 checks respectively. The latter uses isolated Linux network namespaces. The project has yet to document an independent security assessment or publish real-world performance results.

## 6. Research applied to the Linux implementation

### Concurrent enrollment and revocation

Suppose one administrator removes a laptop while another enrolls a phone. Both could read the same list of devices. Replacing the entire file in one step prevents a reader from seeing half a file, yet the second writer could still publish a list that includes the laptop. The configuration could then refer to a public key the first administrator already deleted.

For enrollment and revocation, the CLI, daemon and SDK use the same [peer management code](../crates/daemon/src/invite.rs). It takes an exclusive advisory lock on the configuration directory before reading the peer list. The directory remains in place when a new configuration replaces the old file. It also covers servers that share the same directory of peer keys. A competing edit receives a busy response and can retry against current state. The CLI holds the lock while saving the invite and rolling back a failed save. This coordination depends on all writers taking the lock. A text editor or older binary can bypass it. [Rust file locking](https://doc.rust-lang.org/std/fs/struct.File.html#method.try_lock) · [Linux flock](https://man7.org/linux/man-pages/man2/flock.2.html)

In one local trial, twelve CLI processes started together against a disposable configuration. Eleven enrolled distinct devices and one revoked an existing peer. Eleven requests returned busy and were retried sequentially. The final configuration passed `quantunnel check`, contained eleven distinct client addresses and excluded the retired peer. This trial exercised contention on a single Linux host.

### Ordering file updates

Pillai and colleagues found that applications depend on filesystem-specific persistence ordering. Mohan and colleagues showed how short operation sequences can expose crash behavior. Both results motivate checking the boundaries between a peer key, its configuration entry and the directory that names each file. [Pillai et al., OSDI 2014](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai) · [Mohan et al., OSDI 2018](https://www.usenix.org/conference/osdi18/presentation/mohan)

The [file replacement code](../crates/daemon/src/persistence.rs) uses the Rust `tempfile` crate to create a fresh staging file in the destination directory for peer configuration and daemon state. It syncs file contents before atomic replacement and requests a directory sync afterward. The ordering depends on the operation. [NamedTempFile persistence](https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html#method.persist) · [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html)

| Operation | Order of changes |
|---|---|
| Enroll | Sync the public key and its directory entries before publishing the configuration that names it. A failed final directory sync raises a warning and preserves the referenced key. |
| Revoke | Publish the configuration without the peer and sync the containing directory before removing the managed public key. If this sync fails, report the uncertainty and retain the key. |
| Remember connections | Write the complete network list with owner-only permissions and replace the previous state file. |

These operations assume administrator-controlled directories on a local Linux filesystem. A crash between files can leave an unused key, and a configuration can become visible before the client receives its invite. Regression tests cover failed saves, competing edits, private file modes and pre-existing temporary names. Power-loss testing across filesystems remains open.

### Direct DNS traffic during tunnel failure

Ramesh and colleagues observed DNS leakage during tunnel failures in their VPNalyzer study. Their finding motivated a check at the receiving end of the network link, where the test can distinguish a transmitted query from a local send attempt. [Ramesh et al., NDSS 2022](https://www.ndss-symposium.org/ndss-paper/auto-draft-244/)

The [Linux integration test](../scripts/e2e.sh) uses two network namespaces linked by a virtual Ethernet pair. At each stage it attempts to send an IPv4 DNS query for `probe.test` to UDP port 53 at the VPN server’s outer address. That address has an explicit route outside the tunnel so that the encrypted transport can reach it. An nftables counter on the receiving interface counts UDP packets to that address and port. Each row reports the change in the counter after one attempt and a 200 ms wait.

| Client state | Direct queries observed in one local run |
|---|---:|
| Before connecting | 1 |
| Connected with kill switch | 0 |
| After forced client termination | 0 |
| Reconnected | 0 |
| After clean disconnect | 1 |

The two positive controls show that the receiver could observe a query when direct traffic was permitted. The blocked states showed no arrivals on this path. The test bypasses the system resolver. Resolver selection, TCP DNS, encrypted DNS, IPv6 and short transition windows require separate measurements.

### Receive-only clients changing networks

A [follow-up SDK experiment](mobility.md) examines a client that moves while the server is sending and the client has no application data to send. It compares six policies across 3,000 simulated trials. With a 500 ms outage and one queued packet from the previous socket, the 95th percentile time to fresh delivery fell from 10.2 seconds to 1 second using bounded probes that stop on delivery on the new socket. With a 3.5 second outage, the probes added traffic without improving recovery. This opt-in experiment extends the baseline described above. Physical network validation remains open.

### Renewing over two routes

A second [SDK study](renewal.md) found a condition where a live session carries small packets and an ordinary renewal fits, yet a cookie challenge pushes the repeated hello over the uplink limit. The experimental client planner can put the hello exchange on a second authorized socket while keeping confirmation and user data on the primary. Across 504 boundary tests it used 21.8% fewer secondary UDP payload bytes than moving both exchanges whenever the primary could not accommodate a challenge. Both policies completed all 126 cases with a working secondary route. A Linux loopback filter reproduced the size boundary. A dead secondary can make the conservative planner worse than using the primary alone. This experiment leaves the wire format and cryptographic protocol unchanged.

## 7. Multipath renewal algorithm

Use directional UDP payload capacities in bytes, excluding IP and UDP headers. For path p, define fit(p, u, d) to mean that the uplink carries at least u and the downlink at least d. The caller supplies these estimates. The planner does not discover the path MTU.

1. Require fit(primary, 32, 32) for protected confirmation. Check the application packet size separately.
2. Choose the primary for the hello exchange if fit(primary, 1268, 1140). Otherwise require the same fit on an authorized secondary. Keep the initial 1,236-byte hello and any cookie retry on the same socket.
3. Apply the same preference independently to authentication with limits (1152, 1120). If either exchange has no suitable path, return no guaranteed plan.
4. Retain the assignments during retransmissions. Send confirmation and data on the primary. A timed-out attempt ends before the experimental driver starts a fresh primary attempt.

The [planner](../crates/tunnel/src/tunnel/renewal.rs) takes constant time and space for two paths and two exchanges. It minimizes secondary UDP payload for fixed assignments under accurate static limits, a working secondary, no loss and a requirement to fit either load state. It does not minimize elapsed time, billing or energy.

## 8. Experimental methodology and statistical analysis

The replication host ran Ubuntu 26.04.1 LTS, Linux 7.0.0-48-generic on an AMD Ryzen 5 5600X with 12 logical CPUs and approximately 30 GiB RAM. The experiments used Rust 1.100.0, Cargo 1.100.0, a locked release build and default tunnel timers. The server load fixture limits pending sessions to four. The grids use a virtual clock and zero propagation delay. No random network seed is used. The protocol obtains fresh keys from system randomness. No private keys are retained for replication.

Each grid cell has one observation per run. Two successive verification runs reproduced every stored row. Repetitions check determinism and do not add independent network samples. Earlier enrollment and DNS observations in section 6 are separate single-host trials. Their hardware and raw traces were not recorded here.

### Delivery distribution

Each condition covers 100 equally weighted move times from 0 through 9,900 ms at 100 ms intervals for each of six policies. The server offers a fresh packet every 100 ms. The endpoint must deliver the new payload. An old queued packet is excluded. Each triplet below gives the median, 95th percentile and maximum in seconds using nearest ranks 50, 95 and 100.

| Outage | Default | Bounded recovery |
|---|---|---|
| None | 5.0 / 9.5 / 10.0 | 0 / 0 / 0 |
| 0.5 s | 5.4 / 9.9 / 10.4 | 1 / 1 / 1 |
| 0.5 s with delayed old delivery | 10.2 / 10.2 / 10.2 | 1 / 1 / 1 |
| 1.5 s | 6.4 / 10.9 / 11.4 | 3 / 3 / 3 |
| 3.5 s | 8.4 / 12.9 / 13.4 | 8.4 / 12.9 / 13.4 |

A zero means the same simulation tick. Delivery is observed at 100 ms intervals. These measurements cannot resolve sub-tick timing or predict the distribution of physical handovers.

### Renewal distribution and uncertainty

Each policy faces the same 9 uplink limits × 7 downlink limits × 2 load states. Completion means both endpoints renewed before a timer retry. In 58 of 126 paired conditions the planner saved 2,272 secondary bytes against conditional whole-handshake migration. The other 68 tied. The median saving per condition is zero. Aggregate savings are 131,776 of 604,884 bytes, or 21.8%. They change to 24.9% for quiet cases alone and 19.4% for challenged cases alone. These figures describe sensitivity to the workload mix. Total handshake payload on both paths combined was unchanged for successful exchanges under the same load.

The grids deliberately oversample size boundaries. There is no sampling model for field frequencies, so a population confidence interval would be misleading. Future field tests should pair policies on the same device and route pair, randomize their order, retain failures and estimate uncertainty across independent sessions.

### Negative results

At 3.5 seconds of outage, all extra recovery probes missed. The client spent 96 more bytes without improving recovery. On a quiet server a 1,252-byte uplink can renew directly, while a planner using an unavailable secondary can stall. When neither route accommodates a challenged hello, splitting cannot help. A fallback attempt may still miss hard expiry. The tests do not establish continuous availability.

## 9. Formal verification status

The published [finite scheduling model and exhaustive test](../crates/tunnel/src/tunnel/server_tests/renewal.rs#L310) enumerate all four assignments of hello and authentication to two paths. The representatives for uplink capacity are {0, 32, 1152, 1236, 1268} and for downlink {0, 32, 1120, 1140}. Fit predicates stay constant between thresholds. This gives 20 path classes and 400 ordered pairs. Each pair is checked under both hello cost schedules.

For each feasible assignment, secondary cost is the sum of the exchanges assigned there. Hello costs 2,376 or 3,692 bytes and authentication costs 2,272. Every exchange that cannot fit the primary must contribute its cost. The planner moves exactly those exchanges, attaining this lower bound. The test compares the returned cost or absence of a plan with enumeration. Packet routing is tested separately.

This bounded argument covers the stated cost model only. It excludes timers, loss, adversarial input, cryptographic operations and OS routing. No machine-checked security proof of the handshake is available. Independent review and a separate protocol model remain open.

## 10. Reproducibility

The [replication snapshot](https://github.com/kunal171/quantunnel/tree/4a3580a88e854db9579dc50610636992297b34a8) adds per-phase reporting to the [SDK implementation](https://github.com/kunal171/quantunnel/commit/f183d784eddbcf48f22214e12a5ae525c67ace09). For the historical experiment, use the snapshot in a separate checkout. Use the current branch for deployment and dependency updates.

- [Mobility observations](mobility-trials.csv), [summary](mobility-results.csv) and [test harness](../crates/tunnel/src/tunnel/server_tests/mobility.rs)
- [Renewal observations](renewal-results.csv), [test harness](../crates/tunnel/src/tunnel/server_tests/renewal.rs) and [Linux UDP lab](../scripts/renewal-lab.sh)

Run from the repository root with Bash and Rust. The last command also needs Linux network namespaces, iproute2 and nftables.

```bash
scripts/reproduce-studies.sh
cargo test --locked -p quantunnel-tunnel --lib planner_matches_exhaustive_assignment_at_every_size_threshold
cargo test --locked --test tunnel_loopback renewal_
scripts/renewal-lab.sh
```

The [replication script](../scripts/reproduce-studies.sh) compares generated CSVs with the stored observations. The UDP lab uses two loopback addresses and a kernel size filter. It does not emulate radio transitions.

## 11. Cryptographic agility

Version 2 fixes the algorithms and message encodings. Operators cannot replace a primitive through configuration. A proposed migration would assign an incompatible suite a new version, document identity and enrollment changes, publish interoperability vectors and require independent review before deployment. Operators would provision supported versions explicitly, test coexistence and retirement, and reject silent fallback. The migration mechanism has not been implemented.

## 12. Application integration

An embedded telemetry gateway can route IP packets from a userspace network stack through a [custom packet device](../examples/custom_device.rs). The application supplies the device, socket, allowed networks, pinned identities and shutdown signal. It retains responsibility for routing, DNS, firewall rules and recovery after local errors. An application exchanging arbitrary records needs its own framing above IP.

The [in-memory example](../examples/in_memory.rs) demonstrates a transport-independent event loop. The [two-socket guide](../book/src/sdk/event-loops.md#experimental-two-socket-renewal) describes how to opt into planned renewal. Both sockets must reach the same server, which can associate their addresses.

## 13. Research roadmap

| Status | Scope |
|---|---|
| Implemented | Linux tunnel, enrolled peers, automatic rekeying, routing controls and single-socket SDK |
| Experimental | Bounded recovery after a local path change, selective renewal, two-socket Tokio driver and controlled experiments |
| Experimental Linux integration | Opt-in route binding, kill-switch enforcement on both routes, secondary byte counters and fallback diagnostics in the [two-link namespace lab](renewal.md#linux-client-on-two-virtual-links) |
| Proposed research | Paired physical network trials, a protocol model, independent security review and version migration exercises |

The [roadmap](../book/src/reference/status.md) prioritizes field validation of selective multipath rekeying. Connect a Linux client on two independent networks to a public test server. Measure first fresh delivery and rekey completion before expiry. Record software versions, routes, DNS and IPv6 behavior, fallback events, and traffic observed on both interfaces. Include loss of each route and verify where application packets travel.
