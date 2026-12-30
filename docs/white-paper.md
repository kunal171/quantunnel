# Quantunnel

*A self-hosted Linux VPN and embeddable Rust tunnel*

**Technical white paper · Draft 0.3 · December 2026**

The baseline is [commit 87ae421](https://github.com/kunal171/quantunnel/commit/87ae42188e010b5b16c2cbad79ce16edcd8c3e30). Section 6 covers the peer management changes and local experiments included with this draft.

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

For the baseline, the [workspace CI](https://github.com/kunal171/quantunnel/actions/runs/49773700275) and [fuzz workflow](https://github.com/kunal171/quantunnel/actions/runs/49773700410) passed. For this draft, local runs of `cargo test --workspace --locked` and `scripts/e2e.sh target/debug/quantunnel` passed 661 tests and 203 checks respectively. The latter uses isolated Linux network namespaces. The project has yet to document an independent security assessment or publish real-world performance results.

## 6. Research applied to the Linux implementation

### Concurrent enrollment and revocation

Suppose one administrator removes a laptop while another enrolls a phone. Both could read the same list of devices. Replacing the entire file in one step prevents a reader from seeing half a file, yet the second writer could still publish a list that includes the laptop. The configuration could then refer to a public key the first administrator already deleted.

For enrollment and revocation, the CLI, daemon and SDK use the same [peer management code](../src/invite.rs). It takes an exclusive advisory lock on the configuration directory before reading the peer list. The directory remains in place when a new configuration replaces the old file. It also covers servers that share the same directory of peer keys. A competing edit receives a busy response and can retry against current state. The CLI holds the lock while saving the invite and rolling back a failed save. This coordination depends on all writers taking the lock. A text editor or older binary can bypass it. [Rust file locking](https://doc.rust-lang.org/std/fs/struct.File.html#method.try_lock) · [Linux flock](https://man7.org/linux/man-pages/man2/flock.2.html)

In one local trial, twelve CLI processes started together against a disposable configuration. Eleven enrolled distinct devices and one revoked an existing peer. Eleven requests returned busy and were retried sequentially. The final configuration passed `quantunnel check`, contained eleven distinct client addresses and excluded the retired peer. This trial exercised contention on a single Linux host.

### Ordering file updates

Pillai and colleagues found that applications depend on filesystem-specific persistence ordering. Mohan and colleagues showed how short operation sequences can expose crash behavior. Both results motivate checking the boundaries between a peer key, its configuration entry and the directory that names each file. [Pillai et al., OSDI 2014](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai) · [Mohan et al., OSDI 2018](https://www.usenix.org/conference/osdi18/presentation/mohan)

The [file replacement code](../src/persistence.rs) uses the Rust `tempfile` crate to create a fresh staging file in the destination directory for peer configuration and daemon state. It syncs file contents before atomic replacement and requests a directory sync afterward. The ordering depends on the operation. [NamedTempFile persistence](https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html#method.persist) · [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html)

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

## 7. Next milestone

The [roadmap](../book/src/reference/status.md) prioritizes opt-in selective multipath rekeying for the Linux client. The experimental Tokio driver supports two connected sockets. Linux route binding, kill-switch enforcement for both paths and operator diagnostics remain open.

For field validation, run a public Linux server and connect a Linux client from a separate network. Record whether device-generated enrollment succeeds, whether IPv4 and DNS use the intended exit, whether IPv6 follows the configured policy, and whether the tunnel recovers after a network change or interruption. Capture observations on both endpoints and record the version, platform, and configuration so the results can be reproduced.

The roadmap places other operating systems later. The [architecture notes](architecture.md#not-done) also track Fedora desktop and SELinux-enforcing deployment checks, plus an independent audit.
