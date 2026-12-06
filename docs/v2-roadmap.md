# v2 roadmap: finished Linux client and multi-peer server

This is the order of work for the v2 effort. The designs are in
[v2-protocol-design.md](v2-protocol-design.md) and
[v2-architecture-design.md](v2-architecture-design.md).

The earlier plan had a kill switch as phase 15. It moves to phase 21: the kill switch does not
touch the protocol, while the protocol and server redesign are the risky parts and are cheaper to
do while the codebase is small.

## Phases

| Phase | Deliverable | Breaks v1 wire format |
|---:|---|---|
| 15 | Groundwork (done): flat `src/` grouped into modules, runtime moved out of the binary into `src/runtime/`, CI workflow | no |
| 16 | Post-quantum crypto (done): X25519 + ML-KEM-768 wrappers, v2 identities and key files, key schedule with known-answer tests | no (additive) |
| 17 | v2 handshake (done): wire codecs, traffic protection, and in-memory client and server state machines, tested on a simulated lossy network | no (additive) |
| 18 | v2 runtime (done): client and single-peer server run v2 on one `tokio` event loop, with retransmission timers, rekeying, levelled logging, and v1 removed | **yes** |
| 19 | Configuration (done): TOML file, validation, key-file permission check, and the single `quantunnel` binary with subcommands | no |
| 20 | Multi-peer server (done): unconnected socket, peer and session tables, allowed-IP routing, cookies, per-address rate limit, roaming | no |
| 21 | Kill switch and IPv6 blocking (done): `nftables` kill switch that survives a crash, `allow_lan`, IPv6 block for every full tunnel, `quantunnel kill-switch off`, namespace end-to-end script | no |
| 22 | Daemon mode (done): `Type=notify` unit template, `sd_notify` readiness and status without a dependency, reduced capability set, end-to-end check of the notifications | no |
| 23 | Operations (done): `systemd` watchdog, queries into the event loop, status socket with `quantunnel status` | no |
| 24 | Traffic statistics (done): per-peer packet and byte counters, rekeys, last handshake and last frame, in `quantunnel status` | no |
| 25 | Live peers (done): changes to a running tunnel through its event loop, `SIGHUP` and `systemctl reload` apply a server's peers, `run_with_reloads` for embedding programs | no |
| 26 | Invites (done): `quantunnel invite`, `join`, and `revoke`; the `invite` module; a server may start with no peers | no |
| 27 | Daemon (done): `quantunnel daemon` and `quantunnel net`, the `daemon` module with its socket protocol, a unit and a group for it | no |
| 28 | Desktop application (done): `quantunnel-app` in its own crate, an installer, a desktop entry | no |
| 32 | More machines (done): packages for x86-64 and Arm, built and tested on Ubuntu 22.04 so they run from there and Debian 12 on | no |
| 31 | A server in one command (done): `quantunnel server setup`, a `[server]` section with the public endpoint and `nat`, forwarding and translation done by the server itself, invite and revoke by name with an automatic reload | no |
| 30 | Staying connected (done): the daemon starts again a tunnel that ends by itself, with growing pauses; a deleted interface ends the tunnel; the kill switch held between attempts and removed on disconnect | no |
| 29 | Package (done): a `.deb`, connections restored after a restart, admission by user so that group membership takes effect at once, an "Allow me" button | no |

Each phase keeps the existing workflow: a `phase/N-name` branch, a closing document in `docs/`,
and all four quality checks passing before merge.

## Dependencies between phases

```text
15 ──▶ 16 ──▶ 17 ──▶ 18 ──▶ 19 ──▶ 20 ──▶ 22
                      │                    ▲
                      └──▶ 21 ─────────────┘
```

Phases 16 and 17 added code beside v1 without changing behaviour; phase 18 switched over in one
step and removed v1.

The project is also meant to be used as a library for building private networks. Every phase
keeps the protocol logic free of I/O, keeps configuration available as plain values before any
file format, and keeps Linux-specific code behind `platform/`.

## Decisions to confirm before phase 16

| ID | Decision | Default |
|---|---|---|
| D1 | Authentication by KEMs or by hybrid signatures | KEMs |
| D2 | ML-KEM-768 or ML-KEM-1024 | 768 |
| D3 | Keep any v1 compatibility | No |
| D5 | One `tokio` event loop for both roles | Yes |
| D6 | Move the three diagnostic binaries to `examples/` | Yes |

D1 is the one that is expensive to change later: it decides the identity key format, the message
set, and whether a fragmentation layer is needed.

## Out of scope

Inner IPv6, more than one server per client, dynamic address assignment, non-Linux platforms, a
a network management API, the backend API, and the website. The status socket from this list
was built in phase 23, and changing a running server's peers in phase 25.
