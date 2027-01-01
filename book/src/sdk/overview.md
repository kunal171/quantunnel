# SDK overview

The `quantunnel` crate is the product; the `quantunnel` program is one consumer of it. Anything
the program does, your program can do through the same public API.

## Add the dependency

```toml
[dependencies]
quantunnel = { version = "0.32", default-features = false }
```

`default-features = false` leaves out the command-line parser, which only the binary needs.

### Modular SDK on the development branch

The published 0.32 dependency above still includes Linux integration.
When upgrading to the 0.33 workspace, keep your existing `quantunnel::`
imports and select the features your application uses.

| With defaults disabled | Available API |
|---|---|
| No features | Wire, crypto, handshake, network types and tunnel state machines |
| `runtime` | Also Tokio UDP drivers, packet devices and queries |
| `linux` | Also configuration, key files, enrollment, Linux supervision and daemon control |

Use `linux` to retain the full 0.32 SDK. Default builds include `cli`, which
enables `linux` and the executable. For example, from a sibling project
checked out next to this repository, use the following for custom UDP I/O.

```toml
quantunnel = { path = "../quantunnel", default-features = false, features = ["runtime"] }
```

You can also depend directly on individual packages such as `quantunnel-wire`
for codecs or `quantunnel-tunnel` for in-memory endpoints. Their directories
are listed in the [workspace architecture](https://github.com/kunal171/quantunnel/blob/master/docs/architecture.md).

## Three levels

Use the highest level that fits; drop down when you need more control.

| Level | You provide | The library does | Start here |
|---|---|---|---|
| 1 | A `Config` value | Keys, TUN interface, routes, DNS, firewall, event loop, cleanup | [The whole Linux tunnel](run.md) |
| 2 | A UDP socket and a packet device | Handshakes, rekeying, keepalives, timers | [Your own socket and device](event-loops.md) |
| 3 | Datagrams, packets, and the time | Decides what to send and deliver; no I/O at all | [No runtime at all](sans-io.md) |

Level 1 is Linux only. Levels 2 and 3 use nothing from the operating system: level 2 needs
`tokio`, and level 3 needs only a clock.

## How the crate is organised

| Module | Contents | Does I/O |
|---|---|---|
| `config` | What one tunnel should do, as a plain value or from TOML | reads one file |
| `crypto` | Identities, X25519 and ML-KEM-768, key schedule, traffic protection | no |
| `daemon` | A privileged service that runs tunnels on request, its socket protocol, and a client | yes |
| `invite` | Adding a device to a network with one file: create, accept, revoke | reads and writes configuration and key files |
| `wire` | Datagram header and handshake message codecs | no |
| `handshake` | Client and server handshake state machines, cookies | no |
| `net` | Inner IPv4 and IPv6 packets, CIDR networks of both, allowed-IP routing table | no |
| `tunnel` | `ClientTunnel` and `ServerTunnel`: complete endpoints as state machines | no |
| `runtime` | `tokio` event loops, the `PacketDevice` trait, key files, `run` | yes |
| `platform::linux` | TUN interface, routes, DNS policy, firewall | yes |

Two rules hold everywhere and are safe to build on:

- Nothing outside `runtime`, `daemon`, and `platform` touches a socket, a clock, or a thread. `config`
  and `invite` read and write the files they are given, and nothing else.
- Nothing outside `platform` runs an external command or changes host networking.

## Runnable examples

Each of these runs without privileges:

```bash
cargo run --example in_memory        # level 3: two tunnels in one process
cargo run --example custom_device    # level 2: real UDP, your own packet device
cargo run --example live_peers       # level 2: enrol and revoke peers on a running server
cargo run --example config_in_code   # level 1: a Config built in code
cargo run --example daemon_control   # the daemon's protocol, from both sides
cargo run --example sdk_tour         # identities, key files, invites, peers, firewall rules
```

The complete type-level reference is the [API documentation](../api/quantunnel/index.html).

## Stability

The crate is at version 0.x. The public API and the wire protocol can still change between
releases; each release lists what broke.
