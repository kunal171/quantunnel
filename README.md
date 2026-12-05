# Quantunnel

A quantum-safe tunnel: a post-quantum VPN for Linux and a Rust library for building private
networks.

One server connects any number of clients into a private IPv4 network over UDP. Key agreement
and authentication are hybrid, X25519 together with ML-KEM-768, so traffic recorded today stays
private even against an attacker who later has a quantum computer. The protocol logic does no
I/O of its own, which makes the same code usable as a ready-made program (`quantunnel`) or embedded
in another product.

> [!WARNING]
> This project has not had an independent security audit. Do not use it for production or
> sensitive traffic yet.

## Contents

- [What it does](#what-it-does)
- [Status](#status)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Using it as a library](#using-it-as-a-library)
- [Security properties and limits](#security-properties-and-limits)
- [Development](#development)
- [Documentation](#documentation)

## What it does

| | |
|---|---|
| **Post-quantum by default** | Every handshake combines X25519 with ML-KEM-768. Both must be broken to recover a session key or impersonate a peer. There are no signatures and no classical-only mode. |
| **Many peers, one server** | A server holds a table of peers on one UDP socket. Each inner packet goes to, and is accepted only from, the peer that owns its address. |
| **Roaming** | A client that moves from Wi-Fi to mobile data keeps its session. The server follows the newest authenticated packet; replayed or delayed packets cannot redirect traffic. |
| **Stays up** | Sessions are replaced every 120 seconds without interrupting traffic. Keepalives detect a dead peer, and the client reconnects on its own. |
| **Survives bad networks** | The handshake tolerates loss, duplication, reordering, and stray or forged datagrams. |
| **Hard to overload** | Work for clients that have proven nothing is bounded: a pending-handshake limit, address cookies under load, and a per-address rate limit. |
| **Full tunnel and DNS** | A client can send all IPv4 traffic and all DNS queries through the tunnel. Both stay in place while it reconnects, so traffic is dropped, not leaked. |
| **Embeddable** | The core takes bytes and a clock and returns what to send. Bring your own socket, packet source, and event loop, or use the included `tokio` runtime. |

## Status

| Area | State |
|---|---|
| Protocol v2 (hybrid post-quantum handshake, rekeying, keepalives) | Done |
| Linux client: TUN, full-tunnel routes, DNS policy | Done |
| Configuration file and the `quantunnel` command | Done |
| Multi-peer server with roaming, cookies, and rate limiting | Done |
| Kill switch and IPv6 leak blocking | Next |
| systemd unit, readiness notification, end-to-end namespace test | Planned |
| Inner IPv6, other platforms, management API | Later |

The order of work is in [`docs/v2-roadmap.md`](docs/v2-roadmap.md).

## Quick start

You need Linux, stable Rust, `iproute2`, and root or `CAP_NET_ADMIN` to create the tunnel
interface. The DNS option also needs `systemd-resolved`.

```bash
cargo build --release          # produces target/release/quantunnel
```

**1. Create an identity on each machine.** The private file stays where it is; the public file
goes to the other side.

```bash
quantunnel keygen server.key server.pub      # on the server
quantunnel keygen laptop.key laptop.pub      # on the client
```

`keygen` prints an identity ID, a 64-character fingerprint. `quantunnel id <public-key-file>` prints
it again, so two people can read it to each other and know they hold the right key.

**2. Describe the server** in `server.toml`:

```toml
[interface]
role        = "server"
address     = "10.210.0.1/24"
private_key = "server.key"
listen      = "0.0.0.0:51820"

[[peer]]
name        = "laptop"
public_key  = "laptop.pub"
allowed_ips = ["10.210.0.2/32"]

[[peer]]
name        = "phone"
public_key  = "phone.pub"
allowed_ips = ["10.210.0.3/32"]
```

**3. Describe the client** in `laptop.toml`:

```toml
[interface]
role        = "client"
address     = "10.210.0.2/24"
private_key = "laptop.key"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"     # the server's public address
allowed_ips = ["10.210.0.0/24"]
```

**4. Check, then run.**

```bash
quantunnel check laptop.toml         # validates the file and its keys; needs no privileges
sudo quantunnel up server.toml       # on the server
sudo quantunnel up laptop.toml       # on the client; runs until Ctrl+C or SIGTERM
ping 10.210.0.1                # from the client
```

`quantunnel check` reports the first problem with the key that caused it, for example
`interface.address: 10.210.0.0 is the network or broadcast address of 10.210.0.0/24`.

## Configuration

One TOML file describes one tunnel. Relative paths start at the file's directory. Unknown keys
are errors, so a misspelt option is never silently ignored. Commented examples are in
[`examples/config/`](examples/config/).

### `[interface]`

| Key | Required | Meaning |
|---|---|---|
| `role` | yes | `"client"` or `"server"` |
| `address` | yes | This host's address inside the tunnel, with its prefix, such as `10.210.0.2/24` |
| `private_key` | yes | This host's private identity file. It must be readable by its owner only. |
| `listen` | server | Local UDP address and port. A client may omit it and get a free port. |
| `name` | no | Interface name; `qtun0` by default |

### `[peer]` on a client, `[[peer]]` on a server

| Key | Used by | Meaning |
|---|---|---|
| `public_key` | both | The other side's public identity file |
| `allowed_ips` | both | Inner networks that belong to this peer. Packets from the peer must come from them, and a server routes packets for them to this peer. Peers of one server may not overlap. |
| `endpoint` | client | The server's IP address and port. Host names are not resolved. |
| `name` | server | A label for logs, unique among the server's peers |

A server is not told where its peers are. It learns each peer's address when the peer connects
and follows it when it moves.

### `[client]`

| Key | Default | Meaning |
|---|---|---|
| `full_tunnel` | `false` | Route every IPv4 destination through the tunnel |
| `dns` | none | Resolvers that receive every DNS query through the tunnel; needs `full_tunnel` |

To let clients reach the internet or each other through the server, enable forwarding and NAT
on the server host (`net.ipv4.ip_forward` and a masquerade rule). That stays host configuration.

### Logging

The tunnel logs to standard error. `--log-level` or the `QUANTUNNEL_LOG` variable selects `error`,
`warn`, `info` (the default), `debug`, or `trace`. Keys and packet contents are never logged.

## How it works

```text
client                                   server
  ClientHello  ───────────────────────────▶          ephemeral X25519 and ML-KEM keys
  ◀───────────────────────────  ServerHello
  ClientAuth   ───────────────────────────▶          who the client claims to be (encrypted)
  ◀───────────────────────────  ServerAuth           client now trusts the server
  first traffic frame  ───────────────────▶          server now trusts the client
  ◀══════════ ChaCha20-Poly1305 traffic ══════════▶
```

- **Identities** are static key pairs, one X25519 and one ML-KEM-768 each. A peer is
  authenticated by being able to decrypt what was encrypted to its static keys, not by a
  signature.
- **Session keys** come from four secrets mixed through HKDF: an ephemeral exchange of each
  kind for forward secrecy, and a static exchange of each kind for authentication.
- **Traffic** is ChaCha20-Poly1305 with the packet counter as nonce, the header as associated
  data, and a 64-packet replay window.
- **Rekeying** is a complete new handshake while the old session keeps carrying packets. The
  old session lingers for ten seconds so packets in flight still decrypt.
- **A loaded server** answers a new client with a cookie first, which costs it one HMAC, and
  does public-key work only for a client that returns it from the address it claimed.

The full specification is in [`docs/v2-protocol-design.md`](docs/v2-protocol-design.md).

## Using it as a library

The crate is built so that the tunnel can live inside another program. There are three levels;
use the lowest one that fits.

**1. The whole Linux tunnel.** `runtime::run` takes a `config::Config`, which can be built in
code or loaded from TOML, and handles key files, the TUN interface, routes, and DNS. The `quantunnel`
program is a thin wrapper around it.

**2. Your own socket and packet source.** `runtime::drive` runs a client and `runtime::serve`
runs a server on a `tokio` UDP socket and anything that implements `PacketDevice`: a TUN
interface, a userspace network stack, or a test harness.

```rust
use std::sync::Arc;
use std::time::Instant;

use quantunnel::runtime::{drive, serve};
use quantunnel::tunnel::{ClientTunnel, Limits, ServerPeer, ServerTunnel, Timers};

// A client: one server at one address, on a connected socket.
let mut client = ClientTunnel::new(
    identity,                 // Arc<PrivateIdentity>
    Arc::new(server_public),  // the pinned PublicIdentity
    allowed_ips,              // Vec<Ipv4Cidr>
    Timers::default(),
    Instant::now(),
);

drive(&mut client, &socket, &mut device, shutdown, |event| println!("{event}")).await?;

// A server: any number of peers, on an unconnected socket.
let mut server = ServerTunnel::new(identity, Timers::default(), Limits::default(), Instant::now())?;

server.add_peer(ServerPeer {
    identity: laptop_public,
    allowed_ips: vec!["10.210.0.2/32".parse()?],
})?;

serve(&mut server, &socket, &mut device, shutdown, |peer, event| println!("{peer}: {event}")).await?;
```

**3. No runtime at all.** `ClientTunnel` and `ServerTunnel` are plain state machines. Give them
each datagram, each inner packet, and the current time; they return what to send, what to
deliver, and when to call them next. Nothing in them blocks, sleeps, or touches the system, so
they run on any event loop and any platform.

Peers can be added to and removed from a `ServerTunnel` at any time, and `ServerTunnel::peers`
reports each peer's address and state.

A dependency with `default-features = false` leaves out the command-line parser:

```toml
quantunnel = { git = "https://github.com/kunal171/quantunnel", default-features = false }
```

## Security properties and limits

What the design provides:

- Confidentiality and authentication that hold if *either* X25519 or ML-KEM-768 is unbroken.
- Forward secrecy: session keys come from ephemeral keys that are erased after the handshake.
- Mutual authentication against pinned identities. There is no trust on first use.
- The client's identity is encrypted in the handshake, so a passive observer cannot see which
  client is connecting.
- Replay protection for traffic, and a handshake in which nothing is trusted before it is
  proven.

What it does not provide yet:

- **No audit.** The protocol is this project's own design and has not been reviewed
  independently.
- **No kill switch.** If the `quantunnel` process stops, traffic leaves by the normal route again.
- **IPv6 is not tunnelled or blocked.** In full-tunnel mode, IPv6 traffic still leaves outside
  the tunnel on a host that has IPv6.
- An active attacker who impersonates the server can learn which identity ID is connecting. It
  learns nothing else and cannot complete the handshake.
- Linux only, and inner IPv4 only.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

The tests need no privileges. They cover the state machines on a simulated network with loss,
duplication, and several clients, the event loops over real UDP on loopback, and the built
`quantunnel` binary. Running a tunnel with a real TUN interface needs root; the scripts in
[`scripts/`](scripts/) set up network namespaces for that.

```text
src/
  wire/        datagram header and fixed-size handshake payloads
  crypto/      identities, X25519 and ML-KEM-768, key schedule, traffic protection, replay
  handshake/   client and server handshake state machines, address cookies
  net/         inner IPv4 packets, CIDR networks, allowed-IP routing, full-tunnel route plan
  tunnel/      client and multi-peer server: sessions, rekeying, keepalives, roaming, limits
  config/      configuration model, validation, TOML loader
  runtime/     tokio event loops, packet device trait, key files, Linux supervisor
  platform/    Linux TUN interface, routes, and systemd-resolved DNS policy
  learning/    teaching-only modular arithmetic and toy Diffie-Hellman
  bin/         quantunnel
examples/      tun_reader (a TUN diagnostic) and sample configuration files
```

`wire/`, `crypto/`, `handshake/`, `net/`, and `tunnel/` do no I/O. Only `runtime/` owns sockets
and timers, and only `platform/` runs external commands.

## Documentation

| Document | Contents |
|---|---|
| [`docs/v2-protocol-design.md`](docs/v2-protocol-design.md) | The wire format, handshake, key schedule, and denial-of-service limits |
| [`docs/v2-architecture-design.md`](docs/v2-architecture-design.md) | How the code is structured and why |
| [`docs/v2-roadmap.md`](docs/v2-roadmap.md) | Finished and remaining phases |
| [`docs/phase20-multi-peer-server.md`](docs/phase20-multi-peer-server.md) | The multi-peer server, roaming, and cookies |
| [`docs/phase19-configuration.md`](docs/phase19-configuration.md) | The configuration file and the `quantunnel` command |

Phase documents numbered below 15 describe the earlier version 1 protocol, which has been
removed. They are kept as a record of how the project was built.
