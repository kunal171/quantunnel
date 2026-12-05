# rust_vpn

A post-quantum IPv4 VPN for Linux, written in Rust, usable as a program or as a library. It
carries TUN packets over UDP with authenticated encryption.

> [!WARNING]
> This project has not received an independent security audit. Do not use it for production or
> sensitive traffic.

## Features

- Hybrid key agreement and authentication: X25519 and ML-KEM-768, with pinned identities
- ChaCha20-Poly1305 encryption and replay protection
- Handshake that survives loss, duplication, reordering, and stray datagrams
- Rekeying every 120 seconds without interrupting traffic
- Authenticated keepalives and automatic reconnection
- One server for many peers, each reached at an address the server learns and follows when the
  peer changes network
- Inner packets routed to, and accepted only from, the peer that owns their address
- Bounded work for unauthenticated clients: address cookies under load and a per-address rate
  limit
- Optional full-tunnel routing and DNS policy that stay in place while reconnecting
- A core with no I/O that can be embedded behind any socket and packet source

## Requirements

Linux, stable Rust, `iproute2`, and root or `CAP_NET_ADMIN`. DNS mode also requires
`systemd-resolved` and `resolvectl`.

## Build and test

```bash
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

## Usage

Each peer has one identity: a private file (96 bytes, mode 0600) and a public file (1216 bytes)
that is given to the other side.

```bash
cargo build --release          # produces target/release/rvpn
rvpn keygen client.key client.pub
rvpn keygen server.key server.pub
```

`rvpn keygen` prints the identity ID, a 64-character fingerprint. `rvpn id <public-key-file>`
prints it again, so two people can compare it and know they hold the same public key.

A tunnel is described by one TOML file. Client:

```toml
[interface]
role        = "client"
address     = "10.210.0.2/24"
private_key = "client.key"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["0.0.0.0/0"]

[client]
full_tunnel = true
dns         = ["10.210.0.1"]
```

Server:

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

A server lists every client it accepts. It is not told where they are: it learns each client's
address when the client connects and follows it when it moves. `allowed_ips` are the inner
addresses that belong to a peer, and no two peers may share one.

Commented versions are in [`examples/config/`](examples/config/). Relative paths start at the
configuration file's directory. Endpoints are IP addresses, not host names. Unknown keys are
errors.

```bash
rvpn check client.toml         # validate the file and its keys; needs no privileges
sudo rvpn up client.toml       # run until Ctrl+C or SIGTERM
```

`rvpn check` reports the first problem with the key that caused it, for example
`interface.address: 10.210.0.0 is the network or broadcast address of 10.210.0.0/24`. A private
key that other users can read is refused.

`full_tunnel` routes every IPv4 destination through the tunnel and `dns` sends every DNS name to
the listed resolvers through it; both stay in place while the tunnel reconnects. Server
forwarding and NAT remain separate host configuration.

The tunnel logs to standard error. `--log-level` or `RVPN_LOG` selects `error`, `warn`, `info`
(the default), `debug`, or `trace`.

## Using it as a library

The tunnel logic performs no I/O. `ClientTunnel` and `ServerTunnel` take datagrams, inner
packets, and the current time, and return what to send and what to deliver. `runtime::drive`
connects a client to a `tokio` UDP socket and to anything that implements `PacketDevice`:

```rust
use std::sync::Arc;
use std::time::Instant;

use rust_vpn::runtime::drive;
use rust_vpn::tunnel::{ClientTunnel, Timers};

let mut client = ClientTunnel::new(
    identity,                // Arc<PrivateIdentity>
    Arc::new(server_public), // the pinned PublicIdentity
    allowed_ips,             // Vec<Ipv4Cidr>
    Timers::default(),
    Instant::now(),
);

drive(&mut client, &socket, &mut device, shutdown, |event| println!("{event}")).await?;
```

A server is built from the peers it accepts and runs on an unconnected socket:

```rust
use rust_vpn::runtime::serve;
use rust_vpn::tunnel::{Limits, ServerPeer, ServerTunnel, Timers};

let mut server = ServerTunnel::new(identity, Timers::default(), Limits::default(), Instant::now())?;

server.add_peer(ServerPeer {
    identity: laptop_public,                          // the peer's pinned PublicIdentity
    allowed_ips: vec!["10.210.0.2/32".parse()?],
})?;

serve(&mut server, &socket, &mut device, shutdown, |peer, event| println!("{peer}: {event}")).await?;
```

Peers can be added and removed while the server exists, and `ServerTunnel::peers` reports where
each one is.

`runtime::run` is the complete Linux tunnel built on the same calls: it takes a `config::Config`,
which can be built in code or loaded from TOML, and handles key files, the TUN interface, routes,
and DNS. The `rvpn` program is a thin wrapper around it; a dependency with
`default-features = false` leaves out the argument parser. A program that wants neither `tokio`
nor Linux can call the `ClientTunnel` and `ServerTunnel` methods directly.

## Layout

```text
src/
  wire/        datagram header and fixed-size handshake payloads
  crypto/      identities, X25519 and ML-KEM-768, key schedule, traffic protection, replay
  handshake/   client and server handshake state machines, address cookies
  net/         inner IPv4 packets, CIDR networks, allowed-IP routing, full-tunnel route plan
  tunnel/      client and multi-peer server: sessions, rekeying, keepalives, roaming, limits
  config/      configuration model, validation, TOML loader
  runtime/     tokio event loop, packet device trait, key files, Linux supervisor
  platform/    Linux TUN interface, routes, and systemd-resolved DNS policy
  learning/    teaching-only modular arithmetic and toy Diffie-Hellman
  bin/         rvpn
examples/      tun_reader (a TUN diagnostic) and sample configuration files
```

`wire/`, `crypto/`, `handshake/`, `net/`, and `tunnel/` do no I/O. Only `runtime/` owns sockets
and timers, and only `platform/` runs external commands.

## Documentation

See [`docs/`](docs/). The protocol is specified in
[`docs/v2-protocol-design.md`](docs/v2-protocol-design.md), the structure of the code in
[`docs/v2-architecture-design.md`](docs/v2-architecture-design.md), and the remaining work in
[`docs/v2-roadmap.md`](docs/v2-roadmap.md). Phase documents numbered below 15 describe the
earlier version 1 protocol, which has been removed, and are kept as a record of how the project
was built.
