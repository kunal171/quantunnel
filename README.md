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
- Allowed-source validation for inner IPv4 packets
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
mkdir -p keys
cargo run --bin vpn_keygen -- keys/client.key keys/client.pub
cargo run --bin vpn_keygen -- keys/server.key keys/server.pub
```

`vpn_keygen` prints the identity ID, a 64-character fingerprint that two people can compare to
check they hold the same public key.

```text
vpn_tunnel <client|server> <tun-address> <bind-address> <peer-address> \
  <allowed-ips> <private-key> <peer-public-key> [--full-tunnel] [--dns <IPv4-address>]
```

`--full-tunnel` is client-only. `--dns` requires it and routes all DNS names through `rvpn0`.
Server forwarding and NAT remain separate requirements.

The tunnel logs to standard error. `RVPN_LOG` selects the level: `error`, `warn`, `info` (the
default), `debug`, or `trace`. Both `SIGINT` and `SIGTERM` stop it cleanly and remove the routes
and DNS policy it installed.

## Using it as a library

The tunnel logic performs no I/O. `ClientTunnel` and `ServerTunnel` take datagrams, inner
packets, and the current time, and return what to send and what to deliver. `runtime::drive`
connects one to a `tokio` UDP socket and to anything that implements `PacketDevice`:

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

`runtime::run` is the complete Linux tunnel built on the same call: key files, the TUN
interface, routes, and DNS. A program that wants neither `tokio` nor Linux can call the
`Endpoint` methods directly.

## Layout

```text
src/
  wire/        datagram header and fixed-size handshake payloads
  crypto/      identities, X25519 and ML-KEM-768, key schedule, traffic protection, replay
  handshake/   client and server handshake state machines
  net/         inner IPv4 packets, CIDR networks, full-tunnel route plan
  tunnel/      client and server endpoints: sessions, rekeying, keepalives, lifecycle
  runtime/     tokio event loop, packet device trait, command-line options, Linux supervisor
  platform/    Linux TUN interface, routes, and systemd-resolved DNS policy
  learning/    teaching-only modular arithmetic and toy Diffie-Hellman
  bin/         vpn_tunnel and vpn_keygen
examples/      tun_reader, a TUN diagnostic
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
