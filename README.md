# rust_vpn

An authenticated IPv4 VPN for Linux, written in Rust. It transports TUN packets over UDP using
authenticated encryption.

> [!WARNING]
> This project has not received an independent security audit. Do not use it for production or
> sensitive traffic.

## Features

- X25519 key exchange with pinned Ed25519 identities
- ChaCha20-Poly1305 encryption and replay protection
- Authenticated keepalives and automatic reconnection
- Allowed-source validation for inner IPv4 packets
- Optional full-tunnel routing with safe rollback and cleanup
- Direct, bridged, and routed Linux namespace environments

## Requirements

Linux, stable Rust, `iproute2`, and root or `CAP_NET_ADMIN`. DNS mode also requires
`systemd-resolved` and `resolvectl`.

## Build and test

```bash
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Usage

```bash
mkdir -p keys
cargo run --bin vpn_keygen -- keys/client.key keys/client.pub
cargo run --bin vpn_keygen -- keys/server.key keys/server.pub
```

```text
vpn_tunnel <client|server> <tun-address> <bind-address> <peer-address> \
  <allowed-ips> <private-key> <peer-public-key> [--full-tunnel] [--dns <IPv4-address>]
```

`--full-tunnel` is client-only. `--dns` requires it and routes all DNS names through `rvpn0`.
Server forwarding and NAT remain separate requirements.

## Layout

```text
src/
  wire/        frame header, message types, encoding and validation
  crypto/      identities, key agreement, key derivation, packet protection, replay, sessions
  handshake/   messages, state transitions, framing, UDP exchange with retransmission
  net/         inner IPv4 packets, CIDR networks, full-tunnel route plan, transport constants
  tunnel/      keepalive semantics, liveness tracking, lifecycle states, outbound messages
  platform/    Linux routes and systemd-resolved DNS policy
  runtime/     command-line options, worker threads, receive loop, reconnect supervisor
  learning/    teaching-only modular arithmetic and toy Diffie-Hellman
  bin/         vpn_tunnel, vpn_keygen, and three diagnostic binaries
```

Only `platform/` runs external commands, and only `runtime/` owns sockets, threads, and the TUN
device. Everything else is pure logic with unit tests.

## Documentation

See [`docs/`](docs/) for protocol, cryptography, routing, lifecycle, and verification details.
The planned post-quantum protocol and multi-peer server are described in
[`docs/v2-roadmap.md`](docs/v2-roadmap.md). Its wire format, cryptography, and
handshake state machines already exist beside v1 under `wire/v2/`, `crypto/`, and `handshake/v2/`;
the tunnel binary still runs v1.
