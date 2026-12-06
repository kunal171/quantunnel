# Quantunnel

A post-quantum VPN for Linux, and a Rust library for building private networks.

One server connects any number of clients into a private network over UDP. Every handshake
combines X25519 with ML-KEM-768, so traffic recorded today stays private against a future
quantum computer.

**[Read the book](https://kunal171.github.io/quantunnel/)** for the user guide and the SDK
guide, or go straight to the
[API documentation](https://kunal171.github.io/quantunnel/api/quantunnel/).

> [!WARNING]
> Quantunnel has not had an independent security audit. Do not use it for production or
> sensitive traffic yet.

## Features

- **Post-quantum by default**: hybrid X25519 + ML-KEM-768 key agreement and authentication.
- **Many peers, one server**, with roaming between networks and automatic rekeying. Peers are
  added and removed while the server runs.
- **Full tunnel**: all IPv4 and DNS through the tunnel, IPv6 blocked.
- **Kill switch** that stays in place if the client crashes.
- **Operable**: a systemd unit with readiness and watchdog, and `quantunnel status` to ask a running tunnel what it is doing.
- **Hard to overload**: handshake limits, address cookies, and per-address rate limiting.
- **Embeddable**: the protocol core does no I/O, so it runs on your sockets and event loop.

## Quick start

```bash
cargo build --release                        # or download a release binary

quantunnel keygen server.key server.pub      # on the server
quantunnel keygen laptop.key laptop.pub      # on the client; exchange the .pub files
```

`server.toml`:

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
```

`laptop.toml`:

```toml
[interface]
role        = "client"
address     = "10.210.0.2/24"
private_key = "laptop.key"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["10.210.0.0/24"]
```

```bash
quantunnel check laptop.toml         # validate without privileges
sudo quantunnel up server.toml       # on the server
sudo quantunnel up laptop.toml       # on the client
```

Full tunnel, DNS, the kill switch, and every configuration key are in the
[user guide](https://kunal171.github.io/quantunnel/guide/quick-start.html). To start the tunnel
at boot, [run it as a systemd service](https://kunal171.github.io/quantunnel/guide/systemd.html)
with the unit in [`packaging/systemd/`](packaging/systemd/).

## Use it as a library

```toml
quantunnel = { git = "https://github.com/kunal171/quantunnel", tag = "v0.6.0", default-features = false }
```

| Level | You provide | Guide |
|---|---|---|
| 1 | A `Config` value | [The whole Linux tunnel](https://kunal171.github.io/quantunnel/sdk/run.html) |
| 2 | A UDP socket and a packet device | [Your own socket and device](https://kunal171.github.io/quantunnel/sdk/event-loops.html) |
| 3 | Datagrams, packets, and the time | [No runtime at all](https://kunal171.github.io/quantunnel/sdk/sans-io.html) |

Runnable examples, none of which need root:

```bash
cargo run --example in_memory        # two tunnels in one process, no I/O
cargo run --example custom_device    # real UDP with your own packet device
cargo run --example config_in_code   # configuration without a TOML file
cargo run --example live_peers       # enrol and revoke peers on a running server
cargo run --example sdk_tour         # identities, key files, peers, firewall rules
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
scripts/e2e.sh        # the real binary with TUN, routes, and nftables in throwaway namespaces
```

Design documents are in [`docs/`](docs/), the book's source is in [`book/`](book/), and changes
between releases are in [`CHANGELOG.md`](CHANGELOG.md).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you
submit for inclusion is licensed the same way, without additional terms.
