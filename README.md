# Quantunnel

Quantunnel is an embeddable Rust networking framework and a self-hosted Linux VPN.
It connects enrolled devices over UDP. Its handshake combines X25519 and ML-KEM-768
to address the risk of future decryption of recorded traffic.

[Crate](https://crates.io/crates/quantunnel) · [Releases](https://github.com/kunal171/quantunnel/releases)

**[Read the book](https://kunal171.github.io/quantunnel/)** for the user guide and the SDK
guide, or go straight to the
[API documentation](https://kunal171.github.io/quantunnel/api/quantunnel/).

> [!WARNING]
> Quantunnel has not had an independent security audit. Use it with caution, and weigh that
> before relying on it for production or sensitive traffic.

## Features

- **Post-quantum by default**: hybrid X25519 + ML-KEM-768 key agreement and authentication.
- **Many peers, one server**, with roaming between networks and automatic rekeying. Peers are
  added and removed while the server runs.
- **A server in one command**: keys, configuration, forwarding and a service that starts at boot.
- **Invites**: one command on the server and one on the device adds it to the network.
- **A desktop application**: install the `.deb`, choose an invite file, click Connect. The
  connection comes back by itself after a reboot, and whenever it stops. An icon in the panel
  shows the state and connects from its menu.
- **No root to connect**: a daemon holds the privileges; `quantunnel net connect office`, or
  your own application over its socket, does the rest.
- **Full tunnel**: all IPv4 and DNS through the tunnel, and IPv6 through it too or blocked.
- **Kill switch** that stays in place if the client crashes.
- **Operable**: a systemd unit with readiness and watchdog, and `quantunnel status` to ask a running tunnel what it is doing.
- **Hard to overload**: handshake limits, address cookies, and per-address rate limiting.
- **Embeddable**: the protocol core does no I/O, so it runs on your sockets and event loop.

## Quick start

On the server, [verify and install the release](book/src/guide/install.md#verify-a-release-before-installing)
before running anything as root. Use the same procedure on the client. With the server's
public address, create the network and issue an invite.

```bash
sudo quantunnel server setup office --endpoint 203.0.113.10 --open-firewall
sudo quantunnel invite office laptop --full-tunnel --dns 9.9.9.9 --kill-switch
```

At a cloud provider, allow UDP port 51820 in the provider's console too
([how](https://kunal171.github.io/quantunnel/guide/server.html)). The server can be any Linux:
there is a `.deb`, an `.rpm` (and one of the desktop application), and a statically linked command. If a device cannot connect,
`sudo quantunnel server doctor office` says why.

Send `laptop.invite` to the device over a channel you trust; it contains the device's private
key. On the device, [install](https://kunal171.github.io/quantunnel/guide/install.html), open
**Quantunnel**, choose the invite file, and click **Connect**:

<img src="book/src/images/app-connected.png" alt="The Quantunnel window, connected" width="320">

Grant access once with **Allow me to use Quantunnel…** or have an administrator run
`sudo usermod -aG quantunnel alice` for the intended account. Only authorize trusted
users because they can change routing for the entire device.

Once authorized, you can also connect from a terminal:

```bash
quantunnel net join laptop.invite
quantunnel net connect office
```

The device's address and keys were chosen for it, and nobody wrote a configuration file.
`quantunnel revoke` on the server removes a device again.

Full tunnel, DNS, the kill switch, and every configuration key are in the
[user guide](https://kunal171.github.io/quantunnel/guide/quick-start.html). To start the tunnel
at boot, [run it as a systemd service](https://kunal171.github.io/quantunnel/guide/systemd.html)
with the unit in [`packaging/systemd/`](packaging/systemd/).

## Use it as a library

Add the following dependency to your Rust project's `Cargo.toml`. For a standalone
Linux CLI, use `cargo install quantunnel --locked`. Cargo installs the executable only.
Use a [release package](https://kunal171.github.io/quantunnel/guide/install.html)
for systemd services or the desktop application.

```toml
quantunnel = { version = "0.32", default-features = false }
```

**Upgrading to the modular workspace (unreleased 0.33)**

With defaults disabled the SDK now builds only the in-memory engine.
Enable `runtime` for Tokio drivers or `linux` for the full 0.32 SDK surface.
The default build still includes the CLI. You can also use individual
packages such as `quantunnel-wire`, `quantunnel-handshake` and
`quantunnel-tunnel`. See the [crate map](docs/architecture.md#workspace-and-dependency-direction)
and [migration examples](book/src/sdk/overview.md#modular-sdk-on-the-development-branch).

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
cargo run --example daemon_control   # the daemon's protocol, from both sides
cargo run --example sdk_tour         # identities, key files, invites, peers, firewall rules
```

## Research and roadmap

**Selective multipath rekeying is next for the Linux client.** A route can carry ordinary
traffic but drop a larger handshake packet when a busy server requests a cookie. The
[experimental Rust SDK driver](book/src/sdk/event-loops.md#experimental-two-socket-renewal)
can use a second authorized route for the renewal messages that need it. Application traffic
and key confirmation stay on the primary route.

The experimental driver is available in the v0.32.0 Rust SDK. The CLI and desktop
application still use a single route. The [roadmap](book/src/reference/status.md) covers Linux route binding,
kill-switch protection on both routes, diagnostics and testing on independent networks.

The [white paper](docs/white-paper.md) summarizes two reproducible studies.

- [Renewing a session over two routes](docs/renewal.md) measures secondary traffic and
  shows when an unavailable second route can delay renewal.
- [Recovering after a network change](docs/mobility.md) measures how soon a quiet client
  can receive fresh packets after switching networks.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
scripts/e2e.sh        # the real binary with TUN, routes, and nftables in throwaway namespaces
```

How it is built is in [`docs/architecture.md`](docs/architecture.md) and the wire protocol in
[`docs/protocol.md`](docs/protocol.md), the desktop application is in [`app/`](app/), the
book's source is in [`book/`](book/), and changes between releases are in
[`CHANGELOG.md`](CHANGELOG.md).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you
submit for inclusion is licensed the same way, without additional terms.
