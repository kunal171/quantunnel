# Quantunnel

Quantunnel is a post-quantum VPN for Linux and a Rust library for building private networks.

One server connects any number of clients into a private IPv4 network over UDP. Key agreement
and authentication are hybrid, X25519 together with ML-KEM-768, so traffic recorded today stays
private even against an attacker who later has a quantum computer.

It comes in two forms, built from the same code:

- **A program**, `quantunnel`, configured by one TOML file. Start with
  [Install](guide/install.md) and the [Quick start](guide/quick-start.md).
- **A library (SDK)**, the `quantunnel` crate. The protocol logic does no I/O of its own, so you
  can embed a tunnel in your own product with your own sockets, packet source, and event loop.
  Start with the [SDK overview](sdk/overview.md).

> **Warning.** Quantunnel has not had an independent security audit. Use it with caution, and
> weigh that before relying on it for production or sensitive traffic. See
> [Security properties and limits](reference/security.md).

## What you get

| | |
|---|---|
| Post-quantum by default | Every handshake combines X25519 with ML-KEM-768. There is no classical-only mode. |
| Many peers, one server | Each inner address belongs to exactly one peer, and is accepted only from it. |
| Roaming | A client that changes network keeps its session; the server follows it. |
| Stays up | Sessions are replaced every 120 seconds without interrupting traffic, and a client reconnects on its own. |
| Hard to overload | Pending-handshake limit, address cookies under load, per-address rate limit. |
| Full tunnel, DNS, kill switch | All IPv4 and DNS through the tunnel, IPv6 blocked, nothing leaks if the client dies. |
| Embeddable | Bring your own socket, packet source, and event loop, or use the included `tokio` runtime. |

## Other documentation

- [API documentation](api/quantunnel/index.html), generated from the source.
- The [source code and design documents](https://github.com/kunal171/quantunnel) on GitHub.
