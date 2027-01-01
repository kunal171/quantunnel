# quantunnel-wire

Use `header::decode_datagram` for framing and `messages` for handshake payloads. Parsing does not authenticate a peer. This crate depends only on `quantunnel-core`.

Part of [Quantunnel](https://github.com/kunal171/quantunnel).
See the [SDK guide](https://kunal171.github.io/quantunnel/sdk/overview.html)
and [API reference](https://docs.rs/quantunnel-wire).

The protocol and implementation have not received an independent security audit.
