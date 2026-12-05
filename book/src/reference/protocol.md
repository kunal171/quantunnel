# How the protocol works

This is a summary. The full specification, with every field and formula, is
[v2-protocol-design.md](https://github.com/kunal171/quantunnel/blob/master/docs/v2-protocol-design.md).

## Handshake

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
- **Session keys** come from four secrets mixed through HKDF-SHA-256: an ephemeral exchange of
  each kind for forward secrecy, and a static exchange of each kind for authentication. Every
  key is bound to a hash of everything exchanged so far.
- **Hybrid** means an attacker must break both X25519 and ML-KEM-768 to recover a session key
  or impersonate a peer.

## Traffic

Each datagram has a 16-byte header: version, type, receiver ID, counter, and length. Inner
packets are protected with ChaCha20-Poly1305, with the counter as nonce and the header as
associated data. A 64-packet window rejects replays while tolerating reordering.

## Staying up

- **Rekeying** is a complete new handshake, started by the client every 120 seconds, while the
  old session keeps carrying packets. The old session lingers for ten seconds so packets in
  flight still decrypt.
- **Keepalives** are sent after ten seconds of silence. Three unanswered probes mean the peer is
  unreachable, and a client starts over.
- **Loss** is handled by retransmitting handshake messages with a doubling interval. Duplicated,
  reordered, stray, and forged datagrams are ignored.

## A server under load

A server that has many unfinished handshakes answers a new client with a *cookie* first. That
costs the server one HMAC. It does public-key work only for a client that returns the cookie,
which proves the client receives at the address it claims. A per-address rate limit bounds what
any one source can ask for.
