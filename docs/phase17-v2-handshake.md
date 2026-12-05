# Phase 17: the v2 handshake in memory

Phase 17 builds the version 2 wire format and the two handshake state machines on top of the
phase 16 primitives. It is still additive: the tunnel runs protocol v1, and no socket speaks v2
yet. The design is in [v2-protocol-design.md](v2-protocol-design.md).

## What was added

| Module | Responsibility |
|---|---|
| `wire/v2/header.rs` | 16-byte header with a receiver ID chosen by the recipient; validation of peer-controlled bytes |
| `wire/v2/messages.rs` | Fixed-size ClientHello, ServerHello, ClientAuth, ServerAuth, and CookieReply payloads |
| `crypto/traffic.rs` | `TrafficSender` and `TrafficReceiver`: the two halves of an established session |
| `handshake/v2/initiator.rs` | Client state machine |
| `handshake/v2/responder.rs` | Server state machine for one pending handshake |
| `tests/v2_handshake_lossy.rs` | Both state machines over a simulated unreliable network |

## The exchange

```text
client                                        server
  ClientHello   I_c, E_c, ek_e  ──────────────▶          1236 bytes
  ◀──────────────  ServerHello  I_s, E_s, ct_e           1140 bytes
  ClientAuth    {ID_C, ct_S}    ──────────────▶          1152 bytes
  ◀──────────────  ServerAuth   {ct_C}                   1120 bytes   client trusts server
  Keepalive (traffic key)       ──────────────▶            32 bytes   server trusts client
```

Every datagram fits in one unfragmented packet on a 1280-byte path.

## State machines without I/O

`Initiator` and `Responder` take a datagram and return an event: ignore, send these bytes, or the
session is established. They hold no socket and read no clock. The caller owns the retransmission
timer and the decision to give up, which lets a test drive both sides through any ordering of
loss, duplication, and delay in a few milliseconds.

```text
Initiator::start(identity, pinned_server)        -> (initiator, ClientHello)
initiator.handle_datagram(bytes)                 -> Ignored | Send | Established
initiator.retransmit()                           -> datagrams to send again

Responder::accept(identity, ClientHello)         -> (responder, ServerHello)
responder.handle_datagram(bytes, find_peer)      -> Ignored | Send | Established
```

### Three rules that hold in every state

**Strays change nothing.** A datagram that is malformed, addressed to another receiver ID,
unauthenticated, or just not expected is reported as `Ignored` with a reason, and the state is
exactly what it was. In v1 a single stray datagram failed the handshake. Every step that can fail
runs before any state is replaced, so a rejected message cannot leave a half-updated machine.

**Repeats get the cached reply.** ClientAuth and ServerAuth are encrypted with a fixed nonce
under a key derived for that one message. Encrypting a second, different body under the same key
would break the cipher, and both bodies contain a fresh randomised ciphertext. So the reply to a
message is built once and stored, and a repeat of that message returns the stored bytes.

**Nothing is trusted early.** The client hands out a session only when ServerAuth opens, which
only the holder of the pinned server keys can produce. The server hands out a session only when a
frame under the traffic keys authenticates, which only the holder of the claimed client keys can
produce. Until then the server holds the session privately and sends no traffic with it.

### Forged ServerHello

ServerHello is the one message the client must act on before anything is authenticated. A forged
or corrupted copy can arrive first. The client answers up to four distinct ServerHellos per
handshake and keeps a pending key schedule for each; the ServerAuth that opens under one of them
picks the real one. The bound limits how much work a forger can cause, and a client that runs out
starts a new attempt with new ephemeral keys. This refinement was added to the protocol design.

### Identity lookup

The client names itself with a 32-byte identity ID inside the encrypted ClientAuth. The responder
asks the caller for that peer's public keys through `find_peer`, so the peer table stays outside
the handshake. An unknown ID is ignored without consuming the handshake.

## Traffic halves

A completed handshake yields a `TrafficSender` and a `TrafficReceiver`. The sender owns the send
key, the peer's receiver ID, and the counter; the receiver owns the receive key, the local
receiver ID, and the replay window. Neither shares state with the other, which is what lets the
phase 18 event loop own both without locks. The header is authenticated with every payload, and
the replay window only moves after authentication succeeds.

## Verification

- **Codecs.** Every length in the design is asserted, every payload round-trips, and every other
  length is rejected.
- **Handshake.** Wrong pinned server, unknown client, a client without the claimed private keys,
  repeated messages, messages in the wrong state, nonzero handshake counters, receiver ID zero,
  X25519 keys that contribute nothing, and invalid ML-KEM keys.
- **Tampering.** One flipped bit at eight positions in each of the five messages never completes
  a handshake, and the untouched message still does afterwards.
- **Replay.** Messages recorded from one handshake are ignored by another, including a recorded
  ClientHello followed by its recorded ClientAuth.
- **Unreliable network.** A seeded simulation drops up to 50%, duplicates, delays up to 30 ticks,
  and injects corrupted copies, across 250 seeds. Every run ends with both sides holding the same
  keys and the right peer identities. With no return path the server never obtains a session.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

## Not in this phase

- Cookies: the codec exists, but issuing and checking them belongs to the multi-peer server.
- Timers, rekeying, and roaming: these need a clock and a socket, and arrive with the runtime.

## Completion status

Phase 17 is complete. Phase 18 puts these state machines on a `tokio` event loop, switches the
client and the single-peer server to v2, and removes v1.
