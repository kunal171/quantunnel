# The protocol: hybrid post-quantum handshake and multi-peer framing

This is the specification of the protocol Quantunnel speaks, wire version 2. It is implemented
as written here, in `crates/wire`, `crates/crypto`, `crates/handshake` and `crates/tunnel`. The first
protocol, version 1, was removed when this one replaced it; the two do not interoperate. A
shorter account is in the book under
[How the protocol works](https://kunal171.github.io/quantunnel/reference/protocol.html), and how
the code around it is organised is in [architecture.md](architecture.md).

> This protocol has not been audited. Standard post-quantum primitives do not by themselves make
> a custom handshake safe, so use it with caution, and weigh that before carrying sensitive
> traffic over it.

## Goals

1. **Post-quantum key agreement and authentication.** A recorded session must stay confidential
   against an attacker who later owns a quantum computer, and a quantum attacker must not be able
   to impersonate a peer.
2. **Hybrid, not replacement.** Every secret combines a classical primitive (X25519) with a
   post-quantum one (ML-KEM-768). The session is secure if *either* one holds.
3. **Multi-peer.** One server socket serves many clients, and each datagram is matched to a peer
   in constant time.
4. **Loss-tolerant handshake.** Lost, duplicated, delayed, or unrelated datagrams never fail a
   handshake; only a timeout does.
5. **No handshake datagram larger than 1400 bytes.** Avoiding IP fragmentation also depends
   on the path MTU and outer headers. The largest v2 handshake UDP payload is 1268 bytes
   with a cookie. See the [directional path experiment](renewal.md).
6. **Rekeying and roaming** fall out of the same handshake instead of being separate mechanisms.

Non-goals for v2: more than one server per client, a pre-shared-key slot, and
traffic-analysis resistance.

An inner packet is an IPv4 or an IPv6 packet, told apart by its own version field; the
protocol does not mark which. Both are held to the same rule about their source address.

## What v1 got wrong (and v2 fixes)

| v1 behaviour | v2 change |
|---|---|
| X25519 and Ed25519 only; both fall to a quantum attacker | Hybrid X25519 + ML-KEM-768 for key agreement and for authentication |
| Server learns the client from its command line | Client sends an encrypted identity ID; server looks the peer up |
| Transcript omits the long-term identity keys | Both identity IDs are hashed into the transcript before traffic keys exist |
| Server signs a response for any ClientHello | No signatures at all; an unauthenticated hello costs the server one KEM encapsulation, and a cookie challenge applies under load |
| The first datagram received is assumed to be the expected reply | Each state names the one message it accepts; everything else is dropped and counted |
| An established server ignores a new ClientHello for ~40 s | A hello is always accepted; the new session replaces the old one once confirmed |
| One session ID chosen by the server | Each side chooses its own receiver ID; the sender writes the *receiver's* ID in the header |
| 30 s blocking timeouts, three attempts | Exponential retransmission from 1 s, bounded total time |
| Keys live until the peer times out | Rekey every 120 s; a session is unusable after 180 s |

## Primitives

| Purpose | Primitive | Sizes (bytes) | Crate candidate |
|---|---|---|---|
| Classical key agreement | X25519 | public 32, secret 32, shared 32 | `x25519-dalek` (already used) |
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | encapsulation key 1184, ciphertext 1088, shared 32 | `ml-kem` |
| Hash, transcript | SHA-256 | 32 | `sha2` (already used) |
| Key derivation | HKDF-SHA-256 | — | `hkdf` (already used) |
| Record protection | ChaCha20-Poly1305 | key 32, nonce 12, tag 16 | `chacha20poly1305` (already used) |

Ed25519 and the `ed25519-dalek` dependency are removed. ChaCha20-Poly1305 with a 256-bit key and
SHA-256 are kept: Grover's algorithm halves their effective strength, which still leaves at least
128 bits.

`ml-kem` 0.3.4 builds against the project's current RustCrypto dependency generation
(`rand_core` 0.10, `hybrid-array` 0.4) and supports seed-based private keys.

## Decision D1: how peers authenticate

Two designs were considered.

**A. Hybrid signatures (Ed25519 + ML-DSA-65).** Closest to v1: each side signs the transcript with
both algorithms. An ML-DSA-65 signature is 3309 bytes, so each authentication message needs three
datagrams and a fragmentation layer. It also adds a second, younger post-quantum dependency.

**B. KEM-based authentication (chosen).** Each peer's long-term identity is an X25519 key plus an
ML-KEM-768 key. A peer proves its identity by *decrypting*: the other side encapsulates to its
static keys, and only the real owner can derive the resulting secret. Every handshake message fits
in one datagram, only one post-quantum primitive is needed, and there is nothing for a server to
sign on behalf of strangers. This is the approach taken by PQ-WireGuard and Rosenpass.

The cost of B is that authentication is implicit until a key-confirmation message arrives, so the
state machine must not treat a peer as authenticated one message too early. The rules in
"Authentication points" below exist for that reason.

## Identities

```text
private identity file (mode 0600):  X25519 secret (32) || ML-KEM-768 decapsulation key
public identity file:               X25519 public (32) || ML-KEM-768 encapsulation key (1184)
identity ID:                        SHA-256("quantunnel v2 identity" || public identity file)
```

The identity ID (32 bytes) is what appears in logs, in `keygen` output, and on the wire. Peers
are still pinned: a client holds its server's public identity, and a server holds one public
identity per allowed client. The ML-KEM private key is stored as its 64-byte seed if the crate
supports it, otherwise in expanded form.

## Wire format

### Frame header (16 bytes, unchanged size)

```text
 0      version = 2
 1      message type
 2..6   receiver ID   (the ID the *recipient* chose; 0 only in ClientHello)
 6..14  counter       (0 in handshake messages; starts at 1 for traffic)
14..16  payload length
```

Keeping the header at 16 bytes keeps what the tunnel adds to a packet at 32 bytes: with UDP
and IPv4 around it, a 1500-byte path carries inner packets of up to 1440 bytes. The interface
is given 1380 by default, so that smaller paths and an outer IPv6 header fit too; see
`interface.mtu`. The maximum frame stays 2048 bytes.

Each side picks a random nonzero 32-bit receiver ID per handshake attempt. Because a side only
ever looks up IDs it generated itself, IDs cannot collide across peers, and the server finds the
session for any datagram with one hash lookup.

### Message types

| Value | Name | Direction | Protection |
|---:|---|---|---|
| 1 | Data | both | traffic key |
| 3 | ClientHello | C→S | none |
| 4 | ServerHello | S→C | none |
| 5 | ClientAuth | C→S | handshake key |
| 6 | ServerAuth | S→C | handshake key |
| 7 | Keepalive | both | traffic key |
| 8 | KeepaliveResponse | both | traffic key |
| 9 | CookieReply | S→C | none |

`Acknowledgment` (2) and `HandshakeComplete` (v1 meaning of 6) are retired.

### Handshake payloads

All fields are fixed-size, so no length prefixes are needed and a payload of any other length is
rejected before use.

| Message | Payload fields | Payload | Datagram |
|---|---|---:|---:|
| ClientHello | `I_c` (4) · `E_c` (32) · `ek_e` (1184) · optional cookie (32) | 1220 / 1252 | 1236 / 1268 |
| ServerHello | `I_s` (4) · `E_s` (32) · `ct_e` (1088) | 1124 | 1140 |
| ClientAuth | AEAD( `ID_C` (32) · `ct_S` (1088) ) | 1136 | 1152 |
| ServerAuth | AEAD( `ct_C` (1088) ) | 1104 | 1120 |
| CookieReply | cookie (32) | 32 | 48 |

A full handshake is four datagrams and about 4.6 KB.

CookieReply carries the client's `I_c` as its receiver ID, like every other reply, so a client
drops one that was not provoked by its own hello. The cookie is not part of the transcript: the
hello with and without it lead to the same keys.

## Handshake

Notation: the client holds static keys `(s_c, S_c)` for X25519 and `(dk_C, ek_C)` for ML-KEM; the
server holds `(s_s, S_s)` and `(dk_S, ek_S)`. `ID_C` and `ID_S` are the identity IDs.

```text
client                                                         server
  │  generate I_c, X25519 (e_c, E_c), ML-KEM (dk_e, ek_e)        │
  ├── ClientHello  I_c, E_c, ek_e ─────────────────────────────▶│
  │                              generate I_s, X25519 (e_s, E_s) │
  │                              (ct_e, k_e) = Encap(ek_e)       │
  │◀──────────────────────────── ServerHello  I_s, E_s, ct_e ───┤
  │  k_e = Decap(dk_e, ct_e)                                     │
  │  (ct_S, k_S) = Encap(ek_S)                                   │
  ├── ClientAuth  AEAD_hk_c( ID_C, ct_S ) ─────────────────────▶│
  │                              look up peer by ID_C            │
  │                              k_S = Decap(dk_S, ct_S)         │
  │                              (ct_C, k_C) = Encap(ek_C)       │
  │◀──────────────────────────── ServerAuth  AEAD_hk_s( ct_C ) ─┤
  │  server is now authenticated                                 │
  │  k_C = Decap(dk_C, ct_C)                                     │
  ├── Keepalive (traffic key, counter 1) ──────────────────────▶│
  │                              client is now authenticated     │
  │◀──────────────────────────── KeepaliveResponse ─────────────┤
```

### Secrets

| Name | Value | What it provides |
|---|---|---|
| `dh_ee` | X25519(`e_c`, `E_s`) | classical forward secrecy |
| `k_e` | ML-KEM shared secret for `ek_e` | post-quantum forward secrecy |
| `dh_es` | X25519(`e_c`, `S_s`) | classical server authentication |
| `k_S` | ML-KEM shared secret for `ek_S` | post-quantum server authentication |
| `dh_se` | X25519(`s_c`, `E_s`) | classical client authentication |
| `k_C` | ML-KEM shared secret for `ek_C` | post-quantum client authentication |

Any X25519 output that is all zero aborts the handshake, as in v1.

### Transcript

The transcript is hashed field by field. Every field has a fixed length, so the encoding is
unambiguous. The optional cookie is deliberately excluded so a cookie retry does not change the
transcript.

```text
h0 = SHA-256("quantunnel v2 handshake")
h1 = SHA-256(h0 || I_c || E_c || ek_e)
h2 = SHA-256(h1 || I_s || E_s || ct_e)
h3 = SHA-256(h2 || ID_C || ID_S || ct_S)
h4 = SHA-256(h3 || ct_C)
```

`ID_S` is never sent. The client uses the identity it has pinned and the server uses its own, so
a handshake only completes if both sides agree on who the server is.

### Key schedule

A chaining key absorbs each pair of secrets in turn. Every derived key is bound to the transcript
so far.

```text
ck0 = h0
ck1 = HKDF-Extract(salt = ck0, ikm = dh_ee || k_e)
hk_c   = HKDF-Expand(ck1, "quantunnel v2 handshake c2s" || h2, 32)     protects ClientAuth

ck2 = HKDF-Extract(salt = ck1, ikm = dh_es || k_S)
hk_s   = HKDF-Expand(ck2, "quantunnel v2 handshake s2c" || h3, 32)     protects ServerAuth

ck3 = HKDF-Extract(salt = ck2, ikm = dh_se || k_C)
tk_c2s = HKDF-Expand(ck3, "quantunnel v2 traffic c2s" || h4, 32)
tk_s2c = HKDF-Expand(ck3, "quantunnel v2 traffic s2c" || h4, 32)
```

`hk_c` and `hk_s` each protect exactly one message, so both use a zero nonce with the frame
header as associated data. Retransmissions resend cached bytes and never re-encrypt, so a
handshake key is never used on two different plaintexts.

All chaining keys, handshake keys, ephemeral secrets, and KEM shared secrets are zeroized as soon
as the next stage is derived.

### Authentication points

These three rules are the security-critical part of the state machine.

1. **The client trusts the server only after ServerAuth decrypts.** `hk_s` depends on `dh_es` and
   `k_S`, which only the holder of the server's static keys can compute.
2. **The server trusts the client only after the first traffic-key frame authenticates.** The
   traffic keys depend on `dh_se` and `k_C`. Until that frame arrives the session is *pending*:
   the server sends nothing with it except ServerAuth retransmissions, forwards no inner packets,
   and does not replace the peer's existing session or endpoint.
3. **The client keeps sending its confirmation until the server answers.** The confirmation is an
   ordinary Keepalive; any authenticated traffic frame from the server ends the handshake.

`ID_C` is encrypted under `hk_c`, which at that point is authenticated by ephemeral keys only. A
passive observer cannot read it, but an active attacker impersonating the server can learn which
identity ID is connecting. It learns nothing else and cannot complete the handshake.

## State machines

Every state accepts exactly one message type with the expected receiver ID. Anything else is
dropped without changing state.

### Client

| State | Accepts | On accept | Retransmits |
|---|---|---|---|
| `AwaitServerHello` | ServerHello for `I_c`; CookieReply | derive `hk_c`, send ClientAuth; on cookie, resend hello with cookie | ClientHello |
| `AwaitServerAuth` | ServerAuth for `I_c` | derive traffic keys, send Keepalive | ClientHello and ClientAuth |
| `AwaitConfirmation` | any traffic frame for `I_c` | install session | Keepalive (new counter each time) |
| `Established` | traffic frames | — | — |

ServerHello is not authenticated, so a forged or corrupted one can reach the client before the
real one. While waiting for ServerAuth the client therefore still answers a ServerHello it has not
seen, up to four distinct ones per handshake, and keeps one pending key schedule for each. An
identical ServerHello gets the cached ClientAuth again. The ServerAuth that opens under one of the
pending schedules selects the authenticated one, and the rest are discarded. A client that has
used all four and still has no ServerAuth abandons the attempt and starts again with new ephemeral
keys.

The ClientHello stays in every retransmission after a ServerHello has been answered. A server
that still holds the handshake repeats its cached ServerHello, and the client repeats its cached
ClientAuth. A server that has dropped it, because it restarted or the handshake outlived the
pending lifetime, starts a new one, which the client completes as one of its four.

`AwaitConfirmation` ends without a session when the pending handshake lifetime has passed since
ServerAuth was accepted, or at the attempt limit if that comes first: by then the server has
dropped its half and nobody can answer. The client starts a new handshake at once.

### Server (per pending handshake)

| State | Accepts | On accept | Retransmits |
|---|---|---|---|
| — | ClientHello | create pending entry keyed by `I_s`, send ServerHello | — |
| `AwaitClientAuth` | ClientAuth for `I_s`; identical ClientHello | derive keys, send ServerAuth; resend cached ServerHello | on duplicate only |
| `AwaitConfirmation` | traffic frame for `I_s`; identical ClientAuth | promote to established; resend cached ServerAuth | on duplicate only |

The server never retransmits on a timer; the client drives all retries. Pending entries expire
after 10 s.

### Timers

| Timer | Value |
|---|---|
| Handshake retransmit | 1 s, doubling, capped at 8 s |
| Handshake attempt limit | 30 s total, then a fresh attempt with new ephemeral keys |
| Rekey after | 120 s of session age (client initiates) |
| Session hard expiry | 180 s; frames are rejected after this |
| Previous-session grace | 10 s after a new session is confirmed |
| Keepalive | 10 s of silence; 3 misses mark the peer unreachable |
| Pending handshake lifetime (server) | 10 s |
| Cookie secret rotation | 120 s |

## Rekeying and roaming

A rekey is a complete new handshake run over the existing path while the old session keeps
carrying traffic. Each side holds at most three sessions per peer: *current*, *previous* (kept for
the grace period so in-flight packets still decrypt), and *pending*. Counters and replay windows
are per session, so a new session starts at counter 1 with fresh keys.

The server records a peer's endpoint as the source address of the most recent authenticated frame
with a counter higher than any seen before on the peer's current session. A frame under the
previous session, which is only kept to drain packets in flight, does not move it. A client that
changes network keeps its session; the next frame it sends moves the endpoint. A client's server address is fixed by
configuration.

## Denial-of-service limits

- A ClientHello costs the server one X25519 key generation, one X25519 operation, and one ML-KEM
  encapsulation, plus one bounded pending-table entry.
- The pending table has a fixed capacity. When it is more than half full the server is *under
  load* and answers a hello that lacks a valid cookie with CookieReply instead of ServerHello.
- A cookie is `HMAC-SHA-256(rotating secret, source IP || source port)`. It proves the sender can
  receive at its claimed address, which stops spoofed-source floods from filling the table.
- The secret is replaced every 120 s and the one before it stays valid for one more period, so a
  cookie works for between two and four minutes.
- CookieReply is not authenticated. A client adopts at most four distinct cookies per handshake
  attempt and ignores a repeat of the one it is already sending, so a forged reply costs the
  client at most a few extra hellos and a delay; it cannot complete or redirect a handshake.
- Handshake messages for an unknown receiver ID, with a wrong length, or failing AEAD are dropped
  before any expensive operation where possible.
- Each source address may start a burst of handshakes and then one per refill interval (32 and
  100 ms by default). An IPv6 source is counted as its /64. A repeated hello is answered from
  the cache and does not count. The check comes after the cookie check, so under load only
  addresses that proved themselves are counted.

## Traffic frames

Unchanged from v1 except for the version byte and the receiver-ID field: ChaCha20-Poly1305, nonce
`0x00000000 || counter`, the 16-byte header as associated data, a 64-entry replay window checked
only after authentication, and a send counter that never wraps.

The server additionally checks that a decrypted inner packet's source address is inside the
allowed IPs of the peer that owns the session, and selects the outbound peer by the inner
destination address.

## Security properties claimed

| Property | Holds if |
|---|---|
| Session confidentiality | X25519 **or** ML-KEM-768 is unbroken |
| Forward secrecy | ephemeral secrets are erased; compromise of static keys later reveals nothing |
| Server authentication | the server's X25519 **or** ML-KEM static key is uncompromised |
| Client authentication | the client's X25519 **or** ML-KEM static key is uncompromised |
| Resistance to key-compromise impersonation | each side's proof depends on the *peer's* private key, not its own |
| Identity binding | both identity IDs are in the transcript that derives the traffic keys |
| Replay protection | per-session counters and replay windows |

Not claimed: identity hiding against an active attacker, deniability, resistance to traffic
analysis, or any property that depends on a formal proof. None exists for this design.

## Test plan

- Field-level encode/decode round trips and rejection of every wrong length.
- Known-answer tests for the transcript and key schedule from fixed inputs.
- In-memory client and server state machines driven through a simulated network that can drop,
  duplicate, delay, and reorder any message; the handshake must converge or time out, never fail
  on an unexpected datagram.
- Negative cases: wrong server identity, unknown client identity, swapped static keys, a tampered
  byte in each message, a replayed message from an earlier handshake.
- Each authentication point: the server forwards nothing before confirmation; the client installs
  nothing before ServerAuth.
- Rekey under traffic with no packet loss beyond the simulated loss.
- Cookie path: hello without cookie under load, hello with a stale cookie, hello with a cookie
  from another address.

## Decisions taken

| ID | Question | Decision |
|---|---|---|
| D1 | KEM-based authentication or hybrid signatures | KEM-based |
| D2 | ML-KEM-768 or ML-KEM-1024 | 768 (1024 does not fit the 1400-byte limit in ClientHello with a cookie) |
| D3 | Keep a v1 compatibility path | No |
| D4 | Replay window size | 64 now; revisit when measuring reordering under load |
