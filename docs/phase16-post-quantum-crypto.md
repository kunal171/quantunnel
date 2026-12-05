# Phase 16: post-quantum cryptographic building blocks

Phase 16 adds the primitives, identities, and key schedule that the v2 handshake needs. It is
purely additive: the tunnel still runs protocol v1, and nothing on the wire changes. The design
these pieces implement is in [v2-protocol-design.md](v2-protocol-design.md).

## What was added

| Module | Responsibility |
|---|---|
| `crypto/kem.rs` | X25519 and ML-KEM-768 behind fixed-size byte arrays; every secret is erased on drop |
| `crypto/kem_identity.rs` | Long-term identity made of one X25519 and one ML-KEM-768 key pair, its file encodings, and its identity ID |
| `crypto/schedule.rs` | Transcript hash and chained HKDF key schedule, with one type per handshake stage |

### Hybrid, not replacement

Every secret the handshake uses comes in pairs: one from X25519 and one from ML-KEM-768. The key
schedule feeds both halves of a pair into a single HKDF-Extract call, so an attacker has to break
both primitives to recover the output.

```text
classical secret (32) ─┐
                       ├─▶ HKDF-Extract(salt = chaining key) ─▶ next chaining key
post-quantum secret (32) ┘
```

### Why ML-KEM has no "wrong key" error

X25519 can report a peer key that contributes nothing, and the wrapper rejects it. ML-KEM
decapsulation never fails: a ciphertext made for another key, or a modified one, produces an
unrelated pseudorandom secret. This is deliberate (it is called implicit rejection) and it means a
mismatch is only discovered when a later authenticated message does not verify. The handshake
state machines in phase 17 rely on that: authentication is decided by AEAD, never by a
decapsulation result.

### Identities

```text
private identity (96 bytes):   X25519 secret (32) || ML-KEM-768 seed (64)
public identity (1216 bytes):  X25519 public (32) || ML-KEM-768 encapsulation key (1184)
identity ID (32 bytes):        SHA-256("quantunnel v2 identity" || public identity)
```

The ML-KEM private key is stored as its 64-byte seed, which the `ml-kem` crate treats as the
preferred encoding: it is the same size for every parameter set and cannot describe an
inconsistent key, so loading a private identity cannot fail. A public identity can: the
encapsulation key is validated as FIPS 203 requires before it is used.

### Key schedule

Each stage of the handshake is a separate type, and each step consumes the previous stage:

```text
HandshakeStart
  .client_hello(..)  ─▶ AwaitingServerHello
  .server_hello(..)  ─▶ EphemeralKeysAgreed   ─ client_auth_key()
  .client_auth(..)   ─▶ ServerProven          ─ server_auth_key()
  .server_auth(..)   ─▶ SessionKeys
```

Absorbing a message or a secret out of order is a compile error instead of a subtle
interoperability or security bug. Both peers use the same types; they differ only in whether a
given secret came from encapsulating or decapsulating.

## Dependency check

The design left one question open: whether `ml-kem` works with the project's RustCrypto
dependency generation. It does. `ml-kem` 0.3.4 builds against the `rand_core` 0.10 and
`hybrid-array` 0.4 already in `Cargo.lock`, supports seed-based private keys, and zeroizes its
decapsulation key with the `zeroize` feature.

| Crate change | Reason |
|---|---|
| `ml-kem` 0.3.4 with `getrandom` and `zeroize` | ML-KEM-768 |
| `x25519-dalek` gains `static_secrets` | long-term X25519 keys, and ephemeral keys used in two exchanges |

## Verification

- **Known answers.** The transcript hashes, both handshake keys, and both traffic keys are
  compared with values computed independently in Python from the formulas in the design.
- **Sensitivity.** Flipping one bit in any of the sixteen handshake inputs changes both traffic
  keys.
- **Separation.** The four derived keys are pairwise different, and swapping the two secrets of a
  pair changes the result.
- **Primitives.** Agreement, randomised encapsulation, wrong-key and modified-ciphertext
  behaviour, invalid public keys, and erasure of caller-owned secret buffers.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Completion status

Phase 16 is complete. Nothing here is reachable from `vpn_tunnel` yet. Phase 17 builds the v2
wire codecs and the client and server handshake state machines on top of these modules.
