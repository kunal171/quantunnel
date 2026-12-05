# Identities and keys

Every endpoint has an *identity*: a static X25519 key pair and a static ML-KEM-768 key pair.
Peers authenticate each other by pinning the other side's public half. There are no
certificates and no trust on first use.

| Type | What it is |
|---|---|
| `crypto::identity::PrivateIdentity` | Both private keys. Erased from memory when dropped. |
| `crypto::identity::PublicIdentity` | Both public keys; what you give to the other side. |
| `crypto::identity::IdentityId` | A 32-byte hash of the public identity. Prints as 64 hex digits. Used as the key for peers and in events. |

## In memory

```rust,ignore
{{#include ../../../examples/sdk_tour.rs:in_memory}}
```

A public identity is 1216 bytes. How it reaches the other side is up to you: a file, a database
row, an API response. What matters is that it arrives unmodified, which is what comparing
identity IDs out of band is for.

## As files

`runtime::key_files` reads and writes the format the `quantunnel` program uses.

```rust,ignore
{{#include ../../../examples/sdk_tour.rs:files}}
```

- `write_identity` never overwrites a file, and creates the private file with mode `0600`.
- `load_private_identity` refuses a file that group or others can read.

If you keep keys somewhere else, such as a secrets manager, use `PrivateIdentity::to_bytes` and
`PrivateIdentity::from_bytes` and skip the files.
