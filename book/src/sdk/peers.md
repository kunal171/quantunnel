# Managing peers on a server

A `ServerTunnel` holds a table of peers. Peers can be added and removed while it runs, so a
control plane can enrol and revoke clients without restarting anything.

```rust,ignore
{{#include ../../../examples/sdk_tour.rs:peers}}
```

## Rules

`add_peer` returns a `PeerError` when:

| Error | Meaning |
|---|---|
| `OwnIdentity` | The peer has the server's own identity |
| `DuplicateIdentity` | A peer with this identity is already present |
| `DuplicateNetwork` | One of its `allowed_ips` networks is already assigned to another peer |

`allowed_ips` works in both directions:

- **Inbound:** a packet from a peer is delivered only if its source address is in that peer's
  `allowed_ips`. A client cannot send as another client.
- **Outbound:** a packet from the host is sent to the peer whose `allowed_ips` contains its
  destination, choosing the longest matching prefix.

## Removing a peer

`remove_peer` drops the peer's sessions and any handshake in progress at once. Datagrams it
sends afterwards are ignored, and it cannot connect again until it is added back.

## Status

`peers()` and `peer(&id)` return a `PeerStatus`:

| Field | Meaning |
|---|---|
| `identity` | The peer's identity ID |
| `endpoint` | The UDP address it was last heard from, or `None` if it has never connected |
| `state` | `Handshaking`, `Established`, `Reconnecting`, or `Stopped` |

`pending_handshakes()` and `is_under_load()` describe the server as a whole.

## Roaming

A peer's `endpoint` moves when an authenticated datagram of its current session, newer than any
seen before, arrives from a different address. A replayed or delayed datagram cannot move it.
The server reports the change as `Event::Roamed`.
