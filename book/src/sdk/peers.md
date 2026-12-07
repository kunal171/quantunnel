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

The networks are `IpCidr` values, IPv4 or IPv6, and one peer may have both:
`"10.210.0.2/32".parse()?` and `"fd00:210::2/128".parse()?`. The two families share the table
and never match each other's addresses.

## Removing a peer

`remove_peer` drops the peer's sessions and any handshake in progress at once. Datagrams it
sends afterwards are ignored, and it cannot connect again until it is added back.

## While the server runs

At level 3 you own the `ServerTunnel`, so you call `add_peer` and `remove_peer` whenever you
like. At level 2 the event loop owns it. Create a `QueryHandle` and pass its other half to
`serve_with_queries`:

```rust,ignore
{{#include ../../../examples/live_peers.rs:control}}
```

`change` runs a closure with exclusive access to the server inside its event loop, and gives
back what the closure returns. `ask` does the same for reading:

```rust,ignore
{{#include ../../../examples/live_peers.rs:change}}
```

Nothing is locked, and the closure runs between two datagrams, so it must not block. The
complete program is
[examples/live_peers.rs](https://github.com/kunal171/quantunnel/blob/master/examples/live_peers.rs).

At level 1, `runtime::run_with_reloads` applies whole configurations for you; see
[Reloading](run.md#reloading).

## Status

`peers()` and `peer(&id)` return a `PeerStatus`:

| Field | Meaning |
|---|---|
| `identity` | The peer's identity ID |
| `endpoint` | The UDP address it was last heard from, or `None` if it has never connected |
| `state` | `Handshaking`, `Established`, `Reconnecting`, or `Stopped` |
| `traffic` | A `tunnel::Traffic`: what has been carried for the peer since it was added |

`pending_handshakes()` and `is_under_load()` describe the server as a whole.

## Traffic

`tunnel::Traffic` holds lifetime totals for one peer, on a server in `PeerStatus::traffic` and
on a client from `ClientTunnel::traffic()`:

| Field | Meaning |
|---|---|
| `packets_sent`, `bytes_sent` | Inner packets protected and handed out for sending |
| `packets_received`, `bytes_received` | Inner packets that authenticated, came from an allowed address, and were delivered |
| `frames_rejected` | Traffic frames for a live session that did not open: bad tag, replay, stale counter |
| `rekeys` | Sessions that replaced a live one |
| `last_handshake` | When the most recent session was installed |
| `last_received` | When the newest authenticated frame of any kind arrived |

Bytes are those of the inner packets. The counts never reset; a rekey or a reconnect continues
them. Reading them costs nothing, so a status display or a metrics exporter can poll as often as
it likes.

## Roaming

A peer's `endpoint` moves when an authenticated datagram of its current session, newer than any
seen before, arrives from a different address. A replayed or delayed datagram cannot move it.
The server reports the change as `Event::Roamed`.
