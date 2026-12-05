# Events, timers, and limits

## Events

Every level reports the same `tunnel::Event` values: as `Action::Event` at level 3, through the
callback of `drive` and `serve` at level 2. A server pairs each event with the peer's
`IdentityId`.

| Event | Meaning |
|---|---|
| `Established { peer }` | A first session is in place; traffic can flow |
| `Rekeyed` | A new session replaced the previous one without interruption |
| `Roamed { endpoint }` | A server's peer is now reached at a different address |
| `PeerUnreachable` | Every keepalive went unanswered; the sessions were dropped |
| `SessionExpired` | The session reached its hard expiry before it could be replaced |
| `HandshakeTimedOut` | A handshake attempt ran out of time; a client starts another |

Events implement `Display`, so they can be logged as they are. They are the hook for status
displays, metrics, and readiness signals.

## Timers

`tunnel::Timers` is passed to both tunnels. `Timers::default()` is what the program uses.

| Field | Default | Meaning |
|---|---|---|
| `handshake_retransmit_initial` | 1 s | Wait before the first retransmission; doubles each time |
| `handshake_retransmit_max` | 8 s | Upper bound for that interval |
| `handshake_attempt_limit` | 30 s | After this an attempt is abandoned and a fresh one starts |
| `rekey_after` | 120 s | Session age at which the client starts a replacement |
| `session_hard_expiry` | 180 s | Session age after which its keys are never used again |
| `previous_session_grace` | 10 s | How long a replaced session still opens packets in flight |
| `keepalive_interval` | 10 s | Receive silence after which a probe is sent |
| `max_missed_keepalives` | 3 | Unanswered probes after which the peer is unreachable |
| `pending_handshake_lifetime` | 10 s | How long a server keeps an unfinished handshake |

Both sides of a tunnel should use the same values. Shorter values are useful in tests:

```rust,ignore
let timers = Timers {
    rekey_after: Duration::from_secs(2),
    session_hard_expiry: Duration::from_secs(4),
    ..Timers::default()
};
```

## Server limits

`tunnel::Limits` bounds the work a server does for clients that have proven nothing yet.

| Field | Default | Meaning |
|---|---|---|
| `max_pending_handshakes` | 1024 | Handshakes kept waiting at a time. Above half, new clients must return a cookie first. |
| `hello_burst` | 32 | Handshakes one source address may start at once |
| `hello_refill_interval` | 100 ms | Time after which a source may start one more |
| `max_tracked_sources` | 8192 | Source addresses whose rate is tracked |

Clients behind one NAT share an address, so `hello_burst` should be at least the largest number
of them expected to reconnect at the same moment. IPv6 sources are counted per `/64`.
