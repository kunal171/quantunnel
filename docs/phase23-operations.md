# Phase 23: operations

Phase 22 made the tunnel a service. This phase makes it one that can be looked after: the
service manager notices when it hangs, and an operator can ask it what it is doing. Both were
listed as limits or as "later" before: the watchdog in phase 22's closing document, the status
socket in the architecture design as "another branch of the `select!`".

## Watchdog

`systemd` sets `WATCHDOG_USEC` for a service with `WatchdogSec=` and restarts the service if no
`WATCHDOG=1` arrives within that interval. The tunnel sends one every half interval from a future
that is polled by the same task as the event loop, `Reporter::keep_alive` in the supervisor. That
is the point: a stalled loop stops the messages, and nothing else in the process can keep them
going. The unit template sets `WatchdogSec=30`.

The variable is addressed to one process, `WATCHDOG_PID`. A value meant for another process is
ignored, so `ip`, `nft`, and `resolvectl`, which inherit the environment, never pet a watchdog
that is not theirs, and neither would the tunnel if it were a child of a service that has one.

## Queries: looking into the event loop

All tunnel state is owned by the one task that runs `drive` or `serve`, and the design keeps it
that way: no locks, no shared counters. A status report nevertheless has to read that state. The
answer is `runtime::queries`: a `QueryHandle` sends the loop a closure, the loop runs it against
the tunnel between two of its other steps, and the closure's result comes back on a channel.

`drive_with_queries` and `serve_with_queries` take the receiving end as a new `select!` branch;
`drive` and `serve` are unchanged and pass `Queries::none()`, which waits forever. Once every
handle is gone the branch also waits forever instead of returning `None` again and again. The
loopback tests ask a running client for its state and a running server for its peers while
traffic flows.

The mechanism is general. It is what the status socket uses, and it is the hook for anything
else that needs a consistent view of a tunnel: metrics, a GUI, a management API.

## The status socket and `quantunnel status`

`interface.status_socket` names a Unix stream socket. The tunnel binds it before anything else
starts, replacing a stale socket a killed process left behind but never any other kind of file,
and removes it when it stops. Every connection gets one JSON document and is closed. Nothing a
client sends is read, so the socket cannot be used to influence the tunnel; `nc -U` is a complete
client.

The document is `runtime::StatusReport`: version, role, interface, identity, local UDP address,
uptime, and every configured peer with its state and address. A server adds the count of pending
handshakes and whether it is under load. Peers are listed in name order, since the peer table is
a hash map. The report is built inside the event loop through a query, so what it shows is one
consistent moment.

`quantunnel status <config>` loads the configuration for the socket path, connects, and prints
the report in the same aligned style as `quantunnel check`; `--json` prints the document. A
configuration without the key, and a socket nobody listens on, each get a message that says what
to do. `quantunnel check` prints the socket path.

The unit template adds `RuntimeDirectory=quantunnel`, because `ProtectSystem=strict` makes `/run`
read-only otherwise, so `/run/quantunnel/<name>.sock` is the natural place for a service's socket.

## Testing

- Unit tests: the watchdog environment parsing, the query channel including a dropped asker and
  a closed channel, the report's JSON round trip and its printed form, and the socket's bind,
  serve, stale-file replacement, and refusal to replace a regular file.
- Loopback: running tunnels answer questions from another task while carrying traffic, and
  answer `None` once stopped.
- The built binary: `status` without a socket, without a tunnel, and against a stand-in tunnel,
  in text and JSON.
- `scripts/e2e.sh`: the real client and server answer `quantunnel status` with their states and
  addresses, a restarted client replaces its stale socket, a clean stop removes it, and the
  client feeds a one-second watchdog. 42 checks now.

## Limits

- The report shows state, not traffic. Byte and packet counters, the time of the last handshake,
  and the number of rekeys would need counters in `tunnel/`, which this phase did not add.
- The socket is readable by its owner only, root under `systemd`. Widening that is left to the
  operator.
- There is no way to *change* anything through the socket. Adding or removing a server peer at
  run time is possible in the library and would be the first command of a management API; a
  socket that accepts commands needs an authorisation story first.
