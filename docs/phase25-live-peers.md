# Phase 25: changing a server's peers while it runs

Until now a server read its peers once, at start. Enrolling or revoking one client meant
restarting the server and reconnecting everyone. For a library meant to build private networks
that is the wrong default: the list of members is the thing that changes.

`ServerTunnel::add_peer` and `remove_peer` have existed since phase 20. What was missing was a
way to reach them once an event loop owns the tunnel.

## Three levels, one mechanism

| Level | How peers change |
|---|---|
| 3, no runtime | You own the `ServerTunnel`: call `add_peer` and `remove_peer` |
| 2, `serve_with_queries` | `QueryHandle::change(\|server\| …)` from any task |
| 1, `run_with_reloads` | Send a whole `Config`; the difference is worked out and applied |
| The program | `SIGHUP` or `systemctl reload` reads the file again |

Each level is built on the one above it in this table.

### `QueryHandle::change`

Phase 23 let another task *ask* a running tunnel a question by sending a closure that the event
loop runs between two of its steps. The closure now receives `&mut T`, and `change` is the
method that exposes that; `ask` is unchanged and still hands out `&T`.

After a change the loop goes round again, so a new deadline or a removed session takes effect
before the next datagram is handled. There is still no lock around tunnel state.

### `run_with_reloads`

```rust
pub async fn run_with_reloads(
    config: &Config,
    shutdown: impl Future<Output = ()>,
    reloads: mpsc::Receiver<Config>,
) -> Result<(), RunError>
```

For every configuration that arrives, a server:

1. validates it and loads every key file it names, exactly as at start;
2. compares its peers, by identity, with the ones it has;
3. applies the difference in one step inside the event loop, removals first so a network can
   move from one peer to another.

| Difference | Effect |
|---|---|
| new identity | added |
| identity no longer present | removed; sessions end at once |
| same identity, different `allowed_ips` | replaced; the peer reconnects |
| same identity, different name | renamed; session untouched |
| nothing | untouched |

If step 1 fails nothing is changed. Only peers are applied: a different `[interface]` section or
private key is logged as needing a restart. A client logs that it ignores reloads.

`run` is now `run_with_reloads` with a channel nobody can send on.

### `SIGHUP`

`shutdown::reload_requested(path)` installs a `SIGHUP` handler and returns a channel that
yields the file's configuration each time the signal arrives. A file that does not load is
logged and not delivered. The program passes that channel to `run_with_reloads`, and the unit
file gains `ExecReload=/bin/kill -HUP $MAINPID`.

Installing the handler also removes a trap: `SIGHUP`'s default action ends a process, so before
this phase `kill -HUP` killed a tunnel without cleanup, as `SIGKILL` would.

Under a service manager the server reports `RELOADING=1` before and `READY=1` after applying.

## Decisions

- **A whole configuration, not commands.** A reload states what the peers should be, not what
  to do to them. Sending the same file twice is harmless, and a control plane does not have to
  track what the server already has.
- **No request protocol on the status socket.** The socket stays read-only and parses nothing a
  client sends. Changing a running tunnel requires being able to signal the process or holding
  a handle inside it.
- **Peers are compared by identity.** A new key under an old name is a removal and an addition;
  the old key stops working immediately.
- **Changed networks mean reconnect.** `ServerTunnel` has no in-place update of `allowed_ips`.
  Replacing the peer is simple and correct, at the cost of one handshake.

## Testing

- Unit tests for the comparison: identical configuration, order of peers and networks,
  additions, removals, replaced networks, renames, a swapped key, an empty start.
- A loopback test runs a server on real UDP, enrols a second client from another task while the
  first carries traffic, then revokes the first and checks that its packets are no longer
  delivered while the second is unaffected. It passed 90 runs under load.
- `scripts/e2e.sh` (now 56 checks) sends `SIGHUP` to the real binary: a peer is added while
  another keeps its session, an invalid file is refused with its key named, a peer is removed
  and cut off at once, a client survives `SIGHUP`, and a peer added back connects.
- `scripts/systemd-check.sh` runs `systemctl reload` under a real `systemd` and reads the new
  peer from `quantunnel status`.

## Limits

- A removed client is not told. It notices when its keepalives go unanswered, about half a
  minute, and then retries until it is stopped.
- A removed peer's traffic counters are gone; if it is added back they start from zero.
- `systemctl reload` returns when the signal has been sent, not when the peers are applied.
  Waiting for that would need `Type=notify-reload`, which needs a monotonic timestamp the
  standard library does not expose.
- Reloading reads every key file again. With thousands of peers that is thousands of small
  files; a control plane at that size should hold a `QueryHandle` and change single peers.
- Interface settings, timers, and limits cannot be changed without a restart.
