# Phase 27: the daemon

Everything up to here needed root at the moment of use: `sudo quantunnel up`. That is fine for
a server and wrong for a person's laptop. An application with a "Connect" button cannot ask
for the root password every time, and should not run as root itself.

Phase 27 splits the work the way every desktop VPN does: a small privileged service that owns
the tunnels, and unprivileged clients that tell it what to do.

```text
 quantunnel net connect office ─┐
 a desktop application ─────────┼──▶ control.sock ──▶ quantunnel daemon (root, sandboxed)
 nc -U, a script ───────────────┘                         └── one tunnel, on its own thread
```

## The protocol

One Unix stream socket. A client connects, sends one line of JSON, reads one line of JSON, and
the daemon closes the connection.

```text
{"command":"connect","network":"office"}      →  {"result":"done","network":"office"}
{"command":"networks"}                        →  {"result":"networks","networks":[…]}
{"command":"leave","network":"nowhere"}       →  {"result":"error","message":"…"}
```

Six commands: `networks`, `status`, `connect`, `disconnect`, `join`, `leave`.

### Why this shape

- **Line-delimited JSON** needs no library on the other side. A GUI in any language, or
  `nc -U`, can speak it. D-Bus would give per-method permissions and signals, at the cost of a
  dependency and of tying the protocol to desktop Linux, when the same protocol should work on
  the next platforms.
- **One exchange per connection**, like the status socket of phase 23. There is no session
  state to get wrong, no idle connection to time out, and a client that hangs costs the daemon
  at most the two seconds it is given to send its request.
- **Requests are handled one at a time.** The manager is one value changed by one task, so
  there is no lock and no ordering to reason about. The cost is that a `disconnect`, which
  waits for a tunnel to clean up, delays the next request by that long.
- **No push.** A client that wants to follow a connection polls `networks`. That is one local
  round trip a second, and it keeps the daemon free of subscriber bookkeeping. An event stream
  can be added as a seventh command when an application needs it.

### `connect` returns early

`connect` answers once the tunnel has started, not when the handshake has finished: a server
that is down would otherwise hold the request, and with it the whole daemon, indefinitely.
The daemon does wait 300 ms for a tunnel that fails at once, so the commonest failures, no
privilege or an address in use, are the answer to `connect` and not something to discover by
polling. `quantunnel net connect` does the polling and waits up to ten seconds.

## Decisions

### Each tunnel runs on its own thread

The plan was to spawn the tunnel as a task beside the control socket. The compiler refused:
the tunnel's future is not `Send`, because of a known limitation in how the compiler reasons
about async closures that borrow (the error is "implementation of `Send` is not general
enough"; it is the compiler's, not a dependency's, so there was nothing to contribute
upstream). `Manager::linux` therefore gives each tunnel a thread with its own single-threaded
event loop.

This turned out to be the better design anyway: packets are never queued behind a control
request, and the tunnel's loop is exactly the one `quantunnel up` runs.

### The state comes from the tunnel's status socket

The daemon does not reach into the tunnel. It gives every tunnel a status socket in its
runtime directory and reads it like any other client would. `connected`, `connecting`, and
`reconnecting` are the peer's state in that report. The mechanism from phase 23 is reused
unchanged and the daemon stays ignorant of tunnel internals.

### One network at a time

Two full tunnels cannot both be the default route, and invites give every network the same
interface name. Connecting a second network is refused with a message that says which one is
connected. Switching in one step is left to the application: disconnect, then connect.

### `run_embedded`

`runtime::run` tells `systemd` "ready" when the tunnel is up and "stopping" when it ends. Inside
the daemon those messages would be about the wrong thing: the service would announce that it
is stopping every time someone disconnected. `run_embedded` is `run` with those reports off,
and the daemon makes its own.

### Permission is the socket's mode

The socket is `0600`, or `0660` and owned by a group when one is named. There is no
per-command permission: listing and connecting are not worth separating, and `join` cannot be
separated from `connect` in any way that matters, since both decide where traffic goes.

What a member of the group can and cannot do:

- Can connect, disconnect, join from any invite, and leave.
- Cannot name a file. A network's name is validated against the same rule as in an invite
  (letters, digits, `_`, `-`, `.`, not starting with `.`), and the daemon derives four file
  names from it inside its own directory. `leave` refuses a server's configuration.
- Cannot overwrite. `join` uses the same never-overwrite path as `quantunnel join`.

An invite never appears in a log: `Request`'s `Debug` hides it, a line that does not parse is
reported by position only, and the buffers the daemon reads it into are erased after use.

### Abandoning a request half way is safe

`daemon::run` drops the request in progress when it is told to stop. A tunnel is recorded as
the active one before anything is awaited, and `disconnect` waits for it in place, so
`Manager::shutdown` always finds and stops whatever was started.

### A unit of its own, a directory of its own

`quantunnel-daemon.service` has the sandbox of `quantunnel@.service` plus `CAP_CHOWN`, to give
the socket to its group, and write access to `/etc/quantunnel`, to join and leave. Its runtime
directory is `/run/quantunnel-daemon`, not `/run/quantunnel`: `systemd` removes a unit's
runtime directory when the unit stops, and the two units must not delete each other's sockets.

## Tests

- 14 unit tests drive a `Manager` with tunnels that only pretend: listing, one network at a
  time, failure at start and failure later, state from the status report, refusal of names
  that are paths, the socket's modes, a client that sends rubbish.
- 3 command tests start a real `quantunnel daemon` without privileges: join, list, leave, a
  clean exit on `SIGTERM`, and a `connect` that fails for want of privilege and says so.
- End to end, in namespaces with real interfaces: invite, join through the daemon, connect,
  ping, kill switch installed, status, disconnect (kill switch and interface gone), connect
  again, `SIGTERM` while connected (everything removed), restart, leave.
- Under a real `systemd`, in CI: the unit starts in its sandbox, the socket belongs to the
  group, a user outside the group is refused, and a member joins, connects, disconnects, and
  leaves.

## Limits

- Nothing connects at boot. The daemon starts idle; a network that must be up from boot
  belongs in `quantunnel@<name>`.
- A kill switch protects only while a network is connected or trying to connect. After
  `disconnect` traffic flows normally, which is what "disconnect" means, but it is not an
  "always-on VPN" setting.
- Clients poll; there are no events.
- `--group` finds names in `/etc/group` only. A group from a directory service is given by
  number.
- Linux only, like the rest of the complete tunnel.

## Next

A desktop application on top of this protocol: a window with the list of networks, a button to
connect, and a file picker for an invite.
