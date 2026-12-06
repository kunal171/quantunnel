# The daemon and its protocol

The daemon is the privileged half of an application: it starts and stops tunnels, and your
application, which has no privileges, tells it what to do. `quantunnel daemon` is the one that
ships; `quantunnel::daemon` is the same thing as a library.

There are two ways to use it:

- **Talk to the shipped daemon** from any language, over its Unix socket. The
  [desktop application](../guide/app.md) is exactly this, in the `app/` directory of the
  repository: a model, a worker thread that calls `daemon::request`, and a window.
- **Embed it**: put a `Manager` inside your own service, behind your own transport.

## The protocol

Connect to `/run/quantunnel-daemon/control.sock`, send one line of JSON, read one line of JSON.
The daemon then closes the connection. One exchange per connection; requests are carried out
one at a time.

```console
$ echo '{"command":"networks"}' | nc -U /run/quantunnel-daemon/control.sock
{"result":"networks","networks":[{"name":"office","state":"connected","address":"10.210.0.2/24","endpoint":"203.0.113.10:51820","full_tunnel":true,"kill_switch":true}]}
```

| Request | Answer |
|---|---|
| `{"command":"networks"}` | `{"result":"networks","networks":[…]}` |
| `{"command":"status"}` | `{"result":"status","network":{…},"report":{…}}`; both members are absent when idle |
| `{"command":"connect","network":"office"}` | `{"result":"done","network":"office"}` |
| `{"command":"disconnect"}` | `{"result":"done","network":"office"}`, or `{"result":"done"}` if nothing was connected |
| `{"command":"join","invite":"<text of an invite file>"}` | `{"result":"done","network":"office"}` |
| `{"command":"leave","network":"office"}` | `{"result":"done","network":"office"}` |

Anything that is refused or fails is `{"result":"error","message":"…"}`. The message is
written for the person using your application and can be shown as it is.

A user the daemon does not admit gets `{"result":"forbidden","message":"…"}` to every request,
whatever it was; the request is not read. Treat it as "not allowed yet", not as a failed
request: nothing about the daemon's state is implied.

A network is:

| Member | Type | Notes |
|---|---|---|
| `name` | string | The configuration file's name without `.toml` |
| `state` | string | `disconnected`, `connecting`, `connected`, `reconnecting`, `failed`, `invalid` |
| `address` | string | The device's address in the network; absent when `invalid` |
| `endpoint` | string | Where the server is, as configured: `address:port` or `name:port`; absent when `invalid` |
| `full_tunnel` | boolean | |
| `kill_switch` | boolean | |
| `error` | string | Present when `failed` or `invalid`, and when `reconnecting` because the tunnel ended and is being started again |

`report` in a status answer is the tunnel's own
[status report](../guide/status.md): the peer's state, its traffic counters, and how long ago
it was heard from.

Things to rely on:

- `connect` answers as soon as the tunnel has started, not when it is connected. Poll
  `networks` or `status` to follow it from `connecting` to `connected`; once a second is
  plenty. A tunnel that cannot start at all, for example because a key file is missing, fails
  the `connect` itself with the reason.
- `connect` to the network that is already connected succeeds, and so does `disconnect` when
  nothing is connected, so a retry is always safe.
- A client has two seconds to send its request, and a request line may be at most 64 KiB.
- New members may be added to answers. Ignore members you do not know.

## From Rust

```rust,ignore
{{#include ../../../examples/daemon_control.rs:client}}
```

`daemon::request` blocks for the round trip, which is local and short, except for
`Disconnect`, which waits for the tunnel to undo its changes. From async code, call it in
`spawn_blocking`.

`io::Error` means the daemon could not be reached: `NotFound` or `ConnectionRefused` when it is
not running, `PermissionDenied` when the socket is its owner's alone.

## Embedding a manager

`Manager` has no socket of its own. `Manager::handle` takes a `Request` and returns a
`Response`, so you can put it behind D-Bus, an HTTP server on loopback, or anything else:

```rust,ignore
{{#include ../../../examples/daemon_control.rs:daemon}}
```

`Manager::linux` runs real tunnels, each on a thread of its own. `Manager::new` takes a
`Launcher`, the function that starts one tunnel, which is how the example and the tests run
without privileges, and how you would start tunnels on your own device and socket types:

```rust,ignore
{{#include ../../../examples/daemon_control.rs:launcher}}
```

Call `Manager::shutdown` before your process exits. It stops the connected tunnel and waits
until its routes and firewall rules are gone.

`Manager::remembering(path)` makes a manager record the connected network in a file, and
`Manager::restore` connects it again after a restart. A `Request::Disconnect` forgets it;
`Manager::shutdown` does not, which is the difference between the person's wish and a reboot.

### Staying connected

A network that was connected stays wanted until a `Request::Disconnect`. When its tunnel ends
by itself, the manager starts it again: after one second, then two, four, and so on up to a
minute, starting over once a tunnel has held for a minute. `Manager::with_retry_pauses(first,
longest)` changes the two numbers.

The manager has no task of its own, so something has to give it the chance.
`ControlSocket::serve` does, between requests. If you drive a manager yourself, run this
beside your own work:

```rust,ignore
loop {
    manager.attention().await; // the tunnel ended, or it is time to try again
    manager.tend().await;      // notice it, or start it
}
```

`attention` can be dropped at any point, so it fits in a `select!` with whatever else you
wait for. `Manager::retrying` names the network that is waiting for its next attempt; in the
list it is `reconnecting`, with the reason in `error`.

A tunnel with a kill switch leaves it in place when it ends with an error. That is what keeps
the device closed between attempts. `Manager::with_release` gives the manager the function
that removes it, which it calls once the network is no longer wanted: on disconnect, when a
connection that was asked for could not start, and when the network has been removed.
`Manager::linux` sets it up.

`daemon::run` is all of it together: the manager, the socket, restoring, reconnecting,
readiness and watchdog reports to `systemd`, and a clean stop.

Run the whole example with `cargo run --example daemon_control`.

## Who may connect

`ControlSocket::bind(path, None)` creates the socket with mode `0600`: only its owner can
connect.

`ControlSocket::bind(path, Some(group_id))` lets anyone connect and decides per connection.
The kernel says which user is at the other end (`SO_PEERCRED`), and the daemon admits root,
its own user, and members of the group according to `/etc/passwd` and `/etc/group` *as they
are at that moment*. So adding a user to the group works at once, with no new login, and so
does removing one. Two consequences worth knowing:

- It is the user that counts, not the groups a process happens to run with. A process running
  with the group but as a user who is not a member is refused.
- Users and groups that exist only in a directory service (LDAP, SSSD) are not found.

`ControlSocket::bind_checked(path, |user_id| …)` is the same with your own rule.

There is no finer permission: a user who is admitted can do everything, including joining a
network from an invite of their choosing and sending the device's traffic through it. Decide
who is in the group accordingly.

Names in requests are never paths. A network's name may contain letters, digits, `_`, `-` and
`.`, and everything the daemon reads or deletes is one of four files derived from that name in
its own directory.
