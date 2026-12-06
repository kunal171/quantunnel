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

A network is:

| Member | Type | Notes |
|---|---|---|
| `name` | string | The configuration file's name without `.toml` |
| `state` | string | `disconnected`, `connecting`, `connected`, `reconnecting`, `failed`, `invalid` |
| `address` | string | The device's address in the network; absent when `invalid` |
| `endpoint` | string | The server's address; absent when `invalid` |
| `full_tunnel` | boolean | |
| `kill_switch` | boolean | |
| `error` | string | Present when `failed` or `invalid` |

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
not running, `PermissionDenied` when the user is not allowed to use the socket.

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

`daemon::run` is all of it together: the manager, the socket, readiness and watchdog reports
to `systemd`, and a clean stop.

Run the whole example with `cargo run --example daemon_control`.

## Who may connect

`ControlSocket::bind(path, None)` creates the socket with mode `0600`. With
`Some(group_id)` it belongs to that group, with mode `0660`. There is no finer permission: a
user who can connect can do everything, including joining a network from an invite of their
choosing and sending the device's traffic through it. Decide who is in the group accordingly.

Names in requests are never paths. A network's name may contain letters, digits, `_`, `-` and
`.`, and everything the daemon reads or deletes is one of four files derived from that name in
its own directory.
