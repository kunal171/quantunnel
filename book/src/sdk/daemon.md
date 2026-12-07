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
| `{"command":"status"}` | `{"result":"status","network":{…},"report":{…}}` for the first connected network by name; both members are absent when idle |
| `{"command":"status","network":"office"}` | The same for that network |
| `{"command":"connect","network":"office"}` | `{"result":"done","network":"office"}` |
| `{"command":"disconnect","network":"office"}` | `{"result":"done","network":"office"}` |
| `{"command":"disconnect"}` | Disconnects every connected network: `{"result":"done","network":"office"}` if that was exactly one, `{"result":"done"}` otherwise |
| `{"command":"join","invite":"<text of an invite file>"}` | `{"result":"done","network":"office"}` |
| `{"command":"leave","network":"office"}` | `{"result":"done","network":"office"}` |
| `{"command":"servers"}` | `{"result":"servers","servers":[…]}` |
| `{"command":"invite","server":"office","device":"laptop"}` | `{"result":"invited","server":"office","device":{…},"invite":"<text of an invite file>"}` |
| `{"command":"revoke","server":"office","device":"laptop"}` | `{"result":"done","network":"office"}` |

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

### Several networks at once

Any number of networks can be connected together, and `networks` gives the state of each. A
`connect` is refused, with the other networks left as they were, in two cases:

- one of the two networks is a full tunnel. A network that takes all of the device's traffic
  must be the only one connected;
- the two use overlapping address ranges inside.

The refusal is an `error` whose message names the network in the way, such as
`office is connected and uses 10.210.0.0/24 too; disconnect it before connecting home`.

Each connected network has an interface of its own: the name in its configuration, or the
first free `qtunN` when another connected network already has that name. Since `name` is
`qtun0` unless a configuration says otherwise, expect the second network on `qtun1`; the
`interface` member of its status report says which it got.

### Servers and their devices

The directory the daemon reads also holds the servers this machine runs, as
[`server setup`](../guide/server.md) creates them. The daemon does not run them; it manages
who may connect to them, which is what an application for the person who runs a network needs.

A server is:

| Member | Type | Notes |
|---|---|---|
| `name` | string | The configuration file's name without `.toml` |
| `address` | string | The server's address in its network, with the network's size: `10.210.0.1/24` |
| `address6` | string | The same for IPv6; absent when the network has none |
| `port` | number | The UDP port it listens on |
| `endpoint` | string | Where devices are told to find it; absent when the configuration does not say |
| `nat` | boolean | Whether it passes its devices' traffic on to the internet |
| `running` | boolean | Whether the server answered on its status socket just now |
| `devices` | array | In the order of the configuration |

and a device is:

| Member | Type | Notes |
|---|---|---|
| `name` | string | Unique on the server |
| `addresses` | array of strings | What the device may send from: its IPv4 address, and its IPv6 one if it has one |
| `connected` | boolean | Whether it has a session with the server now; `false` when the server is not running |
| `endpoint` | string | Where the server last heard it from; absent if it has not |
| `seconds_since_received` | number | Absent if nothing has arrived since the server started |
| `expires` | string | When the server stops serving the device, as `2026-12-08T14:00:00Z`; absent for a device that stays |
| `expired` | boolean | Whether that moment had come when the daemon answered. Such a device is still listed and is not served. |

`invite` takes four optional members: `"full_tunnel": true` sends all of the device's traffic
through the server, and with it `"dns": ["10.210.0.1"]` names resolvers for the device and
`"kill_switch": true` turns its kill switch on. `"expires_in": 86400` has the server serve the
device for that many seconds from now, by the daemon's clock, and
[no longer](../guide/invites.md#a-device-for-a-limited-time). The answer's `invite` is the text of an
[invite file](../guide/invites.md), exactly what `join` takes on the device. It holds the
device's private key and the daemon keeps no copy: write it to a file only its owner can read,
hand it over, and delete it. If you cannot keep it, `revoke` the device, because nothing can
make the invite again.

A running server reads its file again when it changes, so a device that was added can connect
within a few seconds and one that was removed is cut off, with nothing else to ask for.

Things to rely on:

- `connect` answers as soon as the tunnel has started, not when it is connected. Poll
  `networks` or `status` to follow it from `connecting` to `connected`; once a second is
  plenty. A tunnel that cannot start at all, for example because a key file is missing, fails
  the `connect` itself with the reason.
- `connect` to a network that is already connected succeeds, and so does `disconnect` when
  nothing is connected, so a retry is always safe.
- `connect` never disconnects anything. A network that cannot be connected beside the ones
  that are is refused, and it is for the person to disconnect one.
- `disconnect` without `network` disconnects everything. A client written when one network
  was the most there could be still does what it meant.
- `status` without `network` describes one network, the first connected one by name. To show
  all of them, ask for `networks` and then for `status` with each name.
- `invite` with a name the server already has is refused, and `revoke` of a name it does not
  have is too, so neither can be repeated blindly; ask for `servers` to see what is there.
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

Call `Manager::shutdown` before your process exits. It stops every connected tunnel and waits
until their routes and firewall rules are gone.

`Manager::active` returns the names of the networks that are connected or connecting, and
`Manager::retrying` those whose tunnel ended by itself and is waiting to be started again;
both are a `Vec<&str>` with every such network in it.

`Manager::remembering(path)` makes a manager record the connected networks in a file, and
`Manager::restore` connects all of them again after a restart and returns their names. A
`Request::Disconnect` forgets the network it disconnects, or all of them without a name;
`Manager::shutdown` forgets none, which is the difference between the person's wish and a
reboot.

### Staying connected

A network that was connected stays wanted until a `Request::Disconnect`. When its tunnel ends
by itself, the manager starts it again: after one second, then two, four, and so on up to a
minute, starting over once a tunnel has held for a minute. Each network has its own count, and
the others are not touched. `Manager::with_retry_pauses(first,
longest)` changes the two numbers.

The manager has no task of its own, so something has to give it the chance.
`ControlSocket::serve` does, between requests. If you drive a manager yourself, run this
beside your own work:

```rust,ignore
loop {
    manager.attention().await; // a tunnel ended, or it is time to try one again
    manager.tend().await;      // notice it, or start it
}
```

`attention` can be dropped at any point, so it fits in a `select!` with whatever else you
wait for, and it wakes for any of the networks. `Manager::retrying` names the networks that
are waiting for their next attempt; in the list each is `reconnecting`, with the reason in
`error`.

A tunnel with a kill switch leaves it in place when it ends with an error. That is what keeps
the device closed between attempts. A kill switch belongs to a full tunnel, which is always
the only network connected, so there is never more than one to remove. `Manager::with_release` gives the manager the function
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
network from an invite of their choosing and sending the device's traffic through it, and
adding a device of their own to any server this machine runs. Decide who is in the group
accordingly.

Names in requests are never paths. A network's name may contain letters, digits, `_`, `-` and
`.`, and everything the daemon reads or deletes is one of four files derived from that name in
its own directory.
