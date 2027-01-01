# Architecture

How Quantunnel is put together, and why. The wire protocol has its own document,
[protocol.md](protocol.md). How to use the programs and the library is in
[the book](https://kunal171.github.io/quantunnel/); what changed in each release is in
[CHANGELOG.md](../CHANGELOG.md).

> This is an unaudited protocol and implementation. Use it with caution, and weigh that before
> relying on it to protect traffic that matters.

## The pieces

```text
            a person                         another program
               │                                   │
        quantunnel-app                      quantunnel net …
               └───────────────┬───────────────────┘
                     one JSON line each way
                   on a Unix socket, no privileges
                               │
                       quantunnel daemon          holds CAP_NET_ADMIN
                               │                  one tunnel per connected network
                               ▼
     quantunnel up <file>  ─▶  runtime  ─▶  tunnel  ─▶  handshake, crypto, wire
     (client or server)        tokio,       state        no I/O at all
                               UDP, TUN     machines
                               │
                         platform/linux           TUN, routes, DNS, nftables
```

## Workspace and dependency direction

The root `quantunnel` package preserves the SDK module paths and owns the
executable entry point. The implementation lives in these workspace members.

| Package | Directory | Responsibility |
|---|---|---|
| `quantunnel-core` | `crates/core` | Dependency-free `no_std` identity ID and protocol sizes |
| `quantunnel-wire` | `crates/wire` | Header and message codecs, depending only on core |
| `quantunnel-crypto` | `crates/crypto` | Identities, key schedule, replay window and packet protection |
| `quantunnel-handshake` | `crates/handshake` | Initiator, responder and cookies |
| `quantunnel-tunnel` | `crates/tunnel` | Endpoints, timers, IP parsing and routing |
| `quantunnel-runtime` | `crates/runtime` | Tokio event loops, queries and packet device interface |
| `quantunnel-platform-linux` | `crates/platform-linux` | TUN, routes, firewall and resolver |
| `quantunnel-daemon` | `crates/daemon` | Configuration, enrollment, key files, supervision and local control |
| `quantunnel-cli` | `crates/cli` | Argument parsing and command execution |
| `quantunnel-app` | `app` | Desktop UI, distributed through GitHub releases |

The wire decoder shares only field sizes and the public identity identifier
with the crypto implementation. Packet protection consumes the wire header.
The handshake uses both packages. The tunnel engine consumes the handshake
and re-exports its protocol dependencies so a client can construct identities
and endpoints with one dependency. Only core currently supports `no_std`.
The split adds no process isolation and changes no wire bytes.

The Tokio driver accepts a `PacketDevice`. Linux implements that trait and the
daemon combines them. The CLI library calls the daemon APIs, while
`src/main.rs` calls the CLI library. This keeps `cargo install quantunnel`
working. The desktop uses the Linux SDK without the CLI. Teaching-only math
stays in `src/learning`.

See the [feature migration guide](../book/src/sdk/overview.md) and
[workspace release procedure](releasing-crates.md). Run
`scripts/check-modules.sh` to build the layers separately and check their
normal dependency trees. A workspace build alone can unify Cargo features.

Three rules shape it:

- **`wire`, `crypto`, `handshake`, `net` and `tunnel` do no I/O.** They take bytes and the
  current time, and return bytes and actions. Every state transition is therefore testable in
  memory, including under simulated loss, duplication, delay and reordering, and the protocol
  can be embedded in a program with its own sockets and event loop.
- **Configuration is a plain value before it is a file.** `Config` can be built in code; the
  TOML loader is one way to get one, and both go through the same validation, whose errors
  name the offending key. Unknown keys are errors: a misspelt option must never be silently
  ignored.
- **`crates/platform-linux` is the only place that changes the operating system** or runs another
  program. Building a ruleset or a route plan is pure, and the executor is separate, so the
  ordering, rollback and stale-state handling are tested without privileges.

## A tunnel endpoint

A client or a server is one asynchronous loop on one `tokio` task:

```text
loop {
    select! {
        datagram = udp.recv()       => endpoint.handle_datagram(..)
        packet   = device.recv()    => endpoint.handle_inner_packet(..)
        _        = next timeout     => endpoint.handle_timeout(..)
        query    = queries.next()   => query(&mut endpoint)
        _        = shutdown         => break
    }
    // then carry out the actions the endpoint returned
}
```

All mutable state belongs to that task, so there are no locks around the protocol. Questions
from outside, such as a status report or a change to a server's peers, arrive as closures on
the `queries` branch and run between two steps of the loop.

The library can be used at three levels, and each is an example in `examples/`:

1. `runtime::run` and its relatives: the whole Linux tunnel from a `Config`.
2. `runtime::event_loop`: the loop above with your own socket and your own `PacketDevice`.
3. `tunnel::ClientTunnel` and `tunnel::ServerTunnel` directly, with no runtime at all.

### Client

```text
Handshaking ─▶ Established ─▶ (rekey: a pending session beside the current one) ─▶ Established
Established ─▶ Reconnecting (keepalives unanswered, or the session expired) ─▶ Established
```

While it reconnects, the routes and the kill switch stay in place, so traffic is dropped
instead of leaving by another way.

### Server

```text
peers:    identity ID   ─▶ name, public identity, allowed addresses, endpoint, sessions
sessions: receiver ID   ─▶ the peer and which of its sessions
pending:  receiver ID   ─▶ a handshake in progress (bounded, short-lived)
routes:   inner address ─▶ the peer whose allowed addresses contain it
```

A peer has no configured address. The server learns where a peer is from the datagrams it
sends, and moves the endpoint only on the newest authenticated frame of the current session.
An inner packet from a peer must come from that peer's allowed addresses. Peers are added and
removed while the server runs: the server reads its configuration again when the file changes
(it compares the file's number, time and length every two seconds) or on `SIGHUP`, and applies
the difference without disturbing the others. Nothing has to reach the running process to add
a device, which is what lets `invite::create` be all there is to it.

A peer may carry `expires`, the moment the server stops serving it. The limit is state the
server does not have to keep: it stands in the configuration, as a date and time with its
offset, and the server compares it with its own clock. A peer whose time is up is not enrolled,
at start and at every reload, as if its block were not there; and a running server looks once
a second, never longer, whether an enrolled peer's time has come, and then removes it from the
tunnel, which ends its session. The check is that short so that a clock set while the server
runs is noticed. `config::Expiry` holds the moment and never reads a clock; whoever asks
whether it has passed says what time it is, which keeps `config` and the tests free of one.

Public-key work is done only for clients that have earned it: a bounded table of pending
handshakes, a cookie that proves a client receives at the address it sends from once the table
is half full, and a rate limit per source address.

## What a tunnel changes on the host, and when it undoes it

| Change | Who | Undone |
|---|---|---|
| TUN interface with its address, its IPv6 address if it has one (`interface.address6`), and packet size (`interface.mtu`, 1380 unless set) | both | always, on any exit |
| Routes for a full tunnel: IPv4, and IPv6 when the tunnel has an IPv6 address and the server's `allowed_ips` name `::/0` | client | always |
| Resolver policy (`systemd-resolved`) | client with `dns` | always |
| IPv6 block table | client with a full tunnel and no kill switch | always |
| Kill switch table | client with `kill_switch` | **only on a requested stop** |
| IPv4 forwarding and a translation table | server with `nat` | always; forwarding only if the server turned it on |
| IPv6 forwarding, a second translation table, and `accept_ra` raised from 1 to 2 on interfaces that listen to a router | server with `nat` and `interface.address6` | always; forwarding and `accept_ra` only if the server turned forwarding on |

The kill switch is the exception on purpose. A kill switch that disappears when the client
dies does not protect against the client dying, so a tunnel that ends with an error, or is
killed, leaves the table in place. The next start replaces it; `quantunnel kill-switch off`
removes it; and the daemon removes it when the person disconnects.

Each `nftables` table is one script that replaces any table of the same name in a single
transaction, so a table left by an earlier process is never an error and there is no moment
with half the rules.

Reading from a TUN descriptor whose interface has been deleted never completes: the kernel
reports an error condition without readability. The device therefore checks every two seconds
that the interface it created still exists, by its kernel index, and ends the tunnel with an
error when it does not.

## Invites and server setup

Enrolling a device by hand is a key pair on each side, a block in the server's file, and a
client configuration that agrees with it. `invite::create` does all of it on the server and
writes one file: it picks the first free address, creates the device's identity, appends a
`[[peer]]` block leaving the rest of the file as it was, and puts the device's private key,
the server's public key, and the settings into the invite. `invite::accept` turns that file
into a configuration and keys on the device. An invite contains a private key and is treated
like a password.

`setup::create_server` writes a new server's keys and configuration and never touches one that
exists. The server's public address goes into the file's `[server]` section, so later invites
need not be told it. Finding that address is done without asking anyone: the system is asked
which address it would send from, and it is used only if it is public. A lookup service on the
internet would be a request to a third party from a tool whose purpose is privacy.

**A server's address may be a host name** (`net::server_address::ServerAddress`), for a server
whose address changes. It stays text in the configuration and the invite, and is looked up by
`runtime::resolve` once per tunnel start, before any system change, in the IP version of the
tunnel's socket. Everything after that, the kill switch and the route to the server included,
works on the address found.

- *Why not look it up again while running.* A full tunnel sends the system's resolver through
  the tunnel, and the kill switch lets nothing else out, so a tunnel without its server cannot
  ask. Letting DNS past the kill switch would be the leak the switch exists to prevent.
- *The one start that cannot ask.* The daemon starts a failed tunnel again with its kill
  switch still held. For that, the address each name last stood for is kept in memory for the
  life of the process and used when the lookup fails.
- A false DNS answer cannot impersonate the server, whose identity is pinned; it can only
  stop the device connecting.

**`quantunnel server doctor` says why devices cannot connect.** The cause is nearly always
outside the tunnel, and found in a different place each time: the service manager, the
machine's firewall, the provider's. `doctor::examine` is a pure function from a `ServerFacts`
value to findings, each with a level and the commands that put it right; the command only
gathers the facts. A program that manages servers can gather them its own way.

- *The signal it turns on.* The server counts every datagram that reaches its port, from
  anyone, and reports the count on its status socket. Whether a provider's firewall lets the
  port through cannot be seen from the machine, and asking a service on the internet to probe
  it would be a request to a third party. Zero arrivals after a device has tried says the same
  thing, and needs nobody.
- *Arrivals outrank rules.* A firewall whose rules do not look like the ones setup suggests is
  only called closed while nothing arrives. Once datagrams arrive it is evidently open.
- *It changes nothing.* It prints commands for the person to run, as setup does: a server does
  not change a firewall it did not install unless it is asked to.
- *Opening is asked for, and narrow.* `server open-firewall`, and `server setup
  --open-firewall`, run those same commands. `HostFirewall::steps` names them for the part
  that is closed; the command asks the firewall before, runs what is missing, and asks again
  after, so a run that changed nothing useful is an error and a second run is a no-op. An
  `iptables` rule is looked for before it is inserted, because inserting twice makes two.

## The daemon

Starting a tunnel takes `CAP_NET_ADMIN`. A desktop application should have none of that, so
the privileges live in a small service, and everything else talks to it.

- **Protocol.** One JSON object on one line each way per connection to a Unix socket:
  `networks`, `status`, `connect`, `disconnect`, `join`, `leave`, and for the servers this
  machine runs `servers`, `invite`, `revoke`. Requests are handled one at a time. A request is
  at most 64 KiB and has two seconds to arrive.
- **Servers are managed, not run.** A server is a `quantunnel@<name>` service of its own. The
  daemon reads the same directory, so it lists each server with its devices, asks the
  server's status socket which of them are connected, and adds or removes a device by
  rewriting the server's file with `invite::create` and `invite::revoke`. It never signals the
  server: a running server watches its file. The answer to `invite` carries the only copy of
  the device's private key, in a type that is not printed and is erased when dropped.
- **`Manager`** does the work and has no socket, so a program can drive it directly and tests
  give it tunnels that need no privileges. It keeps two maps by network name: the tunnels
  that are running, and the networks waiting to be started again. Each real tunnel gets a
  thread and an event loop of its own, so traffic is never held up by a request or by another
  network.
- **Which networks may be connected together.** Any that do not get in each other's way, and
  `connect` checks two things against every network that is running or waiting. A full tunnel
  must be the only one: it owns the default routes, the DNS policy and the kill switch, and
  those are host-wide, so a second network beside it would either leak past them or be cut
  off by them. And two networks whose inner address ranges overlap are not connected
  together, because a route for the shared addresses can lead into only one of them. The
  daemon refuses the newcomer with a sentence that names the network in the way, and never
  disconnects one network to make room for another: which of the two matters more is the
  person's to say.
- **Interface names.** Each connected network has an interface of its own. It is the name in
  its configuration, or the first free `qtunN` when another connected network has that name,
  which is the usual case because `qtun0` is the default. The file is not rewritten; the name
  is chosen each time the tunnel is started.
- **Who may use it.** With a group configured, anyone may connect to the socket and the daemon
  decides per connection: the kernel says which user is at the other end, and root, the
  daemon's own user, and members of the group according to `/etc/passwd` and `/etc/group` *as
  they are at that moment* are admitted. Being added to the group therefore works at once,
  with no new login. It is the user that counts, not the groups a process runs with.
- **A connection is a wish that lasts.** The networks a person connected are one remembered
  set, recorded in a state file and all connected again when the daemon starts, so they
  survive a reboot. A state file written by a version that knew one network is still read. A
  tunnel that ends by itself is started again after one second, then two, four, and so on up
  to a minute between attempts, with the network shown as `reconnecting` and the reason; each
  network has its own count and the others carry on. Only `disconnect` ends that, for the
  network it names or for all of them, and it also removes a kill switch a failed tunnel
  left. There is at most one, because a kill switch belongs to a full tunnel.
- **The manager has no task of its own.** `attention()` completes when any tunnel has ended or
  any attempt is due, and `tend()` acts on it. The socket's serve loop selects between the next
  connection and `attention()`, so the daemon wakes only when there is something to do.

## The desktop application

`app/` is in parts, so that almost all of it is tested without a window:

- `model`: what is known and what the person is doing. Pure.
- `worker`: a thread that talks to the daemon and polls it, behind a `Transport` trait.
- `ui`: a function from the model to widgets and a list of actions the person asked for.
- `app`: the `eframe` glue between them.
- `tray`: the icon in the panel.
- `instance`: one window per session.

The interface is exercised by headless click tests. It has no privileges and stores nothing:
closing the window changes nothing, because the daemon holds the connection.

On a computer that runs a server the same window lists its devices and adds and removes them,
through the daemon's `servers`, `invite` and `revoke`. The one thing the window holds is the
invite of a device it has just added, which nothing else has a copy of: it stays in the model,
unprinted, until the person has saved it to a file that only they can read or has removed the
device again. A daemon older than the window answers `servers` with an error, and the window
then simply shows no servers.

**The icon in the panel is a process of its own**, `quantunnel-app --tray`, started at login
from `/etc/xdg/autostart` and by the window when it opens. It is the same model and worker
with a different face: `tray::view` is a function from the model to a colour, a line of text
and a menu, and a thin layer publishes that as a `StatusNotifierItem` on the session's D-Bus.

- *Why not inside the window's process.* The icon has to be there when no window is, and a
  hidden window is not reliably given turns by every desktop. A process without a window has
  no such problem, uses no graphics memory, and is there after login before anyone opens
  anything. Each can end without the other.
- *Why `StatusNotifierItem` directly.* It is what current panels read, and speaking it over
  D-Bus (the `ksni` crate, on `zbus`, which the window's accessibility support already
  brings) needs no GTK. The usual tray libraries bring GTK and its main loop.
- *The picture is drawn in code* and sent as pixels, so it does not depend on an icon theme
  having been refreshed after the install.
- *What it shows changes only when the state does.* Traffic counters are left out, so the
  panel is told something a few times a session, not every second.
- A lock in the session's runtime directory keeps it to one icon. The window is kept to one
  by a socket there: a later start asks the first to come to the front and ends. That is how
  the icon's **Open Quantunnel** works: it only starts the program.

## Running as a service

`quantunnel up` is a foreground process, and `systemd` supplies restart and logging.

- `quantunnel@<name>.service` runs `/etc/quantunnel/<name>.toml`. It is `Type=notify`: a
  client is ready after its first handshake, a server as soon as it listens. A watchdog is fed
  from the same task as the event loop, so a hung loop is noticed.
- A client has no start timeout. With one, an unreachable server would make `systemd` stop the
  client cleanly, which removes the kill switch.
- `quantunnel-daemon.service` runs the daemon with a state directory.
- Both run as root with only the capabilities they use and with the file system read-only,
  because `systemd-resolved` accepts resolver changes only from root.
- Service-manager notification is implemented in `runtime/notify.rs` without a dependency.

Logs go to standard error. `info` records lifecycle events; per-packet detail exists only at
`trace`. Keys, shared secrets, invites and inner packet contents are never logged.

## Packaging

Each release has, for x86-64 and for 64-bit Arm, an archive with an installer and a Debian
package. They are built on the oldest system they support, because a program runs on the C
library it was built against and on newer ones; the package's dependency on the C library is
measured from the programs, not written by hand. The package installs under `/usr` and the
installer under `/usr/local`, so they never overwrite each other. Removing the package keeps
the networks and keys; purging deletes them.

Servers are often older than desktops: RHEL 9 and its relatives, Oracle Linux among them, have
an older C library than the one those packages are built against. So the command is also built
for the `musl` target, **statically linked**, and published as an archive and as an `.rpm`. It
depends on nothing of the system it runs on. This is possible because nothing in the command
is C code. The desktop application is not built this way: a window needs the system's
graphics libraries, which are loaded at run time and bring the system's C library with them.
The `quantunnel` `.rpm` therefore holds the command and the services only. The application
is a second `.rpm`, `quantunnel-app` (`scripts/build-app-rpm.sh`), made from the same build
as the `.deb`: it requires `quantunnel` at its own version, and the C library version it was
built against, which is read from the program itself. A system with an older library refuses
the package instead of installing a program that cannot start.

One difference follows from static linking: host names are looked up by the C library that is
linked in, from `/etc/hosts` and the resolvers in `/etc/resolv.conf`, without the system's
other name sources. A lookup that nothing answers ends by timeout, not at once.

The [installation guide](../book/src/guide/install.md) explains how to verify `get.sh`
before running it as root. The release workflow embeds the version and package digests
with `scripts/stamp-get.sh` before attesting the script. The installer chooses a Debian
package, RPMs or a static archive and checks all selected files against those pins before
installation. Offline installation requires the matching script. For a different online
version the installer requires a GitHub attestation for each package from the release
workflow at the requested tag.

## Testing

| Level | What | Needs root |
|---|---|---|
| Unit | codecs, key schedule, state machines, configuration, rule builders, the daemon's manager on paused time, the application's model and interface | no |
| Simulated network | client and server state machines with loss, duplication, delay and reordering | no |
| Loopback sockets | real UDP handshakes and traffic, the control socket, the command line | no |
| `scripts/e2e.sh` | the real program with TUN interfaces, routes and `nftables` in throwaway network namespaces: tunnels, kill switch, reloads, the daemon, two networks connected at once, a deleted interface, a server found by name, a server passing traffic to a stand-in internet and judged by the doctor | no, with user namespaces |
| `scripts/systemd-check.sh` | both units under a real `systemd` with their sandboxes | yes |
| `scripts/tray-check.sh` | the icon in the panel on a session bus of its own, against a real daemon: read and clicked over D-Bus as a panel does | no |
| `scripts/install-check.sh`, `scripts/deb-check.sh` | the installer and the package, installed as a person would | yes |
| `scripts/e2e-in.sh` | `e2e.sh` with the static command inside AlmaLinux 8 and Oracle Linux 9 containers, against their own `nftables` and `iproute` | a privileged container |
| `scripts/rpm-check.sh` | the `.rpm` installed in AlmaLinux 8, Oracle Linux 9, Fedora and Amazon Linux containers | no, with docker |
| `scripts/app-rpm-check.sh` | the application's `.rpm` with the command's in a Fedora container: installed, its files, the autostart file kept through an upgrade, removal; and refused in AlmaLinux 8 for its C library | no, with docker |
| `scripts/firewall-check.sh` | `server open-firewall` against real firewalls in privileged containers: saved iptables rules as Oracle Cloud's Ubuntu images have them, ufw, and firewalld, each asked afterwards with its own tool | no, with docker |
| `scripts/get-check.sh` | `get.sh` in Ubuntu 22.04 and 20.04, Debian 12, Oracle Linux 9, Fedora and Alpine containers, with and without a desktop: each gets the files meant for it, and a damaged file is refused | no, with docker |

CI runs all of it on every change, on the newest Ubuntu and on Ubuntu 22.04 for both processor
families, with formatting, lints with warnings denied, and the documentation build.

## Experimental selective renewal

The [two-socket SDK driver](../book/src/sdk/event-loops.md#experimental-two-socket-renewal)
uses the same client state machine and one pinned server. With
[explicit renewal configuration](../book/src/guide/configuration.md#selective-multipath-rekeying),
the Linux supervisor binds each socket to its device before connecting.
A full tunnel checks the primary against the existing server route.
When enabled, the kill switch pairs each device with the local UDP port
of its socket and the pinned server's resolved address and port.
The status task reads a snapshot of renewal counters while the event
loop continues servicing queries. See
the [acceptance checklist](../book/src/reference/status.md).

## Not done

- A test between two real machines over the internet.
- `server open-firewall` with saved `iptables` rules opens IPv4 only; `ip6tables` rules that
  reject forwarded packets are the administrator's to open.
- More than one server per client. A full tunnel connected beside another network.
- Platforms other than Linux; a package repository with updates.
- The application's `.rpm` has been installed in containers only: its window and its icon
  have not been looked at on a Fedora desktop.
- The services on an RPM system with SELinux enforcing have not been run.
- An audit.
