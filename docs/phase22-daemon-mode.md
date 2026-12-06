# Phase 22: daemon mode

`quantunnel up` was a foreground program that a person started and stopped. This phase lets a
service manager do that: start the tunnel at boot, know when it is usable, restart it when it
fails, and keep its logs. The tunnel itself stays a foreground process; `systemd` supplies the
rest, as the architecture design planned.

## What was built

### Readiness notification

`runtime::notify` speaks the `sd_notify` protocol directly. `NOTIFY_SOCKET` names a Unix
datagram socket, a filesystem path or on Linux an abstract name written with a leading `@`, and
each notification is one datagram of `KEY=value` lines. Three are used:

| Datagram | Sent when |
|---|---|
| `READY=1` | the tunnel can carry traffic |
| `STATUS=…` | the state changes: `connecting to…`, `connected to…`, `reconnecting to…`, `N of M peers connected` |
| `STOPPING=1` | the shutdown future completes, before cleanup starts |

No dependency was added: the protocol is small enough that the module is its complete
implementation, with tests against a socket bound in the test. Without `NOTIFY_SOCKET` nothing is
sent and nothing else changes. A manager that disappears is logged at `debug`; it never stops
the tunnel.

*Ready* means different things for the two roles. A client is ready after its first completed
handshake, because only then does it carry traffic; while it is still handshaking the unit is
*activating*. A server is ready as soon as it listens: it never initiates, so there is nothing to
wait for, and a server with no peers connected is working as intended.

### The unit template

`packaging/systemd/quantunnel@.service` runs `/etc/quantunnel/<name>.toml`:

- `Type=notify`, so `systemctl start` returns when the tunnel is usable and other units can
  order themselves after it.
- `ExecStartPre=quantunnel check`, so a bad configuration fails with the key that caused it
  before anything on the host is touched.
- `Restart=on-failure` with `RestartSec=5`. A failed client keeps its kill switch, and the
  restarted one replaces the stale table, so the host stays closed across the restart.
- `KillSignal=SIGTERM` and `KillMode=mixed`: the tunnel gets the clean-stop signal and removes
  its routes, DNS policy, and kill switch; an `ip` or `nft` child it may be running at that
  moment is not interrupted halfway.
- Ordering after `network-online.target`, `systemd-resolved.service`, and `nftables.service`,
  all optional.

The release tarball ships the unit beside the binary.

### Privileges

The design left open whether the service runs as root with a reduced capability set or as an
unprivileged user with ambient capabilities. It runs as root. The deciding factor is
`client.dns`: `systemd-resolved` authorises `SetLinkDNS` through polkit, which allows root and
interactive sessions and would ask a system service for administrator authentication. A unit that
worked except for DNS would be a trap.

Root keeps only `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` in its bounding set,
which also binds the `ip`, `nft`, and `resolvectl` commands the tunnel runs. The only device it
can open is `/dev/net/tun`; the filesystem is read-only to it; and the usual sandboxing options
apply. The guide explains how a deployment without `client.dns` can switch to an unprivileged
user with `AmbientCapabilities=CAP_NET_ADMIN`.

## Testing

- Unit tests for the notification format, including that a status text with line breaks cannot
  smuggle in a second assignment, and for connecting to a path and, on Linux, to an abstract
  name.
- `scripts/e2e.sh` gained a stand-in service manager, a few lines of Python listening on a Unix
  datagram socket, and checks that the real binary sends `READY=1` after its first handshake,
  `STATUS=connected to <server>`, and `STOPPING=1` on a clean stop.
- The unit file itself is not exercised by CI, which has no `systemd` to run it under. Its
  directives are the documented ones, but the first deployment on a real host is the test.

## Limits

- The unit has no start timeout (`TimeoutStartSec=infinity`). A client whose server is
  unreachable stays *activating* and keeps trying with its kill switch on, and `systemctl start`
  of a dependent unit waits. As first shipped, the unit used the default 90 seconds: `systemd`
  then stopped the client with `SIGTERM`, which is the clean stop, so the kill switch was
  removed until the restart five seconds later. That was fixed in 0.5.0.
- Readiness is reported once. A client that loses its session later stays *active* with the
  status line `reconnecting to …`; a unit that must react to that needs a watchdog, which this
  phase does not add.
- Only `systemd` has a shipped unit. Any supervisor that speaks `sd_notify` or simply captures
  standard error works, but has to bring its own service definition.
