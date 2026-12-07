# Running as a service

`quantunnel up` is a foreground program. To start a tunnel at boot, restart it when it fails, and
keep its logs, run it under `systemd` with the unit template shipped in every release and in
[`packaging/systemd/`](https://github.com/kunal171/quantunnel/tree/master/packaging/systemd).

## Install the unit

```bash
sudo install -m 0644 systemd/quantunnel@.service /etc/systemd/system/
sudo systemctl daemon-reload
```

The unit is a template: `quantunnel@office` runs `/etc/quantunnel/office.toml`. Put the
configuration and the key files it names there, readable by root only. The unit creates
`/run/quantunnel`, so the configuration can name a status socket there:

```toml
[interface]
status_socket = "/run/quantunnel/office.sock"
```

```bash
sudo mkdir -p /etc/quantunnel
sudo cp office.toml laptop.key server.pub /etc/quantunnel/
sudo chmod 0600 /etc/quantunnel/laptop.key
sudo quantunnel check /etc/quantunnel/office.toml
```

Then:

```bash
sudo systemctl enable --now quantunnel@office    # start now and at every boot
systemctl status quantunnel@office
journalctl -u quantunnel@office -f               # the tunnel's log
```

Several tunnels on one host are several instances, each with its own configuration file and a
different `interface.name`.

## What "started" means

The unit is `Type=notify`. `systemctl start` returns, and the unit counts as active, only when
the tunnel can carry traffic:

- a **client** after its first completed handshake,
- a **server** as soon as it listens; a server never initiates, so there is nothing to wait for.

A unit that needs the tunnel can therefore order itself after it:

```ini
[Unit]
After=quantunnel@office.service
Requires=quantunnel@office.service
```

Until the first handshake completes the unit is *activating*. If the server cannot be reached
at all, the start times out after `systemd`'s default of 90 seconds, the unit fails, and
`Restart=on-failure` tries again after five seconds.

`systemctl status` shows what the tunnel is doing:

```text
     Active: active (running) since Fri 2026-12-05 09:12:03 UTC; 2h ago
     Status: "connected to 203.0.113.10:51820"
```

The status line becomes `reconnecting to …` when the server stops answering, and on a server it
counts the connected peers: `3 of 5 peers connected`. For the full picture, every peer with its
state and address, use `quantunnel status` on the configuration file; see
[Asking a running tunnel](status.md).

## Stopping and restarting

`systemctl stop` sends `SIGTERM`, which is the clean stop: routes, DNS policy, and the kill
switch are removed, and the unit reports that it is stopping so a slow cleanup is not mistaken
for a hang.

When the tunnel fails on its own, the kill switch stays in place, as described in
[Full tunnel, DNS, and the kill switch](full-tunnel.md#kill_switch). `systemd` restarts the
service, and the new process replaces the stale table. Between the failure and the restart the
host stays closed.

## Changing peers without a restart

Edit the server's configuration file and check it. The running server reads the file again
within two seconds of the change; a reload makes that at once:

```bash
quantunnel check /etc/quantunnel/office.toml
sudo systemctl reload quantunnel@office
```

The server adds the peers that are new and removes the ones that are gone. Everyone else stays
connected. See [Adding and removing peers](server.md#adding-and-removing-peers).

## A server that cannot be reached

A client counts as started only after its first handshake. The unit sets
`TimeoutStartSec=infinity`, so a client whose server is unreachable stays *activating* and keeps
trying for as long as it takes, with its routes and kill switch in place. `systemctl start`
waits with it; use `systemctl start --no-block` if you do not want to.

Do not give the unit a start timeout if you use the kill switch. When a start times out,
`systemd` stops the service with `SIGTERM`, and a requested stop removes the kill switch.

## Watchdog

The unit sets `WatchdogSec=30`. The tunnel tells `systemd` that it is alive every 15 seconds
from the same task that runs the tunnel, so a process whose event loop has stopped, however
that happened, is killed and restarted. A tunnel that is merely *reconnecting* is alive and
keeps reporting; only a hang triggers the watchdog.

Without `WatchdogSec=`, or outside `systemd`, nothing is sent.

## Boot order

The unit starts after `network-online.target`, so a client has a route to its server, and after
`systemd-resolved` and `nftables` when those exist, so the DNS policy and the kill switch are not
undone by a daemon that starts later. None of them is required; the unit also works on a host
without them.

With the service enabled, a kill switch is installed during boot, before any user logs in. It
still does not cover the moments before the service starts.

## Privileges

The service runs as root. `systemd-resolved` accepts DNS changes only from root or from an
interactive session, and the kill switch and the TUN interface need `CAP_NET_ADMIN` anyway. The
unit reduces what root can do:

| Setting | Effect |
|---|---|
| `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE` | Every other capability is gone, also for the `ip`, `nft`, and `resolvectl` commands the tunnel runs |
| `DevicePolicy=closed`, `DeviceAllow=/dev/net/tun rw` | The only device the service can open is the TUN interface |
| `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RuntimeDirectory=quantunnel` | The filesystem is read-only to the service except `/run/quantunnel`, and home directories are invisible |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` | UDP, routes through netlink, and the notification socket; nothing else |
| `NoNewPrivileges=yes`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native` | The usual hardening |

If you do not use `client.dns`, the service can run as an unprivileged user with
`AmbientCapabilities=CAP_NET_ADMIN` added and the configuration directory owned by that user.
Both `ExecStartPre` and `ExecStart` then run with the capability.

## Without systemd

The notifications are the plain `sd_notify` protocol: one datagram with `READY=1`,
`STATUS=…`, `WATCHDOG=1`, or `STOPPING=1` to the Unix socket named by `NOTIFY_SOCKET`; the
watchdog interval comes from `WATCHDOG_USEC`. Any supervisor that understands it works. Without
the variables the tunnel sends nothing and runs as before.

Logs go to standard error, one line per event, so any supervisor that captures it has them.
`QUANTUNNEL_LOG` or `--log-level` selects the level.
