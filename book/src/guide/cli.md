# Command line

```text
quantunnel keygen <private-key-file> <public-key-file>
quantunnel id <public-key-file>
quantunnel server setup [<network>] [--endpoint <address>] [options]
quantunnel server doctor [<network or config-file>]
quantunnel server open-firewall [<network or config-file>]
quantunnel invite <network or config-file> <name> [options]
quantunnel join <invite-file> [--dir <directory>]
quantunnel revoke <network or config-file> <name>
quantunnel daemon [--dir <directory>] [--socket <path>] [--group <group>]
quantunnel net list|join|leave
quantunnel net connect <network>
quantunnel net status [<network>] [--json]
quantunnel net disconnect [<network>]
quantunnel net servers|invite|revoke
quantunnel check <config-file>
quantunnel up <config-file>
quantunnel status [--json] <config-file>
quantunnel kill-switch off
```

| Command | What it does | Needs root |
|---|---|---|
| `keygen` | Creates a new identity. Refuses to overwrite a file. The private file is written with mode `0600`. | no |
| `id` | Prints the identity ID of a public key file | no |
| `server setup` | Creates a server: keys, a configuration in `/etc/quantunnel`, and a running, enabled service. See [Running a server](server.md). | yes |
| `server open-firewall` | Opens this machine's own firewall (ufw, firewalld, or saved iptables rules) for a server, and says what it ran. Runs only what is missing. See [Firewalls](server.md#firewalls). | yes |
| `server doctor` | Looks at a server and says what is wrong and what to run. Exits with `1` when something has to be put right. See [When a device cannot connect](server.md#when-a-device-cannot-connect). | no; with root it looks at the firewall too |
| `invite` | Adds a device to a server's configuration, writes an invite file for it, and reloads the server if it runs as a service; a running server sees the change by itself either way. See [Inviting devices](invites.md). | write access to the configuration |
| `join` | Turns an invite into a device's configuration and keys, in `/etc/quantunnel` or `--dir` | write access to the directory |
| `revoke` | Removes a device from a server's configuration, and reloads the server if it runs as a service | write access to the configuration |
| `daemon` | Runs the service that connects this device's networks on request. See [The daemon](daemon.md). | yes |
| `net …` | Asks the daemon to list, join, connect, disconnect, or leave networks, and to list this machine's servers and add or remove their devices. Several networks can be connected at once; `status` and `disconnect` take the name of one, and without a name `status` shows the first and `disconnect` disconnects them all. See [The daemon](daemon.md). | no: membership of the daemon's group |
| `quantunnel-app` | A separate program: [the desktop application](app.md) | no |
| `check` | Validates a configuration and every key file it names, and prints a summary | no |
| `up` | Runs the tunnel until `SIGINT` or `SIGTERM`, then undoes every system change | yes |
| `status` | Asks the running tunnel described by the file what it is doing, through its `status_socket`; `--json` prints the report as JSON | the socket's owner |
| `kill-switch off` | Removes a kill switch left behind by a client that did not stop cleanly | yes |

Global option: `--log-level <LEVEL>`, or the `QUANTUNNEL_LOG` environment variable.

When `NOTIFY_SOCKET` is set, as it is for a `systemd` `Type=notify` service, `up` reports
readiness and status there; see [Running as a service](systemd.md).

Exit status is `0` on success, `1` on an error, and `2` on a usage error. Errors are one line on
standard error starting with `error:`.

## Signals

| Signal | Effect on `quantunnel up` |
|---|---|
| `SIGINT`, `SIGTERM` | Clean stop: the kill switch, DNS policy, and routes are removed |
| `SIGHUP` | A server reads its file again at once and applies the peers, as it does by itself within two seconds of the file changing; a client logs that it ignores it |

## What `check` prints

```text
configuration ok: laptop.toml
role       client
interface  qtun0 10.210.0.2/24, UDP 0.0.0.0:0
identity   9bff07d4…
peer       server 097ba05a… at 203.0.113.10:51820, allowed 0.0.0.0/0
status     socket /run/quantunnel/office.sock
routing    full tunnel on, DNS 10.210.0.1
firewall   kill switch on, IPv6 blocked
```

What `status` prints is in [Asking a running tunnel](status.md).
