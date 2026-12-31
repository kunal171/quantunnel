# The daemon: connecting without root

`quantunnel up` needs root, because it creates an interface and changes routes. The daemon is
a small service that holds those privileges so that nothing else has to. You ask it to join,
connect, and disconnect:

```bash
quantunnel net join laptop.invite
quantunnel net connect office
quantunnel net list
quantunnel net disconnect office
```

None of these need `sudo`. It is also what [the desktop application](app.md) talks to; see
[The daemon and its protocol](../sdk/daemon.md) to build your own.

## Install it

[The installer](install.md) sets up the service. [Grant access](install.md#grant-daemon-access) separately. By hand, from the release archive or from
`packaging/` in the repository:

```bash
sudo install -m 0644 sysusers.d/quantunnel.conf /etc/sysusers.d/
sudo systemd-sysusers                                   # creates the quantunnel group
sudo install -m 0644 systemd/quantunnel-daemon.service /etc/systemd/system/
sudo systemctl enable --now quantunnel-daemon
sudo usermod -aG quantunnel "$USER"                     # takes effect at once
```

> **Members of the `quantunnel` group can choose where this device's traffic goes**: they can
> join a network from any invite and send everything through it. If this machine runs a
> server, they can also add devices to it and remove them. Add only people you would trust
> with that. Without `--group`, only root can use the daemon.

The daemon looks membership up for every request, so someone you add can connect straight
away, without logging in again, and someone you remove is shut out straight away.

## Use it

| Command | What it does |
|---|---|
| `quantunnel net join <invite-file>` | Joins a network: writes its configuration and keys to `/etc/quantunnel` |
| `quantunnel net list` | Lists the networks this device has joined, and the state of each |
| `quantunnel net connect <network>` | Connects, and waits up to ten seconds for the first handshake |
| `quantunnel net status [<network>]` | Shows a connected network with its traffic counters: the one named, or the first by name |
| `quantunnel net disconnect [<network>]` | Disconnects that network, or every connected network when none is named; routes, DNS, and the kill switch are removed |
| `quantunnel net leave <network>` | Forgets a network and deletes its keys |

```text
$ quantunnel net list
home             disconnected  10.99.0.4/24 via 198.51.100.20:51820
office           connected     10.210.0.2/24 via 203.0.113.10:51820, full tunnel, kill switch
```

`list` and `status` take `--json`. Every command takes `--socket` if the daemon listens
somewhere other than `/run/quantunnel-daemon/control.sock`.

| State | Meaning |
|---|---|
| `disconnected` | Not running |
| `connecting` | Running; the server has not answered yet. It keeps trying. |
| `connected` | Carrying traffic |
| `reconnecting` | The session was lost and is being replaced, or the tunnel itself ended and the daemon is starting it again; then the reason is shown |
| `failed` | A connection you asked for could not start; the error is shown |
| `invalid` | The configuration file cannot be used, and why |

## Several networks at once

Connecting a network leaves the others connected, so a device can be in `home` and `office`
together. Each gets an interface of its own. Two things cannot be combined:

- **A full tunnel is alone.** A network that takes all of this device's traffic must be the
  only one connected, and nothing else can be connected beside it.
- **Address ranges must not overlap.** Two networks that use the same addresses inside cannot
  be connected together, because a packet for such an address could belong to either.

The daemon refuses the second network and says which one is in the way:

```text
$ quantunnel net connect home
error: office is connected and takes all of this device's traffic; disconnect it before connecting home
$ quantunnel net connect lab
error: office is connected and uses 10.210.0.0/24 too; disconnect it before connecting lab
```

Nothing changes for the network that was already connected.

```text
$ quantunnel net list
home             connected     10.99.0.4/24 via 198.51.100.20:51820
office           connected     10.210.0.2/24 via 203.0.113.10:51820
$ quantunnel net disconnect home
disconnected from home
$ quantunnel net disconnect
disconnected from office
```

Each network is looked after by itself: one that stops is started again without touching the
others, and all of them come back after a reboot.

## Servers this machine runs

If this machine is also a [server](server.md), the daemon manages its devices, so that needs
no `sudo` either:

| Command | What it does |
|---|---|
| `quantunnel net servers` | Lists the servers, their devices, and which of them are connected |
| `quantunnel net invite <server> <device>` | Adds a device and writes `<device>.invite`, the one file it needs to join |
| `quantunnel net revoke <server> <device>` | Removes a device; it is cut off within a few seconds |

```text
$ quantunnel net servers
office           running, UDP port 51820, reached at 203.0.113.10:51820, passes traffic on
  laptop         10.210.0.2, fd4c:91e2:7a10::2    connected from 198.51.100.7:40112
  phone          10.210.0.3, fd4c:91e2:7a10::3    not connected
```

`invite` takes `--full-tunnel`, `--dns`, `--kill-switch`, `--expires` and `--output`, as
[`quantunnel invite`](invites.md) does, and the file it writes is the same. `servers` takes
`--json`.

The daemon does not start or stop a server; `quantunnel@<name>` does. A running server notices
that its file changed, so nothing has to be reloaded.

## What to know

- **Several networks can be connected**, unless one of them takes all traffic or two use the
  same addresses; see [Several networks at once](#several-networks-at-once).
- **A connection lasts until you disconnect.** The daemon remembers every network you
  connected and connects them again when it starts, so they come back after a reboot, before
  anyone logs in. `disconnect` is what ends that. Start the daemon with `--no-restore` to have
  it idle after every start instead.
- **A tunnel that ends by itself is started again.** If its interface is deleted, or it stops
  with an error, the daemon starts it again after one second, then two, four, and so on up to
  a minute between attempts, for as long as it takes. Meanwhile the network shows as
  `reconnecting` with the reason. A tunnel that merely loses its server never stopped: it
  keeps trying by itself, as before.
- **Only `disconnect` ends that.** While a network is being reconnected it still counts as
  connected: leaving it is refused until you disconnect it, and so is connecting a network
  that could not be connected beside it. `quantunnel net connect <name>` on it makes the next
  attempt now.
- **One or the other.** Do not run the same network through the daemon and as
  `quantunnel@<name>`.
- **A kill switch is removed by `disconnect`** and by stopping the daemon, which are both clean
  stops. It belongs to a full tunnel, which is always the only network connected. It stays in
  place between two attempts to start a tunnel again, so nothing leaves
  unprotected in the meantime, and `disconnect` removes it then too. It also stays if the
  daemon is killed or crashes; `sudo quantunnel kill-switch off` removes it.
- **`leave` is local.** The server still accepts the device's key until someone runs
  `quantunnel revoke` there.
- Networks you wrote by hand work too: any client configuration `/etc/quantunnel/<name>.toml`
  is listed.

## Without systemd

```bash
sudo quantunnel daemon --group quantunnel
```

| Option | Default |
|---|---|
| `--dir` | `/etc/quantunnel` |
| `--socket` | `/run/quantunnel-daemon/control.sock` |
| `--group` | none: only the user the daemon runs as may connect |
| `--state` | `/var/lib/quantunnel/daemon.json`: which networks to connect again at the next start |
| `--no-restore` | off: remember nothing, and start idle every time |

`SIGINT` or `SIGTERM` disconnects every network and exits. The networks are still remembered
for the next start.
