# Inviting devices

An invite is one small file that carries everything a device needs to join: its address, its
keys, the server's public key, and where the server is. Nobody writes TOML or copies key files.

```text
server                                         device
  quantunnel invite office.toml laptop
        │
        └── laptop.invite ───────────────────▶  quantunnel join laptop.invite
                                                quantunnel up /etc/quantunnel/office.toml
```

## Create an invite

```bash
sudo quantunnel invite office laptop
```

`office` is the network's name, which stands for `/etc/quantunnel/office.toml`; a path to a
configuration file anywhere else works too.

```text
added      laptop to /etc/quantunnel/office.toml
address    10.210.0.2/24
identity   1d16fc19…
invite     laptop.invite (contains a private key: treat it like a password)
```

On a computer with the [desktop application](app.md#run-a-network-from-this-window), the same
is two clicks in its window, and `quantunnel net invite office laptop` does it
[without `sudo`](daemon.md#servers-this-machine-runs).

What it does on the server:

- picks the first free address in the tunnel network, and the IPv6 address with the same
  number when the server's tunnel [has IPv6](server.md#ipv6);
- creates the device's identity;
- writes the device's public key to `peers/laptop.pub` beside the configuration;
- appends a `[[peer]]` block to the configuration file, leaving the rest of the file, comments
  included, as it was.

A running server knows the device within a couple of seconds, with nothing more to run: it
sees that its file has changed. One that runs as the service `quantunnel@office` is also
reloaded for you, and knows the device at once. Devices already connected are not disturbed.

| Option | Meaning |
|---|---|
| `--endpoint ADDRESS:PORT` | Where devices reach the server. Defaults to `endpoint` in the server's [`[server]` section](configuration.md#server), which `quantunnel server setup` writes, and then to the address the server listens on if that is a single one. A host name with a port works too: `vpn.example.com:51820`. |
| `--full-tunnel` | Send all of the device's IPv4 traffic through the tunnel. Without it, only traffic for the tunnel network. |
| `--dns ADDRESS` | A resolver for the device to use through the tunnel; repeatable. Needs `--full-tunnel`. |
| `--kill-switch` | Turn the device's [kill switch](full-tunnel.md#kill_switch) on. Needs `--full-tunnel`. |
| `--expires TIME` | Serve the device for this long and no longer: `30m`, `24h`, `7d`, `2w`. See [a device for a limited time](#a-device-for-a-limited-time). |
| `--network NAME` | What the device calls this network, and the name of its files. Defaults to the configuration file's name. |
| `--output FILE` | Where to write the invite. Defaults to `<name>.invite`. |

## Join

```bash
sudo quantunnel join laptop.invite
```

This writes, in `/etc/quantunnel` (or `--dir`):

| File | Contents |
|---|---|
| `office.toml` | The device's configuration |
| `office.key` | The device's private key, readable by its owner only |
| `office.pub` | The device's public key |
| `office-server.pub` | The server's public key |

Nothing is ever overwritten: if the device has already joined a network of that name, `join`
stops and says so. Then:

```bash
sudo quantunnel up /etc/quantunnel/office.toml           # now
sudo systemctl enable --now quantunnel@office            # or as a service
```

## Remove a device

```bash
sudo quantunnel revoke office laptop
```

The device's block and its key are removed from the server. A server that runs as a service is
reloaded for you; the device is cut off at once and its address is free for the next invite.
A server started by hand cuts it off by itself within a couple of seconds.

## A device for a limited time

For a guest, or for anything that should not be let in for good:

```bash
sudo quantunnel invite office guest --expires 24h
```

```text
added      guest to /etc/quantunnel/office.toml
address    10.210.0.5/24
expires    2026-12-08T14:00:00Z; the server stops serving it then
```

The device joins and connects like any other. When the time is up the server cuts it off by
itself, in the middle of a connection if there is one, and refuses it from then on, also after
a restart. Nothing has to be running or remembered for that to happen: the moment is written
in the device's block of the server's file,

```toml
[[peer]]
name        = "guest"
public_key  = "peers/guest.pub"
allowed_ips = ["10.210.0.5/32"]
expires     = 2026-12-08T14:00:00Z
```

and the server reads its own clock. So:

- To give the device more time, or less, change the line; to let it stay, delete the line. A
  running server takes the change on within a couple of seconds.
- A device whose time is up stays in the file, and keeps its name and address, until you
  [remove it](#remove-a-device). `quantunnel check office.toml` and `quantunnel net servers`
  say which devices those are.
- The limit is the server's. The device is not told, and its invite file does not carry it.
- It depends on the server's clock being right, as certificates do.

## How secret is an invite?

**Whoever holds the invite file can connect as that device**, until the device is revoked. The
file is created readable by its owner only.

- Send it over a channel you already trust: `scp`, a password manager, an encrypted message.
- Delete it on both sides after the device has joined.
- If an invite may have been seen by someone else, revoke the device and invite it again.
- An invite does not stop working by itself. A device added with
  [`--expires`](#a-device-for-a-limited-time) does, and its invite with it.

An invite also means the person who created it has seen the device's private key. That is the
same trust a device already places in the server, which carries its traffic. Where that is not
acceptable, do it by hand.

## Doing it by hand

The device creates its own key, and only the public half ever leaves it.

On the device:

```bash
sudo quantunnel keygen laptop.key laptop.pub
```

Send `laptop.pub` to the server, and add to the server's configuration:

```toml
[[peer]]
name        = "laptop"
public_key  = "laptop.pub"
allowed_ips = ["10.210.0.2/32"]
```

Get `server.pub` from the server, and write the device's configuration:

```toml
[interface]
role        = "client"
address     = "10.210.0.2/24"
private_key = "laptop.key"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["10.210.0.0/24"]
```

`quantunnel id <public-key-file>` prints a key's identity ID on either machine, so two people
can read it to each other and know the key arrived unchanged. Every key is described in the
[Configuration reference](configuration.md).

## Generate the key on the device

Use this flow when the device should generate its own private key. Generate it in
a trusted directory as the same user that will run `join`. The commands below
use root for both steps. Private keys must belong to the effective user and
have no group or other permissions. Both key files must be regular files.
A symbolic link at the end of either key path is refused.

1. On the device, run `sudo quantunnel keygen laptop.key laptop.pub`. Keep `laptop.key` on the device
   and send only `laptop.pub` to the server administrator. Verify the identity shown by
   `quantunnel id laptop.pub` with the administrator before they enroll it.
2. On the server, run
   `sudo quantunnel invite office laptop --public-key laptop.pub --output laptop.enroll`
   and send `laptop.enroll` back. The file carries public keys and settings only. Send it through
   a channel that lets the device verify it came from the server administrator.
3. On the device, run `sudo quantunnel join laptop.enroll --private-key laptop.key`.
   Joining checks that the key matches, then installs a protected copy under the network's name.
   Use `quantunnel net connect office` if the daemon is running, or run
   `sudo quantunnel up /etc/quantunnel/office.toml`.

The direct `join` command handles this enrollment format. Existing invites written without
`--public-key` still work with the desktop application and `quantunnel net join`.
