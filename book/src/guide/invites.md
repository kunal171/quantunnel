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

## How secret is an invite?

**Whoever holds the invite file can connect as that device**, until the device is revoked. The
file is created readable by its owner only.

- Send it over a channel you already trust: `scp`, a password manager, an encrypted message.
- Delete it on both sides after the device has joined.
- If an invite may have been seen by someone else, revoke the device and invite it again.

An invite also means the person who created it has seen the device's private key. That is the
same trust a device already places in the server, which carries its traffic. Where that is not
acceptable, do it by hand.

## Doing it by hand

The device creates its own key, and only the public half ever leaves it.

On the device:

```bash
quantunnel keygen laptop.key laptop.pub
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
