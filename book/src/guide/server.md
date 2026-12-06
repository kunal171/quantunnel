# Running a server

A server needs a UDP port that clients can reach, and one `[[peer]]` block per client. It may
start with none: [`quantunnel invite`](invites.md) writes the blocks for you, and this page
describes what they mean.

```toml
[interface]
role        = "server"
address     = "10.210.0.1/24"
private_key = "server.key"
listen      = "0.0.0.0:51820"

[[peer]]
name        = "laptop"
public_key  = "peers/laptop.pub"
allowed_ips = ["10.210.0.2/32"]

[[peer]]
name        = "phone"
public_key  = "peers/phone.pub"
allowed_ips = ["10.210.0.3/32"]
```

- Each inner address belongs to exactly one peer. `quantunnel check` refuses overlapping
  `allowed_ips` and two peers with the same key.
- A peer has no `endpoint`. The server learns where a client is from the datagrams it sends and
  follows it when it moves between networks.
- Open the UDP port in the host firewall.

## Letting clients reach each other and the internet

Quantunnel moves packets between each client and the server's tunnel interface. Passing them on
is ordinary Linux routing, and stays host configuration:

```bash
# Let the server route between interfaces.
sudo sysctl -w net.ipv4.ip_forward=1

# Translate tunnel addresses when they leave by the public interface (here eth0).
sudo nft add table ip quantunnel_nat
sudo nft add chain ip quantunnel_nat postrouting '{ type nat hook postrouting priority srcnat; }'
sudo nft add rule ip quantunnel_nat postrouting ip saddr 10.210.0.0/24 oifname "eth0" masquerade
```

With forwarding on, clients can also reach each other through the server.

## Adding and removing peers

A running server applies changes to its `[[peer]]` blocks, whether you edited them or
`quantunnel invite` and `quantunnel revoke` did, when it receives `SIGHUP`:

```bash
quantunnel check server.toml       # a file with a mistake would be refused anyway
sudo kill -HUP "$(pidof quantunnel)"          # or: sudo systemctl reload quantunnel@office
```

| In the new file | What happens |
|---|---|
| A peer that was not there | Added; it can connect at once |
| A peer that is gone | Removed; its session ends immediately |
| Different `allowed_ips` | Replaced: the peer reconnects under the new rules |
| Only a different `name` | Renamed; the session is untouched |
| Nothing different | Untouched: no reconnect, no lost packet |

The log says what was done:

```text
info  received SIGHUP; reading server.toml again
info  reloaded: 1 added, 0 removed, 0 replaced, 0 renamed, 3 unchanged
```

A file that is not valid, or that names a key file that cannot be read, changes nothing: the
server logs `reload failed; nothing was changed: …` with the offending key and keeps running as
it was.

Only peers are reloaded. A change to `[interface]`, including the private key, is noted in the
log and takes effect at the next start. A client ignores `SIGHUP`; restart it to change its
configuration.

A removed client notices on its own after its keepalives go unanswered, about 30 seconds, and
then keeps trying to reconnect until it is stopped.

## Protection against overload

A server does public-key work only for clients that have earned it:

- at most 1024 handshakes wait at a time;
- when more than half of those are in use, a new client must first return a cookie, which proves
  it receives at the address it sends from;
- one source address may start 32 handshakes at once, refilling at ten per second.

These are the defaults; a program that embeds the library can change them
([Events, timers, and limits](../sdk/tuning.md)).
