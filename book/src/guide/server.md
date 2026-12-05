# Running a server

A server needs a UDP port that clients can reach, and one `[[peer]]` block per client.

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

## Protection against overload

A server does public-key work only for clients that have earned it:

- at most 1024 handshakes wait at a time;
- when more than half of those are in use, a new client must first return a cookie, which proves
  it receives at the address it sends from;
- one source address may start 32 handshakes at once, refilling at ten per second.

These are the defaults; a program that embeds the library can change them
([Events, timers, and limits](../sdk/tuning.md)).
