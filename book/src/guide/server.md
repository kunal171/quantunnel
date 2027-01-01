# Running a server

## In one command

With Quantunnel [installed](install.md#verify-a-release-before-installing):

```bash
sudo quantunnel server setup office --endpoint 203.0.113.10
```

This creates the server's identity and `/etc/quantunnel/office.toml`, enables the service
`quantunnel@office` so that it starts with the machine, and starts it. Nothing that exists is
overwritten: a second run with the same name is refused.

| Option | Meaning |
|---|---|
| `<network>` | The network's name, `vpn` if left out. Devices see it, and it names the files and the service. |
| `--endpoint ADDRESS[:PORT]` | The public address devices reach this machine at, or a host name that stands for it, such as `vpn.example.com`. Needed when the machine does not have that address itself, as on most rented machines; the command tells you when it is. |
| `--port PORT` | The UDP port to listen on, `51820` by default |
| `--address ADDRESS/PREFIX` | The server's address inside the tunnel and its network, `10.210.0.1/24` by default. Devices get the addresses after it. |
| `--address6 ADDRESS/PREFIX` | The server's IPv6 address inside the tunnel and its network, such as `fd00:210::1/64`. Left out, a private network is made up at random when this machine has IPv6 to the internet, and the tunnel carries IPv4 only when it does not. See [IPv6](#ipv6). |
| `--no-ipv6` | Carry IPv4 only, even when this machine has IPv6 |
| `--no-nat` | Only connect devices to the server and to each other; do not pass their traffic on to the internet |
| `--no-start` | Write the files and start nothing |
| `--open-firewall` | Open this machine's own firewall for the server, instead of printing the commands that do. See [Firewalls](#firewalls). |
| `--dir DIRECTORY` | Write somewhere other than `/etc/quantunnel`. Nothing is started then: the service runs only networks in `/etc/quantunnel`. |

The command never asks another machine what this one's address is. It looks at the address the
machine would send from, and uses it only if it is a public one.

### Firewalls

The server opens nothing in a firewall it did not install unless you ask it to. `server setup`
looks for one on the machine and prints the commands that open it:

| Found | Commands |
|---|---|
| `ufw` active | `ufw allow 51820/udp`, and `ufw route allow in on qtun0` and `out on qtun0` for passing traffic on |
| `firewalld` running | `firewall-cmd --permanent --add-port=51820/udp`, the tunnel interface into the `trusted` zone, and a reload |
| `/etc/iptables/rules.v4` | `iptables -I INPUT -p udp --dport 51820 -j ACCEPT`, the same for `FORWARD` in and out of `qtun0`, and `netfilter-persistent save` |

To have them run instead of printed, ask for it when you set the server up, or afterwards:

```bash
sudo quantunnel server setup office --endpoint 203.0.113.10 --open-firewall
sudo quantunnel server open-firewall office
```

```text
iptables rules in /etc/iptables/rules.v4 was opened for the server:
  sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT
  sudo iptables -I FORWARD -i qtun0 -j ACCEPT
  sudo iptables -I FORWARD -o qtun0 -j ACCEPT
  sudo netfilter-persistent save
```

It asks the firewall first and runs only what is missing, so a second run changes nothing; it
says what it ran; and it asks the firewall again afterwards, and fails if the server is still
not let through. The rules are the ones in the table, saved so that they are there after a
restart. Nothing else in the firewall is touched, and nothing is closed again when a server is
removed.

This reaches the machine's own firewall only. A provider's firewall is in their console.

### On a rented machine

Two things are different there, and both are outside the machine:

- **The provider's firewall.** Allow incoming UDP on the server's port to the machine in the
  provider's console: a security list, security group, or firewall rule, depending on what they
  call it. Until then nothing arrives, and a device stays at "connecting".
- **The address.** Give `--endpoint` the public address the console shows. If the address can
  change, as on a home connection, give it a host name that follows it instead; see
  [a server found by name](configuration.md#a-server-found-by-name).

Oracle Cloud's Ubuntu images also reject everything but SSH with `iptables` rules of their own;
that is the third row of the table above, and `--open-firewall` deals with it. Either kind of shape works there, AMD or Ampere
(Arm). On an Ubuntu image, 22.04 or newer, install the `.deb` that matches. On an Oracle Linux
image, 8 or newer, install the `.rpm`; its firewall is `firewalld`, the second row.

## When a device cannot connect

A device that stays at "connecting" is nearly always stopped by something outside the tunnel.
On the server, ask:

```bash
sudo quantunnel server doctor office
```

It looks at the service, at what has reached the server, at where devices are told to find
it, at this machine's firewall, and at whether traffic is passed on. For each it says what it
saw and, where something is wrong, the commands that put it right:

```text
Looking at office (/etc/quantunnel/office.toml)

ok       The server is running as quantunnel@office and starts with the machine.
warning  Nothing has arrived on UDP port 51820 since the server started 12m 4s ago.
         If a device has tried to connect in that time, a firewall between the two is dropping what it sends: see below.
warning  Devices are told to find this server at 203.0.113.10:51820. That address is not on this machine: your provider or router passes it on.
         It must be told to let UDP port 51820 through to this machine. This cannot be seen from here.
         At a cloud provider: add an ingress rule for it in the console (a security list, security group, or firewall rule).
         At home: forward UDP port 51820 to this machine in the router.
problem  This machine's firewall (iptables rules in /etc/iptables/rules.v4) has no rule that lets UDP port 51820 in.
         sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT
         sudo iptables -I FORWARD -i qtun0 -j ACCEPT
         sudo iptables -I FORWARD -o qtun0 -j ACCEPT
         sudo netfilter-persistent save
         Or have them run for you:
         sudo quantunnel server open-firewall office

error: 1 of the above has to be put right
```

| It starts with | Meaning |
|---|---|
| `ok` | As it should be. |
| `note` | Worth knowing; nothing is wrong. |
| `warning` | May be why something does not work. |
| `problem` | Devices cannot use the server until it is put right. The command then exits with `1`. |

How to read it:

- **"Nothing has arrived"** is the line that matters most. The server counts every datagram
  that reaches its port, from anyone. If a device has tried and the count is still zero, the
  datagrams are dropped before they get to the server: by this machine's firewall, which the
  doctor can look at, or by the provider's or the router's, which it cannot.
- **"Datagrams arrive … so the way in is open"** means no firewall is in the way, whatever its
  rules look like.
- **"None of them came from a device this server admits"** means something reaches the server
  that it does not know: a device invited to another server, or one that was revoked.
- A device that connects but cannot open any web page is the **passing on** part: the lines
  about traffic between `qtun0` and other networks, forwarding, and translation.
- A device on which small things work and large ones hang, pages that start to load and stop,
  has a path that carries less than the tunnel sends: lower its
  [packet size](configuration.md#packet-size).

Without `sudo` it leaves out this machine's firewall and says so. It never changes anything,
and asks nobody outside the machine: whether the provider lets the port through is told from
whether anything arrives.

## The configuration it writes

A server needs a UDP port that clients can reach, and one `[[peer]]` block per client. It may
start with none: [`quantunnel invite`](invites.md) writes the blocks for you, and this page
describes what they mean.

```toml
[interface]
role        = "server"
address     = "10.210.0.1/24"
private_key = "office.key"
listen      = "0.0.0.0:51820"
status_socket = "/run/quantunnel/office.sock"

[server]
endpoint = "203.0.113.10:51820"
nat      = true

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
to the internet takes two more things from the server's kernel, and `nat = true` in the
`[server]` section has the server arrange both for as long as it runs:

- **IPv4 forwarding** is turned on, and turned off again when the server stops if it was off
  before.
- **A translation**, in an `nftables` table of its own such as `quantunnel_nat_qtun0`, gives packets
  from the tunnel's network the server's own address as they leave by any other interface, so
  that replies come back to it. The same table tells TCP connections the packet size that fits
  the tunnel.

<a id="ipv6"></a>A server with an IPv6 address in the tunnel (`address6`) does both for IPv6 as well: IPv6
forwarding, and a second table of the same name for the tunnel's IPv6 network. That is what a
device needs to reach the IPv6 internet [through a full tunnel](full-tunnel.md#ipv6), and it
works only if the server's own machine has IPv6 to the internet.

- A Linux machine that forwards IPv6 stops listening to its router's announcements and loses
  the route they gave it. So before turning forwarding on, the server tells every interface
  that was listening to keep listening (`accept_ra` from 1 to 2), and puts that back when it
  stops. If forwarding was already on, it changes none of this.
- `server setup` gives a new server an IPv6 address by itself when the machine has IPv6 to
  the internet: host 1 of a `/64` chosen at random from `fd00::/8`, the private range. Every
  [invite](invites.md) then gives the device the address with its own number in that network
  (`10.210.0.7` goes with `…::7`), and a full tunnel for both kinds of address. A server made
  before this, or on a machine without IPv6, has none; add `address6` to its `[interface]`
  section and start it again to give it one, and devices invited afterwards get theirs.
- `server doctor` judges IPv6 forwarding and translation as it does IPv4's, and says when the
  machine has no IPv6 of its own to pass anything on to.
- [`server open-firewall`](#firewalls) with saved `iptables` rules opens IPv4 only. If the
  machine has `ip6tables` rules that reject forwarded packets, allow `qtun0` there yourself.

Nothing is written to the machine's permanent configuration, and nothing is left when the
server stops. With forwarding on, clients also reach each other through the server; traffic
between two clients is not translated.

Without `nat`, clients reach the server's tunnel address and nothing beyond it. To arrange
forwarding yourself instead, leave `nat` out:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft add table ip my_nat
sudo nft add chain ip my_nat postrouting '{ type nat hook postrouting priority srcnat; }'
sudo nft add rule ip my_nat postrouting ip saddr 10.210.0.0/24 oifname "eth0" masquerade
```

A firewall on the machine that drops forwarded packets still does so; see
[Firewalls](#firewalls) above.

## Adding and removing peers

A running server applies changes to its `[[peer]]` blocks by itself, whether you edited them
or `quantunnel invite` and `quantunnel revoke` did. It looks at its configuration file every
two seconds and reads it again when it has changed, however the server was started:

```bash
quantunnel check server.toml       # a file with a mistake would be refused anyway
```

`SIGHUP` makes it read the file at once, which is what `systemctl reload quantunnel@office`
sends. That is also the way after changing only a key file the configuration names: the
server watches the configuration file, not the keys.

| In the new file | What happens |
|---|---|
| A peer that was not there | Added; it can connect at once |
| A peer that is gone | Removed; its session ends immediately |
| Different `allowed_ips` | Replaced: the peer reconnects under the new rules |
| Only a different `name` | Renamed; the session is untouched |
| Nothing different | Untouched: no reconnect, no lost packet |

The log says what was done:

```text
info  server.toml has changed; reading it again
info  reloaded: 1 added, 0 removed, 0 replaced, 0 renamed, 3 unchanged
```

A file that is not valid, or that names a key file that cannot be read, changes nothing: the
server logs `reload failed; nothing was changed: …` with the offending key and keeps running as
it was. That includes a file caught half written; the server reads it again when it changes
again.

Only peers are reloaded. A change to `[interface]`, including the private key, is noted in the
log and takes effect at the next start. A client has nothing that can change while it runs and says so in its log; restart it to
change its configuration.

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
