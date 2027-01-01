# Configuration reference

One TOML file describes one tunnel. Relative paths start at the file's directory. Unknown keys
are errors, so a misspelt option is never silently ignored.

Commented examples:
[client.toml](https://github.com/kunal171/quantunnel/blob/master/examples/config/client.toml)
and
[server.toml](https://github.com/kunal171/quantunnel/blob/master/examples/config/server.toml).

## `[interface]`

| Key | Required | Meaning |
|---|---|---|
| `role` | yes | `"client"` or `"server"` |
| `address` | yes | This host's address inside the tunnel, with its prefix, such as `10.210.0.2/24` |
| `address6` | no | This host's IPv6 address inside the tunnel, with its prefix, such as `fd00:210::2/64`. With it the tunnel carries IPv6 too; see [IPv6 inside the tunnel](#ipv6-inside-the-tunnel). |
| `private_key` | yes | Regular file owned by the effective user running Quantunnel (normally root), with no group or other permissions. The final component cannot be a symlink. |
| `listen` | server | Local UDP address and port. A client may omit it and get a free port. |
| `name` | no | Interface name; `qtun0` by default |
| `status_socket` | no | Unix socket on which the running tunnel answers [`quantunnel status`](status.md) |
| `mtu` | no | The size in bytes of the largest packet the tunnel carries, from `576` to `1440`; `1380` by default. See [Packet size](#packet-size). |

## `[peer]` on a client, `[[peer]]` on a server

A client has exactly one peer, its server. A server has one `[[peer]]` block per client.

| Key | Used by | Meaning |
|---|---|---|
| `public_key` | both | The other side's public identity, in a regular file. The final component cannot be a symlink. |
| `allowed_ips` | both | Inner networks that belong to this peer. Packets from the peer must come from them, and a server routes packets for them to this peer. Peers of one server may not overlap. |
| `endpoint` | client | Where the server is: an IP address and port, or a host name and port such as `vpn.example.com:51820`. See [a server found by name](#a-server-found-by-name). |
| `name` | server | A label for logs, unique among the server's peers |
| `expires` | server | Optional. The moment the server stops serving this peer, as a date and time with its offset from UTC: `expires = 2026-12-08T14:00:00Z`, without quotes. See [a device for a limited time](invites.md#a-device-for-a-limited-time). |

A server is not told where its peers are. It learns each peer's address when the peer connects
and follows it when it moves.

## IPv6 inside the tunnel

A tunnel carries IPv4, and IPv6 as well once both ends have an IPv6 address in it:

```toml
# On the server
[interface]
address  = "10.210.0.1/24"
address6 = "fd00:210::1/64"

[[peer]]
name        = "laptop"
public_key  = "peers/laptop.pub"
allowed_ips = ["10.210.0.2/32", "fd00:210::2/128"]
```

```toml
# On the device
[interface]
address  = "10.210.0.2/24"
address6 = "fd00:210::2/64"

[peer]
allowed_ips = ["10.210.0.0/24", "fd00:210::/64"]
```

- Choose the network from `fd00::/8`, the range set aside for private networks, as `10.0.0.0/8`
  is for IPv4. A `/64` is the usual size.
- `allowed_ips` takes networks of both kinds in one list, and the rule is the same for both:
  a device may send only from its own addresses.
- An IPv6 network in `allowed_ips` without `address6` is refused, and so is an `mtu` below
  1280 with it: IPv6 does not run over smaller packets.
- This is IPv6 between the hosts of the tunnel's network. For IPv6 to the internet, the
  device's `allowed_ips` names `::/0` and it runs a [full tunnel](full-tunnel.md#ipv6); the
  server, with `nat`, passes it on.
- [`server setup`](server.md#ipv6) and [invites](invites.md) write these lines themselves on
  a machine that has IPv6 to the internet. By hand is for a server made before that, or one
  that is to carry IPv6 between its own hosts only.

## Packet size

Every packet that goes through the tunnel is wrapped: 32 bytes of Quantunnel's own, 8 of UDP,
and 20 of IPv4 or 40 of IPv6. What is sent has to fit the smallest link on the way to the
other end, or it is cut into fragments or dropped. Ethernet and most fibre carry 1500 bytes,
but many connections carry less: PPPoE lines 1492, mobile networks often 1400 to 1480,
another tunnel underneath less again.

So the tunnel carries packets of at most `1380` bytes unless told otherwise, which makes the
largest datagram it sends 1440 bytes over IPv4 and 1460 over IPv6. That fits all of the
above, at a cost of a few percent on a connection that could have carried more. Each end has
its own setting, and the two need not agree.

```toml
[interface]
mtu = 1280
```

- **Lower it** when small things work through the tunnel and large ones do not: a ping is
  answered, pages start to load and then hang, uploads stall. `1280` is safe nearly
  everywhere. Change it in the device's file, `/etc/quantunnel/<network>.toml`, and connect
  again.
- **Raise it**, to `1440` at most, only when every link between the two ends carries 1500
  bytes and the server is reached over IPv4.

To find what a path carries, send packets that may not be fragmented to the server's public
address from outside the tunnel, and take the largest size that is answered:

```bash
ping -M do -s 1432 203.0.113.10    # 1432 + 28 = 1460 bytes
```

The tunnel fits if that works with `mtu + 52` over IPv4.

## A server found by name

A host name suits a server whose address is not fixed, such as one at home kept findable by a
dynamic DNS name.

- The name is looked up **once, each time the tunnel starts**, with the system's resolver, and
  before anything on the system is changed. The tunnel then talks to that address.
- A running tunnel does not look the name up again. With a full tunnel the system's resolver is
  reached through the tunnel, and with a kill switch nothing else leaves the machine, so a
  tunnel that has lost its server has no way to ask. If the server's address has changed,
  disconnect and connect again.
- The name is looked up as IPv4, or as IPv6 if `listen` is an IPv6 address. A name that cannot
  be found stops the tunnel from starting, with nothing left behind.
- The background service remembers the address each name last stood for until it is restarted.
  A tunnel that stopped by itself is started again behind its kill switch, where no lookup can
  get out, and uses that address.
- The lookup is an ordinary DNS question, asked before the tunnel exists: whoever answers DNS
  for the device learns the server's name. An address tells them nothing.

## `[server]`

Only for a server, and optional.

| Key | Default | Meaning |
|---|---|---|
| `endpoint` | none | The address or host name, and the port, that devices reach this server at from outside. [`quantunnel invite`](invites.md) puts it in every invite, so it need not be said each time. Needed when it is not the address in `listen`: a server that listens on every address, or one whose public address is translated by its provider. |
| `nat` | `false` | Pass the peers' traffic on to other networks under the server's own address, which is what a device with `full_tunnel` needs from its server. While it runs, the server turns on IPv4 forwarding and installs the translation, and does the same for IPv6 when it has an `address6`; see [Running a server](server.md#letting-clients-reach-each-other-and-the-internet). |

## `[client]`

Only valid when `role = "client"`. Every key is optional.

| Key | Default | Meaning | Needs |
|---|---|---|---|
| `full_tunnel` | `false` | Route every IPv4 destination through the tunnel | an IPv4 `endpoint` |
| `dns` | none | Resolvers that receive every DNS query through the tunnel | `full_tunnel` |
| `block_ipv6` | same as `full_tunnel` | Reject IPv6 leaving the host by anything but the tunnel while it runs | `full_tunnel` |
| `kill_switch` | `false` | Let nothing leave the host except through the tunnel, also if the client dies | `full_tunnel` |
| `allow_lan` | `false` | With the kill switch, keep private IPv4 networks reachable directly | `kill_switch` |

These are explained in [Full tunnel, DNS, and the kill switch](full-tunnel.md).

## Selective multipath rekeying

Experimental Linux client option in the development build. Omit
`[client.renewal]` for one socket. Only enable it on two routes that you
authorize for the same pinned IPv4 server. The server can associate the
two source addresses. The client resolves a host name before connecting,
as it does with a single route.

Set `mtu = 1200` in the existing `[interface]` table for this IPv4-only
example, then append the following table to the client file. Replace the
device names and payload limits with those of your links.

```toml
[client.renewal]
primary = { interface = "eth0", up = 1252, down = 1252 }
auxiliary = { interface = "wwan0", up = 1452, down = 1452 }
```

Limits are UDP payload bytes after outer headers and encapsulation. Both
primary limits must accommodate the inner MTU plus 32 bytes. This example
fits the ordinary hello on the primary but needs the secondary for a
cookie retry. The client sends the entire renewal hello exchange on the
secondary so the source stays stable. Authentication stays on the primary
when it fits. Application data and key confirmation always use the primary.

The initial connection and a fresh attempt after timeout use the primary.
They can fail if that route cannot carry the handshake. This option does
not provide data failover. If either socket cannot bind or connect at
startup, startup fails. A full tunnel requires the pre-tunnel route to the
server to use the primary interface. Check routing and reverse-path
filtering for the server on both links. The client does not change
reverse-path filtering.

The existing `kill_switch` setting still controls firewall installation.
When enabled, the server UDP exception is restricted to each selected
interface and its local socket port. Other configured LAN and DHCP rules
remain in effect. A receive error disables the auxiliary for this run.

Edit the local client configuration and restart the tunnel, including for
daemon-managed networks. Invites do not select local interfaces. Use
`quantunnel check client.toml` to validate the settings. With a status
socket configured, `quantunnel status --json client.toml` reports the
planned interfaces, auxiliary UDP payload bytes, send errors, disabled
state, timed-out attempts and confirmed rekeys under `renewal`.
A fallback counts an assisted timeout even if recovery never succeeds.

## Logging

The tunnel logs to standard error. `--log-level` or the `QUANTUNNEL_LOG` environment variable
selects `off`, `error`, `warn`, `info` (the default), `debug`, or `trace`. Keys and packet
contents are never logged.
