# Full tunnel, DNS, and the kill switch

By default a client only sends traffic for the tunnel network through the tunnel. To use the
tunnel for everything, add a `[client]` section:

```toml
[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["0.0.0.0/0"]          # the server may now send from any address

[client]
full_tunnel = true
dns         = ["10.210.0.1"]
kill_switch = true
```

The server must forward and translate that traffic; see [Running a server](server.md).

## `full_tunnel`

Installs two routes that together cover every IPv4 address (`0.0.0.0/1` and `128.0.0.0/1`)
through the tunnel, and a host route that keeps the VPN server reachable on the physical
interface. Quantunnel adds its own routes and removes those routes when it stops.

An existing, more specific route, such as a route to the local subnet, can still win. Enable
`kill_switch` to block traffic Linux routes outside the tunnel, subject to the exceptions
described below. If a destination needs to go through the tunnel but a more specific route
sends it elsewhere, remove or reconfigure the competing route. The same precedence applies to
the IPv6 routes when IPv6 is tunneled.

The tunnel routes stay in place while the client reconnects.

## `dns`

Tells `systemd-resolved` to send every DNS query to these resolvers through the tunnel
interface. Without it, queries go wherever the system sent them before, which may be a resolver
on the local network that sees every name you look up.

## IPv6

A full tunnel always takes IPv4. It takes IPv6 as well when two things are in the device's
configuration: an [IPv6 address](configuration.md#ipv6-inside-the-tunnel) for the tunnel, and
`::/0` in the server's `allowed_ips`, which says the whole of IPv6 comes from the server:

```toml
[interface]
address  = "10.210.0.2/24"
address6 = "fd00:210::2/64"

[peer]
allowed_ips = ["0.0.0.0/0", "::/0"]

[client]
full_tunnel = true
```

An [invite](invites.md) with `--full-tunnel` from a server whose tunnel has IPv6 writes exactly
this. Two routes, `::/1` and `8000::/1`, then send every IPv6 destination into the tunnel, as two
routes do for IPv4. The server must have an IPv6 address in the tunnel and
[pass traffic on](server.md#letting-clients-reach-each-other-and-the-internet), and it
reaches the IPv6 internet only if its own machine does. `quantunnel check` says which it is:
`IPv6 through the tunnel only`, or `IPv6 blocked`.

Without those two things the tunnel carries no IPv6 to the internet. A host with IPv6
connectivity would keep using it directly, so every full tunnel rejects IPv6 leaving the
host by anything but the tunnel while it runs, and programs fall back to IPv4 at once. The
same rule stays in place when the tunnel does take IPv6, so none goes around it. Set
`block_ipv6 = false` if you want direct IPv6 anyway.

A tunnel's IPv6 addresses are private ones, and programs given the choice prefer IPv4 over a
private IPv6 address. Expect most traffic to stay on IPv4, with IPv6 used for what is only
reachable that way.

## `kill_switch`

Without a kill switch, if the client process dies its routes disappear and traffic silently
returns to the normal network.

With `kill_switch = true` an `nftables` table allows only:

- loopback,
- the tunnel interface,
- the encrypted datagrams to the server,
- DHCP, so the physical link is not lost,

and rejects everything else, IPv4 and IPv6.

| What happens | Kill switch |
|---|---|
| The client reconnects | stays |
| You stop it with Ctrl+C or `SIGTERM` | removed |
| The tunnel fails, crashes, or is killed | **stays** |

After a failure the host stays closed until you either start the tunnel again or run:

```bash
sudo quantunnel kill-switch off
```

### `allow_lan`

With `allow_lan = true` the kill switch also allows `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, and `169.254.0.0/16`, so printers and file shares on the local network keep
working. The local network can then see that traffic.

### Things to know

- Use `dns` together with the kill switch. A resolver on the local network is otherwise
  blocked, unless `allow_lan` is set.
- Through [the daemon](daemon.md#several-networks-at-once) a full tunnel is the only network
  connected. The default routes, the DNS policy and the kill switch belong to the whole
  device, so no other network can be connected beside it.
- The kill switch starts when the tunnel starts. It does not cover traffic sent before
  `quantunnel up`. [Running as a service](systemd.md) installs it during boot, before anyone
  logs in.
