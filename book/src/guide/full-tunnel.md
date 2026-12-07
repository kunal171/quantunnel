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
through the tunnel, and one route that keeps the encrypted datagrams to the server on the
physical interface. Your existing default route is not modified, and everything is removed when
the tunnel stops.

The routes stay in place while the client reconnects, so traffic is dropped, not sent around the
tunnel.

## `dns`

Tells `systemd-resolved` to send every DNS query to these resolvers through the tunnel
interface. Without it, queries go wherever the system sent them before, which may be a resolver
on the local network that sees every name you look up.

## IPv6

A full tunnel sends only IPv4 through the server. A host with IPv6 connectivity would keep
using it directly, so every full tunnel rejects IPv6 leaving the host while it runs, except
to the tunnel's own network when the tunnel has an
[IPv6 address](configuration.md#ipv6-inside-the-tunnel). Programs fall back to IPv4 at
once. Set `block_ipv6 = false` if you want direct IPv6 anyway.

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
- The kill switch starts when the tunnel starts. It does not cover traffic sent before
  `quantunnel up`. [Running as a service](systemd.md) installs it during boot, before anyone
  logs in.
