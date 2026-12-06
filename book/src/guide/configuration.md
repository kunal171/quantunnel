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
| `private_key` | yes | This host's private identity file. It must be readable by its owner only. |
| `listen` | server | Local UDP address and port. A client may omit it and get a free port. |
| `name` | no | Interface name; `qtun0` by default |
| `status_socket` | no | Unix socket on which the running tunnel answers [`quantunnel status`](status.md) |

## `[peer]` on a client, `[[peer]]` on a server

A client has exactly one peer, its server. A server has one `[[peer]]` block per client.

| Key | Used by | Meaning |
|---|---|---|
| `public_key` | both | The other side's public identity file |
| `allowed_ips` | both | Inner networks that belong to this peer. Packets from the peer must come from them, and a server routes packets for them to this peer. Peers of one server may not overlap. |
| `endpoint` | client | The server's IP address and port. Host names are not resolved. |
| `name` | server | A label for logs, unique among the server's peers |

A server is not told where its peers are. It learns each peer's address when the peer connects
and follows it when it moves.

## `[server]`

Only for a server, and optional.

| Key | Default | Meaning |
|---|---|---|
| `endpoint` | none | The address and port devices reach this server at from outside. [`quantunnel invite`](invites.md) puts it in every invite, so it need not be said each time. Needed when it is not the address in `listen`: a server that listens on every address, or one whose public address is translated by its provider. |
| `nat` | `false` | Pass the peers' traffic on to other networks under the server's own address, which is what a device with `full_tunnel` needs from its server. While it runs, the server turns on IPv4 forwarding and installs the translation; see [Running a server](server.md#letting-clients-reach-each-other-and-the-internet). |

## `[client]`

Only valid when `role = "client"`. Every key is optional.

| Key | Default | Meaning | Needs |
|---|---|---|---|
| `full_tunnel` | `false` | Route every IPv4 destination through the tunnel | an IPv4 `endpoint` |
| `dns` | none | Resolvers that receive every DNS query through the tunnel | `full_tunnel` |
| `block_ipv6` | same as `full_tunnel` | Reject IPv6 leaving the host while the tunnel runs | `full_tunnel` |
| `kill_switch` | `false` | Let nothing leave the host except through the tunnel, also if the client dies | `full_tunnel` |
| `allow_lan` | `false` | With the kill switch, keep private IPv4 networks reachable directly | `kill_switch` |

These are explained in [Full tunnel, DNS, and the kill switch](full-tunnel.md).

## Logging

The tunnel logs to standard error. `--log-level` or the `QUANTUNNEL_LOG` environment variable
selects `off`, `error`, `warn`, `info` (the default), `debug`, or `trace`. Keys and packet
contents are never logged.
