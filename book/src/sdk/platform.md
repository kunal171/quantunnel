# Linux building blocks

`runtime::run` is assembled from pieces in `platform::linux` that you can also use one at a
time, for example with your own event loop at level 2.

| Module | Type | What it does | Uses |
|---|---|---|---|
| `tun` | `TunDevice` | Creates a TUN interface; implements `PacketDevice` | `/dev/net/tun` |
| `route_discovery` | `discover_physical_route` | Finds the interface and gateway that reach the server today | `ip` |
| `routes` | `InstalledFullTunnelRoutes` | The two half-default routes and the bypass to the server | `ip` |
| `dns` | `InstalledDnsConfiguration` | Sends every DNS query to chosen resolvers through one interface | `resolvectl` |
| `firewall` | `InstalledIpv6Block` | Rejects IPv6 leaving the host | `nft` |
| `firewall` | `InstalledKillSwitch` | Lets only the tunnel send traffic | `nft` |

Each `Installed…` value represents a change that is in place:

- `install(..)` makes the change, rolling back if it fails half way;
- `remove()` undoes it and can be retried if it fails;
- dropping the value undoes it too, so an early return does not leave the host changed.

The one exception is deliberate: **dropping an `InstalledKillSwitch` does not remove it.** A
kill switch that disappears when the program fails would not protect against the program
failing. Only `remove()` and `firewall::remove_kill_switch()` take it away.

## Order

Install in this order and remove in the reverse order:

1. `discover_physical_route`, before any route sends traffic into the tunnel
2. `TunDevice`
3. `InstalledFullTunnelRoutes`
4. `InstalledDnsConfiguration`
5. `InstalledIpv6Block` or `InstalledKillSwitch`

## Rules without the executor

The firewall rules are built by pure functions, so a host with its own firewall management can
take the text and apply it its own way:

```rust,ignore
{{#include ../../../examples/sdk_tour.rs:firewall}}
```

## Other platforms

Nothing outside `platform` depends on Linux. Supporting another system means implementing
`PacketDevice` for its tunnel device and providing your own routes and DNS handling, then using
level 2 or level 3.
