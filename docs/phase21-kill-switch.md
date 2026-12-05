# Phase 21: kill switch and IPv6 blocking

A full tunnel moves the IPv4 default route into the tunnel. Two paths around it remained:

- **IPv6.** The tunnel carries only IPv4, so a host with IPv6 connectivity kept using it directly.
- **A dead client.** When the process stops, its routes go with it and traffic returns to the
  physical interface without the user noticing.

This phase closes both with `nftables`.

## Configuration

```toml
[client]
full_tunnel = true
dns         = ["10.210.0.1"]
kill_switch = true      # default false
allow_lan   = false     # default false; needs kill_switch
block_ipv6  = true      # default: same as full_tunnel
```

| Key | Effect | Rule |
|---|---|---|
| `block_ipv6` | Rejects IPv6 leaving the host while the tunnel runs | needs `full_tunnel`; may not be `false` with `kill_switch` |
| `kill_switch` | Only the tunnel may send traffic, also after a crash | needs `full_tunnel` |
| `allow_lan` | Keeps `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` reachable directly | needs `kill_switch` |

`quantunnel check` prints the result as `firewall   kill switch on, IPv6 blocked`.

## The kill switch table

```text
table inet quantunnel_killswitch {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" accept
        oifname "qtun0" accept
        ip daddr 203.0.113.10 udp dport 51820 accept     # the encrypted datagrams
        udp sport 68 udp dport 67 accept                 # DHCP, or the link is lost
        ip daddr { 10.0.0.0/8, ... } accept              # only with allow_lan
        reject with icmpx type admin-prohibited
    }
    chain forward { ... same rules for traffic routed for containers ... }
}
```

The `inet` family covers IPv4 and IPv6, so the one table also blocks IPv6. The final `reject`
makes a blocked connection fail immediately instead of hanging until a timeout.

The script that installs it starts with `table inet X` and `delete table inet X`, so it replaces a
table left by an earlier process in the same transaction. There is never a moment with half the
rules, and a stale table is never an error.

## Lifetime

| Event | Kill switch | IPv6 block |
|---|---|---|
| Start | installed last, after routes and DNS | installed last |
| Reconnecting | stays | stays |
| `SIGINT` / `SIGTERM` | removed first | removed |
| Tunnel fails with an I/O error | **stays** | removed |
| `SIGKILL`, crash, power loss of the process | **stays** | stays until the next start or reboot |

A kill switch that disappears when the client dies would not protect against the client dying,
so only a requested stop opens the host again. After a failure:

```sh
quantunnel kill-switch off     # removes a kill switch that was left behind
```

or simply start the tunnel again, which replaces the table.

## IPv6 block without a kill switch

Every full tunnel now installs `quantunnel_ipv6` unless the kill switch already covers it. It
accepts everything except IPv6 leaving by a non-loopback interface, which it rejects so that
programs fall back to IPv4 quickly. Set `block_ipv6 = false` to keep direct IPv6.

## For programs that embed the library

`platform::linux::firewall` is usable on its own:

```rust
use quantunnel::platform::linux::firewall::{InstalledKillSwitch, KillSwitch};

let rules = KillSwitch::new("qtun0", "203.0.113.10:51820".parse()?, false)?;
println!("{}", rules.ruleset());                  // pure: just the nft script
let mut installed = InstalledKillSwitch::install(&rules)?;
// ...
installed.remove()?;                              // dropping it does NOT remove it
```

`KillSwitch::ruleset` and `ipv6_block_ruleset` do no I/O, so a host with its own firewall
management can take the text and apply it its own way.

## A bug the end-to-end test found

A killed client left its `/32` route to the server behind, and the next start failed with
`RTNETLINK answers: File exists`. With a kill switch that meant a crashed client could not come
back. Routes are now installed with `ip route replace`.

## Testing

- Unit tests pin the exact ruleset, the `allow_lan` and IPv6-server variants, the rejection of
  interface names that could escape the quotes, and install/remove ordering with an injected
  executor.
- `scripts/e2e.sh` runs the real binary in network namespaces with real TUN interfaces, routes,
  and `nftables`: 30 checks covering the kill switch through `SIGKILL`, restart over a stale
  table, clean stop, `kill-switch off`, `allow_lan`, and the IPv6 block. As an ordinary user it
  runs inside a user namespace and needs no privileges; CI runs it as root on every push.

This is the first time `quantunnel up` has been exercised end to end by an automated test.

## Limits

- DNS is not special-cased. With a kill switch and no `client.dns`, a resolver on the local
  network is unreachable unless `allow_lan` is set; the client logs a warning.
- `allow_lan` trusts every private range, not only the subnet the host is attached to.
- The kill switch starts when the tunnel starts. Traffic sent before `quantunnel up` is not
  covered; a boot-time guarantee needs the systemd unit from phase 22.
- Only `nftables` is supported.
