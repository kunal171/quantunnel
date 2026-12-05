# Phase 19: configuration file and the `quantunnel` binary

Phase 19 replaces seven positional arguments and two flags with one TOML file, and two binaries
with one. Nothing changes on the wire.

## Three ways in

```text
quantunnel up tunnel.toml      the program
Config::load(path)       a file, from your own program
Config { .. }            a value built in code
```

All three produce the same `Config` and pass through the same `Config::validate`. The file is a
convenience on top of the value, not the other way round, so a program that embeds the tunnel
and keeps its settings in a database never has to write TOML.

## The file

```toml
[interface]
role        = "client"           # or "server"
name        = "qtun0"            # optional
address     = "10.210.0.2/24"
private_key = "client.key"
listen      = "0.0.0.0:0"        # optional for a client, required for a server

[peer]                           # a server uses [[peer]] and gives each a name
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["0.0.0.0/0"]

[client]                         # client only
full_tunnel = true
dns         = ["10.210.0.1"]
```

Relative paths start at the directory of the configuration file, so a directory holding the
file and its keys can be moved as a unit.

The interface address now carries its prefix, and the interface name is configurable. Both were
constants before (`qtun0`, `/24`).

## Validation

Everything that can be checked without touching the system is checked before a socket or a
device is opened, and every error names the key:

```text
interface.address: 10.210.0.0 is the network or broadcast address of 10.210.0.0/24
peer[1].allowed_ips: 10.210.0.0/24 overlaps 10.210.0.2/32 of peer[0] ("laptop"); an inner
                     address must belong to exactly one peer
client.dns: requires client.full_tunnel = true, otherwise queries to these resolvers could
            leave outside the tunnel
```

| Rule | Why |
|---|---|
| Unknown keys are errors | A misspelt option must not be silently ignored |
| Interface name is 1 to 15 characters from a safe set | It is passed to `ip` and `resolvectl` |
| Interface address is a usable host address | The network and broadcast addresses cannot be assigned |
| Endpoint has a real address and port | `0.0.0.0` and port 0 are not destinations |
| `listen` and `endpoint` share an address family | The socket could never reach the peer otherwise |
| `allowed_ips` is not empty | With none, every packet from the peer would be dropped |
| Peers have distinct names and non-overlapping `allowed_ips` | An inner address must identify one peer |
| `dns` needs `full_tunnel`; `full_tunnel` needs an IPv4 endpoint | Resolver traffic must not leave outside the tunnel |
| `[client]` is rejected on a server | It would have no effect |

Two options from the design are deliberately not accepted yet: `kill_switch` and `allow_lan`.
Accepting a security option before it is enforced would be worse than rejecting it.

## Keys

Key files are read through one module:

- A private key file must be readable by its owner only. The mode is read from the open file,
  so the file that is checked is the file that is read. The error says how to fix it.
- A file must be exactly one key long. A private key given where a public key is expected, or
  the reverse, is a length error.
- A peer may not have this host's own identity, and two peers may not share one.
- `quantunnel keygen` never overwrites, and removes the private file again if the public file cannot
  be written.

## Commands

```text
quantunnel keygen <private-key-file> <public-key-file>
quantunnel id     <public-key-file>
quantunnel check  <config-file>
quantunnel up     <config-file>
```

`quantunnel check` does everything `quantunnel up` does before it needs privileges: it parses and validates
the file, loads every key, and prints the role, the interface, and the identity IDs of both
sides. Run on each end, it lets two administrators confirm they have exchanged the right keys
before anything is started.

`--log-level` (or `QUANTUNNEL_LOG`) sets the log level. Errors exit with status 1, usage errors with 2.

## Library use

The argument parser is behind a `cli` feature that is on by default. A program that depends on
the crate with `default-features = false` gets the library without it.

## Other changes

- `Ipv4Interface`, an address with its prefix, with netmask and network; `Ipv4Cidr::overlaps`.
- The DNS manager accepts several resolvers.
- `vpn_tunnel`, `vpn_keygen`, and the positional-argument parser are removed.

## Limits in this phase

A server takes exactly one `[[peer]]` and needs that peer's `endpoint`, because it still talks
to one fixed address over a connected socket. The file format already has the multi-peer shape,
so phase 20 lifts both limits without changing existing files other than making `endpoint`
optional.

Endpoints are IP addresses. Host names are not resolved.

## Verification

- Configuration: both example files, defaults, path resolution, every validation rule, and
  errors that name their key (28 tests).
- Key files: round trip, modes, refusal to overwrite, cleanup after a failed write, insecure
  permissions, wrong sizes, invalid public keys (9 tests).
- Command line: the built binary is run for key generation, identity IDs, checks of matching
  and broken configurations, key permissions, a peer with the host's own identity, missing
  files, and usage errors (11 tests).
- The library builds and passes clippy with `--no-default-features`, and `clap` is then absent
  from the dependency tree.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Not verified here: `quantunnel up` past the point where it creates the interface. That needs root.

## Completion status

Phase 19 is complete. Phase 20 makes the server multi-peer: an unconnected socket, peer and
session tables, allowed-IP routing, cookies, and roaming.
