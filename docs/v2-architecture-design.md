# v2 architecture design: runtime, configuration, multi-peer server, and Linux integration

Status: **draft for review**. It describes the target structure of the code after the v2 work;
the wire protocol itself is in [v2-protocol-design.md](v2-protocol-design.md) and the order of
work is in [v2-roadmap.md](v2-roadmap.md).

## Where the code is today

After phase 23 the tunnel runs protocol v2 on one `tokio` task per endpoint, is configured by a
TOML file through the `quantunnel` binary, and a server carries any number of peers:

```text
src/
  config/        model and validation, TOML loader
  wire/          header, messages
  crypto/        identity, kem, schedule, session_keys, packet_crypto, traffic,
                 replay_window, send_counter
  handshake/     initiator, responder, cookie
  net/           ipv4, cidr, routing, full_tunnel
  tunnel/        client, server, link, sessions, rate_limit, timers, liveness, lifecycle
  platform/linux/  tun, route_discovery, routes, dns, firewall
  runtime/       device, event_loop, queries, shutdown, supervisor, key_files, notify, status
  learning/      modular, diffie_hellman
  bin/           quantunnel
examples/        tun_reader, config/, SDK examples
packaging/       systemd unit template
```

Every phase of the v2 plan is built. What remains is listed under "Out of scope" in
[v2-roadmap.md](v2-roadmap.md).

## Target module layout

The directories stay; v2 changes what is inside them.

```text
src/
  wire/
    frame.rs         v2 header with receiver ID
    messages.rs      fixed-size handshake payload codecs
  crypto/
    packet_crypto.rs, send_counter.rs, replay_window.rs, session.rs   (kept)
    kem.rs           X25519 and ML-KEM-768 wrappers with zeroizing secrets
    identity.rs      static KEM key pairs, key files, identity IDs (replaces Ed25519)
    schedule.rs      transcript and chained key schedule (replaces key_derivation.rs)
  handshake/
    initiator.rs     client state machine
    responder.rs     server state machine
    cookie.rs        cookie generation and checking
  net/
    ipv4.rs, cidr.rs, full_tunnel.rs
    routing.rs       allowed-IP table: inner address -> peer
  tunnel/            keepalive, liveness, lifecycle (kept), plus rekey timing
  platform/linux/
    tun.rs           device creation
    route_discovery.rs, routes.rs, dns.rs   (kept)
    firewall.rs      nftables kill switch
  runtime/
    config.rs        configuration file model and validation (replaces options.rs)
    client.rs        client event loop
    server.rs        server event loop
    peers.rs         peer table, session table, endpoint tracking
    timers.rs        retransmit, rekey, keepalive, expiry
    shutdown.rs      signal handling
  learning/          unchanged
  bin/quantunnel.rs        one binary with subcommands
```

Two rules shape this layout:

- **`handshake/`, `crypto/`, `wire/`, `net/`, and `tunnel/` do no I/O.** They take bytes and
  return bytes plus actions, so every state transition is testable in memory, including under
  simulated packet loss.
- **`platform/linux/` is the only place that runs external commands.** A later Windows or macOS
  port adds a sibling directory and changes nothing else.

The diagnostic binaries `vpn_client`, `vpn_server`, and `tun_reader` move to `examples/`.

## Concurrency model

Both client and server become a single asynchronous event loop on `tokio`:

```text
loop {
    select! {
        datagram  = udp.recv_from()   => handle_datagram(..)
        packet    = tun.read()        => handle_inner_packet(..)
        _         = timers.next()     => handle_timer(..)
        _         = shutdown.wait()   => break
    }
}
```

All mutable state (peers, sessions, pending handshakes, timers) is owned by that one task, so
there are no locks and no shared counters. This replaces the three threads, the bounded channel,
and the `Arc<Mutex<Option<CryptoSender>>>` slot from v1. Blocking work that must not stall the
loop, such as running `ip`, `resolvectl`, or `nft`, only happens during startup and shutdown.

Multi-core packet processing is out of scope until there is a measured need.

Whether the `tun` crate's asynchronous device works with the pinned `tokio` version is confirmed
in the first slice of the client port; the fallback is a dedicated reader thread feeding a
channel, as today.

## Configuration

One TOML file per tunnel replaces the positional arguments. Relative paths resolve against the
file's directory. The process refuses to start if the private key file is readable by group or
others.

Client:

```toml
[interface]
role        = "client"
name        = "qtun0"
address     = "10.210.0.2/24"
private_key = "client.key"
listen      = "0.0.0.0:0"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["0.0.0.0/0"]

[client]
full_tunnel = true
dns         = ["10.210.0.1"]
kill_switch = true
allow_lan   = false
```

Server:

```toml
[interface]
role        = "server"
name        = "qtun0"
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

Validation happens before any socket or device is opened: overlapping allowed IPs between peers,
duplicate identities, a client section on a server, and a tunnel address outside its own network
are all errors that name the offending key.

Tunnel addresses are assigned statically in this file. Dynamic assignment belongs to the later
backend work.

As built in phase 19: the configuration lives in `config/` rather than `runtime/config.rs`,
because it is a plain value that embedding programs construct without any runtime. `kill_switch`
and `allow_lan` are not accepted until the kill switch exists, since unknown keys are errors and
a key that is accepted but not enforced would be worse than a rejected one.

## Command line

```text
quantunnel keygen <private-key-file> <public-key-file>
quantunnel up <config-file>
quantunnel check <config-file>
quantunnel id <public-key-file>
quantunnel kill-switch off
```

`quantunnel check` parses and validates a configuration without privileges. `quantunnel id` prints an
identity ID so two people can compare keys out of band. `quantunnel kill-switch off` removes a kill
switch left behind by a crashed client.

## Multi-peer server

### State

```text
peers:    identity ID   -> Peer { name, static public keys, allowed IPs, endpoint,
                                  current / previous / pending session }
sessions: receiver ID   -> (peer, which session slot)
pending:  receiver ID   -> pending handshake            (fixed capacity, 10 s lifetime)
routes:   inner address -> peer                         (longest allowed-IP prefix)
```

### Inbound datagram

1. Decode the header. Reject a wrong version, unknown type, or wrong length.
2. Handshake types go to the pending table and the cookie check.
3. Traffic types look up the receiver ID in `sessions`. Unknown IDs are dropped.
4. Authenticate and replay-check with that session.
5. If the session was pending, promote it: it becomes *current*, the old current becomes
   *previous*, and the peer's endpoint becomes this datagram's source address.
6. For Data, check the inner source address against that peer's allowed IPs, then write to TUN.

### Outbound inner packet

1. Validate the IPv4 header and look the destination up in `routes`.
2. No peer, or a peer with no current session: drop and count.
3. Protect with the peer's current session and send to its endpoint.

As built in phase 20: the tables live in `tunnel/server.rs`, beside the client, instead of
`runtime/peers.rs`, because they need no I/O and are tested on a simulated network. The peer
table is keyed by identity ID, and each peer owns a `Link`, the same session, keepalive, and
allowed-address logic a client uses. The endpoint moves only on the newest authenticated frame
of the *current* session, and an inbound inner packet must route back to the peer that sent it.
Peers can be added and removed at run time. See
[phase20-multi-peer-server.md](phase20-multi-peer-server.md).

The server socket is unconnected and uses `recv_from` and `send_to`. Forwarding between the
tunnel network and other networks, and NAT, remain host configuration; the documentation gains a
reference `nft` and `sysctl` setup.

## Client lifecycle

The explicit lifecycle from phase 12 stays, with rekeying added:

```text
Handshaking -> Established -> (rekey: pending session alongside current) -> Established
Established -> Reconnecting (keepalive limit or session hard expiry) -> Established
any         -> Stopped (shutdown)
```

While reconnecting, full-tunnel routes and the kill switch stay installed, so traffic is dropped
rather than leaked.

## Kill switch

`kill_switch = true` installs one `nftables` table after routes and DNS are in place:

```text
table inet quantunnel_killswitch {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" accept
        oifname "qtun0" accept
        ip daddr <server-address> udp dport <server-port> accept
        # only with allow_lan = true:
        ip daddr <physical-subnet> accept
        udp sport 68 udp dport 67 accept
    }
}
```

The `inet` family covers IPv4 and IPv6, so IPv6 leaving any physical interface is dropped; this
closes the IPv6 leak that full-tunnel mode has today.

Startup order is routes, DNS, kill switch. Clean shutdown removes them in reverse. On a crash or
`SIGKILL` the table is deliberately left in place: a kill switch that disappears when the client
dies does not protect against the client dying. Recovery is `quantunnel kill-switch off`, and the next
`quantunnel up` replaces a stale table instead of failing on it.

The rule builder is pure and the executor is injected, matching `route_manager` and
`dns_manager`, so ordering, rollback, and stale-table replacement are unit-tested without root.

As built in phase 21: the chain ends in a `reject` so programs fail at once instead of timing
out, DHCP is always allowed because losing the lease would take the tunnel down, `allow_lan`
opens the private IPv4 ranges instead of one discovered subnet, and a `forward` chain applies the
same rules to traffic the host routes for containers. A full tunnel without a kill switch still
gets a small table that rejects IPv6. See
[phase21-kill-switch.md](phase21-kill-switch.md).

## Daemon mode

`quantunnel up` stays a foreground process; `systemd` supplies daemonisation, restart, and logging.

- A template unit `quantunnel@.service` runs `quantunnel up /etc/quantunnel/%i.toml`.
- The unit grants `CAP_NET_ADMIN` as an ambient capability and runs as an unprivileged user where
  the platform commands allow it; otherwise it runs as root with the usual sandboxing options.
- `SIGTERM` and `SIGINT` both trigger the clean shutdown path.
- Readiness is reported with `sd_notify` once the first handshake completes, so dependent units
  start only when the tunnel is usable.
- Logs go to standard error through a levelled logger. `info` records lifecycle events; per-packet
  detail exists only at `trace`. Keys, shared secrets, and inner packet contents are never logged.

A local status socket for a future GUI is not part of this work; the event loop is structured so
adding one is another branch of the `select!`.

As built in phase 23: that branch exists. `runtime::queries` sends the event loop closures to run
against the tunnel, and the status socket, `runtime::status`, builds its report through one. The
unit also has a `WatchdogSec=` fed from the same task as the event loop. See
[phase23-operations.md](phase23-operations.md).

As built in phase 22: the unit runs as root with a reduced capability bounding set rather than
as an unprivileged user, because `systemd-resolved` accepts DNS changes only from root or an
interactive session; a client is ready after its first handshake and a server as soon as it
listens; `sd_notify` is implemented in `runtime/notify.rs` without a dependency; and the unit
checks the configuration in `ExecStartPre` so a bad file fails before anything is changed. See
[phase22-daemon-mode.md](phase22-daemon-mode.md).

## New dependencies

| Crate | Purpose |
|---|---|
| `ml-kem` | ML-KEM-768 |
| `tokio` | event loop, UDP, timers, signals |
| `serde`, `toml` | configuration file |
| `clap` | subcommands and help text |
| `log` plus a small backend | levelled logging |

Removed: `ed25519-dalek`, `ctrlc`.

## Testing

| Level | What | Needs root |
|---|---|---|
| Unit | codecs, key schedule, state machines, config validation, rule builders | no |
| Simulated network | client and server state machines with loss, duplication, delay, reordering | no |
| Loopback sockets | real UDP handshake and traffic for one and several clients | no |
| Namespace end-to-end | `scripts/e2e.sh`: build namespaces, start server and two clients, ping across, restart a peer, rekey, kill switch, tear down | yes |
| CI | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` on every push and pull request | no |

The namespace script is written to exit nonzero on any failed check, so it can gate a release
even though hosted CI cannot run it.
