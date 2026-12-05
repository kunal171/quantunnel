# Phase 20: multi-peer server

Phase 20 turns the server from one peer at one configured address into any number of peers at
addresses it learns. The wire format gains nothing new: CookieReply was already reserved, and
this phase starts using it.

## What changed for an operator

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

- A server takes as many `[[peer]]` sections as it needs.
- A peer has no `endpoint`. The key is now an error on a server, with a message that says to
  remove it. A client's `[peer]` still needs one: that is where the server is.
- A client that changes network keeps its session.
- The log names the peer: `peer "laptop": session established`, `peer "laptop": peer moved to
  203.0.113.99:51000`.

Client configurations are unchanged.

## How a datagram finds its peer

The server has one unconnected UDP socket. Every datagram is handled by what its header says,
not by where it came from:

```text
sessions: receiver ID   -> peer          every live session, current and previous
pending:  receiver ID   -> handshake     not yet a session; bounded, 10 s lifetime
routes:   inner network -> peer          longest prefix wins
```

| Datagram | Handling |
|---|---|
| ClientHello | Repeat of a pending one: resend the cached ServerHello. Otherwise cookie check if under load, then the pending bound, then the per-address rate limit, then a new pending handshake. |
| ClientAuth | Looked up in `pending` by receiver ID. The identity it names must be a configured peer. |
| Data, Keepalive, KeepaliveResponse | Looked up in `sessions`; if absent, in `pending`, where the first frame under the traffic keys turns the handshake into the peer's current session. |
| Anything else | Dropped. |

Receiver IDs are random 32-bit values the server chooses. A new one that collides with a live
session or a pending handshake is discarded and the client's retransmission draws another.

## Routing inner packets

An outbound inner packet goes to the peer whose `allowed_ips` contain its destination, by
longest prefix. It is dropped if nobody owns the address or the owner has no session.

An inbound inner packet is delivered only if the same lookup on its *source* leads back to the
peer that sent it. With nested networks a peer's own list is not enough: a peer that owns
`10.0.0.0/8` must not send as `10.1.2.3` when another peer owns `10.1.2.3/32`.

The configuration file is stricter than the library and rejects any overlap between peers. A
program that builds a `ServerTunnel` directly may nest networks; it may not give the same
network to two peers.

Packets between two clients go client → server → TUN → kernel → TUN → server → client, so
whether they are forwarded is the host's decision (`net.ipv4.ip_forward` and its firewall), as
with forwarding to other networks.

## Roaming

A peer's address is the source address of the newest frame that authenticated under its current
session.

- *Authenticated*: a forged frame changes nothing.
- *Newest*: its counter is higher than any the session has accepted. A replayed frame is
  rejected outright, and a frame an attacker delayed and then sent from elsewhere is delivered
  but does not move the peer.
- *Current session*: a late frame under the session being retired does not move it back.

So a client that changes network needs no new handshake. Its next frame, or its next keepalive
within 10 s if it is idle, moves the address, and the server reports `Roamed`. Handshake replies
go to the source of the message they answer, so a client can also change network in the middle
of a handshake.

## Limits on unauthenticated clients

A ClientHello costs the server public-key work and a slot before the client has proven anything.

| Limit | Default | Effect |
|---|---:|---|
| Pending handshakes | 1024 | Beyond this a hello is dropped. |
| Under load | more than half in use | A hello without a valid cookie gets a CookieReply and costs one HMAC and no slot. |
| Per source address | 32 at once, then one per 100 ms | Further hellos from that address are dropped. An IPv6 source counts as its /64. |
| Tracked source addresses | 8192 | When full, refilled entries are forgotten; if none have refilled, a new source is let through untracked. |

A cookie is `HMAC-SHA-256(secret, address || port)` under a secret that changes every 120 s, the
previous one staying valid for one more period. A client that receives a CookieReply repeats the
same hello with the cookie appended. The cookie is not part of the handshake transcript, so the
keys are the same either way, and the server treats both copies as one handshake.

The rate limit fails open on purpose. The pending bound and the cookie check are what protect
the server; the rate limit only stops one address from taking every slot. The defaults are in
`tunnel::Limits` and can be changed by a program that embeds the server.

## Two recovery fixes

Running the loopback tests under heavy load showed that a client could wait out its whole
30-second attempt for a handshake the server no longer held:

- After answering a ServerHello the client resent only its ClientAuth. If the server had dropped
  the handshake, nothing the client sent could start another. The ClientHello is now part of
  every retransmission; a server that still holds the handshake answers it from its cache.
- After the server proved itself, the client kept confirming the new session until the attempt
  limit, although the server keeps its half for only 10 s. The client now gives the session up
  after those 10 s and starts a new handshake at once.

Both matter most when a server restarts in the middle of a handshake.

## Library use

`ServerTunnel` is still a state machine without I/O, but it no longer implements `Endpoint`: it
needs an address with every datagram and names one with every reply.

```rust
use quantunnel::runtime::serve;
use quantunnel::tunnel::{Limits, ServerPeer, ServerTunnel, Timers};

let mut server = ServerTunnel::new(identity, Timers::default(), Limits::default(), Instant::now())?;

server.add_peer(ServerPeer { identity: laptop_public, allowed_ips })?;

serve(&mut server, &socket, &mut device, shutdown, |peer, event| println!("{peer}: {event}")).await?;
```

- `add_peer` and `remove_peer` work while the server runs. Removing a peer drops its sessions at
  once; a handshake it has in flight can no longer complete.
- `peer` and `peers` report each peer's address and lifecycle state.
- `handle_datagram(source, datagram, now)`, `handle_inner_packet`, `handle_timeout`, and
  `next_timeout` are the whole interface for a program that brings its own event loop.

`runtime::serve` owns the server for as long as it runs, so a program that wants to add peers
while serving currently writes its own loop around those four methods. A control channel for
`serve` belongs with the daemon work.

## Other changes

- `net::routing::RoutingTable`: longest-prefix lookup with insert and remove.
- `handshake::cookie::CookieJar`.
- `TrafficReceiver::highest_counter`.
- `Event::Roamed`.
- `LoadedPeer` has no `endpoint`; `quantunnel check` prints a client's server address only.
- New dependency: `hmac`, which was already in the tree through `hkdf`.

## Limits in this phase

- `next_timeout` and `handle_timeout` visit every peer. That is fine for thousands of peers and
  is the first thing to change for many more.
- One task handles all peers. Multi-core packet processing stays out of scope until it is
  measured to be needed.
- Peers are fixed for the life of an `quantunnel up` process; changing them means a restart.

## Verification

- Server state machine on a simulated network with several clients (24 tests): independent
  sessions, routing to the owning peer, a peer using another's address, nested networks,
  roaming while active, idle, in the middle of a handshake, and at a rekey, replayed and delayed
  frames from another address, a silent peer among live ones, per-peer rekeying over five
  minutes, strangers, cookies under load, a cookie used from another address, the pending bound,
  the per-address limit, conflicting peers, removing a peer with a session and in the middle of
  a handshake, and recovery after the server forgot a handshake.
- Each of eight security-relevant lines in the server was broken in turn, and each time a test
  failed.
- Cookies, the rate limiter, and the routing table have unit tests of their own.
- Real UDP on loopback (6 tests): four clients on one server socket, and a client that moves to
  a second socket and keeps its session. The whole file was run 320 times under heavy parallel
  load without a failure.
- Command line (14 tests): several peers, two peers with one identity or one address, and the
  error for a leftover `endpoint`.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Not verified here: `quantunnel up` with a real TUN interface, which needs root.

## Completion status

Phase 20 is complete. Phase 21 adds the kill switch and blocks IPv6 in full-tunnel mode.
