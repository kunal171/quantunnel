# Phase 18: the tunnel runs protocol v2

Phase 18 is the switch. The client and the single-peer server now run the hybrid post-quantum
protocol on one asynchronous event loop, and protocol v1 is removed. This is the one phase that
breaks compatibility: v1 peers and Ed25519 key files no longer work.

## Three layers

```text
runtime::run        Linux: key files, TUN, routes, DNS, cleanup
   │
runtime::drive      tokio: UDP socket, packet device, timers, shutdown
   │
tunnel::Endpoint    no I/O: handshakes, sessions, rekeying, keepalives
```

Each layer can be used without the one above it. That is what makes the crate usable as a
library: a program that brings its own socket and packet source calls `drive`, and one that
brings its own event loop calls the `Endpoint` methods.

## The endpoint: a tunnel without I/O

`ClientTunnel` and `ServerTunnel` implement one trait:

```text
handle_datagram(bytes, now)      -> actions      a datagram arrived
handle_inner_packet(bytes, now)  -> actions      the local network produced a packet
handle_timeout(now)              -> actions      a deadline passed
next_timeout()                   -> when handle_timeout must next run
```

An action is one of: send this datagram, deliver this inner packet, or report this event. The
endpoint never reads a clock and never blocks, so every behaviour that depends on time is tested
by passing in the time.

Both ends share a `Link`, which owns what a client and a server do identically once a session
exists: protecting inner packets, authenticating traffic, checking the inner source address
against the peer's allowed networks, answering keepalives, and probing a quiet peer.

### Client

| Situation | Behaviour |
|---|---|
| No session | Start a handshake; resend after 1 s, doubling to 8 s; after 30 s abandon it and start again with new ephemeral keys |
| Server proven, not yet answered | Hold the new session aside and send keepalives with fresh counters until the server answers with the new keys |
| Session 120 s old | Start a replacement handshake while the current session keeps carrying traffic |
| Session 180 s old | Stop using it; the tunnel is reconnecting |
| 10 s without an authenticated frame | Send a keepalive; after three unanswered, drop the sessions and reconnect |

The client sends no data with a session the server has not acknowledged. Until then the server
may not have installed it, and data sent with it would be lost while the old session still works.

### Server

The server never initiates and never retransmits on a timer. It answers handshakes, installs a
session when a frame under the new keys proves the client holds its private keys, and drops the
session when the client stops answering. A new handshake from the same client simply replaces
the session, which is how both a rekey and a restarted client arrive. Unfinished handshakes are
bounded to sixteen and forgotten after 10 s.

### Sessions during a rekey

```text
          current                previous
t=0       A
t=120     B   (new, confirmed)   A   opens late frames for 10 s, never sends
t=130     B                      —
```

Frames sealed with the old keys may still be in flight when the new session takes over. The
replaced session keeps opening them for a short grace period and is then dropped. It is never
kept past its own hard expiry.

## The event loop

`drive` is the only code that touches the socket, the device, and the clock:

```text
loop {
    select! {
        shutdown                     => return
        datagram = socket.recv()     => endpoint.handle_datagram(..)
        packet   = device.recv()     => endpoint.handle_inner_packet(..)
        sleep_until(next_timeout())  => endpoint.handle_timeout(..)
    }
    carry out the returned actions
}
```

One task owns all state. The three threads, the bounded channel, and the mutex around the
sender that v1 needed are gone, and with them the ordering questions they raised.

Nothing a peer sends can stop the loop. A datagram that cannot be sent or a packet the device
refuses is logged and skipped. An ICMP "port unreachable" from a peer that is not running yet is
ignored, because the retransmission timer already handles that case.

The packet device is a trait with two methods, `recv` and `send`. On Linux it is the TUN
interface; in the integration tests it is a pair of channels.

## What changed for someone running the tunnel

- **Fail closed while reconnecting.** The TUN interface, the full-tunnel routes, and the DNS
  policy are installed before the first handshake and stay until shutdown. In v1 they appeared
  only after the first handshake succeeded. A client whose server is unreachable now drops
  traffic instead of sending it out of the physical interface.
- **The first handshake is no longer fatal.** v1 exited if the server was not up within three
  attempts. v2 keeps trying.
- **New key files.** `vpn_keygen` writes a 96-byte private identity and a 1216-byte public
  identity, and prints the identity ID.
- **Logging.** Output goes to standard error through the `log` facade. `QUANTUNNEL_LOG` selects the
  level. Per-packet detail exists only at `debug` and `trace`. Keys and packet contents are
  never logged.
- **Signals.** `SIGTERM` now triggers the same clean shutdown as `SIGINT`.
- **Errors.** Startup errors name the file or the operation that failed.

The command line is unchanged; phase 19 replaces it with a configuration file.

## Removed

The v1 frame codec, Ed25519 identities, the X25519-only key exchange, the signed handshake and
its blocking UDP driver, the v1 session type, and the helpers built on them. `ed25519-dalek` and
`ctrlc` are no longer dependencies. The `vpn_client` and `vpn_server` demonstration binaries
exercised only v1 frames and were removed with it; `tun_reader` moved to `examples/`.

With v1 gone the v2 modules lost their suffix: `wire::v2` is `wire`, `handshake::v2` is
`handshake`, and `crypto::kem_identity` is `crypto::identity`.

## Dependencies

| Crate | Purpose |
|---|---|
| `tokio` | event loop, UDP, timers, signals |
| `tun` with `async` | asynchronous TUN device |
| `log` | levelled logging facade |

The open question from the design, whether the `tun` crate's asynchronous device works with the
current `tokio`, is answered: it does, and no reader thread is needed.

## Verification

- **Simulated time.** A client and a server endpoint run against each other with a controlled
  clock: retransmission at 0, 1, 3, 7, 15 and 23 s and a fresh attempt at 30 s; a lost
  confirmation; ten minutes of traffic across five rekeys with no interruption; an idle rekey;
  keepalives on an idle link and none under traffic; a silent peer declared unreachable at 40 s
  followed by reconnection; a session that cannot be rekeyed expiring at 180 s and recovering; a
  restarted client; the bound and the lifetime of pending handshakes; and stray, replayed, and
  corrupted datagrams changing nothing.
- **Real sockets.** Both event loops run over UDP on loopback with in-memory packet devices:
  establishment and traffic, a server that starts late, rekeying on real timers under traffic,
  and a client that vanishes and returns from the same address.
- **Documentation.** CI now builds the docs with warnings denied.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Not verified here: the tunnel with a real TUN interface, routes, and DNS. That needs root and
the namespace scripts in `scripts/`.

## Completion status

Phase 18 is complete. Phase 19 replaces the positional arguments with a configuration file and
a single `quantunnel` binary.
