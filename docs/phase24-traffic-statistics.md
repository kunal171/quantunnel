# Phase 24: traffic statistics

`quantunnel status` showed state: who is connected and from where. This phase adds what has
been carried, so an operator can tell a tunnel that is up from one that is working, and see when
a peer was last heard.

## Counters in the tunnel core

`tunnel::Traffic` is a plain `Copy` value with lifetime totals for one peer: inner packets and
bytes sent and received, traffic frames a live session rejected, rekeys, and the `Instant` of the
last installed session and of the newest authenticated frame. Each `Link` owns one and updates it
where the facts are decided:

- *sent* when a Data frame was actually sealed and queued, so a packet dropped for lack of a
  session, or because it is not IPv4, is not counted;
- *received* after the frame authenticated **and** the inner source passed the allowed-IP check;
- *rejected* when a session owned the receiver ID but the frame did not open;
- *rekeys* and *last handshake* when a session is installed; *last received* on every
  authenticated frame, keepalives included.

Bytes are those of inner packets, what the applications sent, not of the datagrams. The totals
survive rekeys and reconnects, because the questions they answer ("how much went through this
peer today") are about the peer, not the session.

A client exposes them with `ClientTunnel::traffic()`. A server adds a `traffic` field to
`PeerStatus`, which `peers()` and `peer(&id)` already returned. Nothing new is computed per
packet beyond a few additions.

One known inaccuracy is documented rather than fixed: a server also drops a delivered packet
whose source address routes back to a *different* peer under nested allowed networks. That check
happens outside the link, after the count. It is a rare configuration and a rare event.

## In the report

`runtime::status::TrafficReport` is the report's view: the same counters, with the two instants
turned into `seconds_since_handshake` and `seconds_since_received`, left out before the first
handshake and the first frame. `PeerReport` gains a `traffic` field with a serde default, so a
report from an older binary still parses with zero counts.

`quantunnel status` prints it as a second line under each peer:

```text
peer       laptop 9bff07d4…, established at 198.51.100.7:40123
           sent 71002 packets (98.1 MB), received 8421 packets (12.3 MB), 67 rekeys, handshake 42s ago, heard 1s ago
```

Byte counts use decimal units with one decimal. Rejected frames appear only when there are any,
because the usual number is zero and a line of zeros hides the one that matters.

## Testing

- The simulated-network tunnel test sends packets both ways and checks both ends' counters byte
  for byte, replays a frame and sees it counted as rejected, rekeys and sees the rekey counted
  and the handshake time move while every total is kept, and sends a non-IPv4 packet that is not
  counted.
- Unit tests pin the report's JSON, its printed form, the seconds-ago conversion including a
  clock that moved backwards, and the byte formatting.
- The built binary prints the traffic line from a stand-in report.
- `scripts/e2e.sh` checks that both the real client and the real server report the packets the
  ping carried. 44 checks now.

## Limits

- No rates. The report is a snapshot; a rate needs two of them and a clock, which a metrics
  exporter has and `quantunnel status` does not.
- No per-session detail. The previous and pending sessions of a rekey are not visible, only
  their count.
- Datagram-level bytes, including handshake and keepalive overhead, are not counted.
