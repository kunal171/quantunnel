# Level 2: your own socket and device

`runtime::drive` runs a client and `runtime::serve` runs a server. Each takes:

- a tunnel (`ClientTunnel` or `ServerTunnel`),
- a `tokio` UDP socket,
- anything that implements `PacketDevice`,
- a future that completes when it should stop,
- a callback for events.

Neither changes anything on the system, so this level works on any platform `tokio` supports.

## The packet device

A `PacketDevice` is where inner IP packets come from and go to:

```rust,ignore
pub trait PacketDevice {
    /// The next packet the host wants to send through the tunnel.
    fn recv(&mut self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// A packet that arrived through the tunnel and passed every check.
    fn send(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}
```

On Linux the included one is a TUN interface (`platform::linux::tun::TunDevice`). Yours can be a
userspace network stack, a proxy, a test harness, or the tunnel device of another platform.

`recv` must be *cancel-safe*: the event loop drops the future whenever a datagram or a timer
arrives first, and no packet may be lost when that happens. Receiving from a `tokio` channel is
cancel-safe.

## A complete example

A client and a server on loopback UDP, with channel-backed devices:

```rust
{{#include ../../../examples/custom_device.rs}}
```

## Sockets

- A **client** socket must be *connected* to the server's address.
- A **server** socket must be *unconnected*. The server learns each peer's address from
  authenticated datagrams and follows a peer that moves.

## Experimental two-socket renewal

The opt-in `runtime::drive_with_renewal` takes two distinct local UDP sockets
connected to the same server. The application supplies authorized routes and
directional UDP payload limits. Two different ports alone do not guarantee
two different routes. The server can associate the two addresses.

```rust,ignore
use quantunnel::runtime::drive_with_renewal;
use quantunnel::tunnel::renewal::{Capacity, RenewalPlan};

let primary_limit = Capacity { up: 1252, down: 1252 };
let secondary_limit = Capacity { up: 1452, down: 1452 };
let plan = RenewalPlan::choose(primary_limit, Some(secondary_limit))
    .expect("the example limits must fit a challenged renewal");
drive_with_renewal(
    &mut client, &primary, &secondary, plan, &mut device, shutdown, on_event,
).await?;
```

The initial connection must work on the primary. In this example, after
establishment the driver sends renewal hellos on the secondary, including any
cookie retry. Authentication, confirmation and data stay on the primary.
A timeout starts a fresh attempt on the primary. An auxiliary receive error
disables secondary use for that run. Neither case guarantees success if the
primary cannot carry the handshake. The driver makes no firewall changes.

### Measuring secondary traffic (unreleased)

To observe the same plan, pass the sockets as a pair, primary first.
The callback runs on the tunnel task. Copy the snapshot and do expensive
processing elsewhere.

```rust,ignore
let mut latest = None;
quantunnel::runtime::drive_with_renewal_observed(
    &mut client, (&primary, &secondary), plan, &mut device, shutdown, on_event,
    |stats| latest = Some(stats),
).await?;
```

The initial snapshot reports the plan. Later snapshots count UDP payload
bytes accepted for sending (including retries) and bytes read on the
secondary (including rejected input). Neither counter proves delivery.
A failed send increments `send_errors`. A receive error sets
`auxiliary_disabled` for the rest of the run. Each assisted timeout
increments `fallbacks` once, even if the primary never recovers.
Watch for `Event::Rekeyed` or a change in `rekeys` to confirm renewal.
Use `drive_with_renewal_queries` to service live queries while observing
the same counters. It takes the two callbacks as a pair and a final
`Queries<ClientTunnel>` argument.

## Asking the tunnel questions

All tunnel state belongs to the task that runs the loop, so another task cannot read it. To look
at it anyway, send the loop a question: `drive_with_queries` and `serve_with_queries` take the
receiving end of a query channel and run each question against the tunnel between two of their
other steps.

```rust,ignore
use quantunnel::runtime::{queries, serve_with_queries};

let (ask, queries) = queries::channel(8);

tokio::spawn(async move {
    serve_with_queries(&mut server, &socket, &mut device, shutdown, on_event, queries).await
});

// From any task, at any time; `None` once the loop has ended.
let connected = ask
    .ask(|server| server.peers().filter(|p| p.endpoint.is_some()).count())
    .await;
```

The closure runs on the tunnel's task, so it must not block. This is how the status socket is
built: `StatusSocket::serve` asks for a fresh `StatusReport` for every connection.

## Threads

All tunnel state is owned by the task that calls `drive` or `serve`. There are no worker
threads, locks, or shared counters. To run several tunnels, run several tasks.

## Errors

`drive` and `serve` return an error only when the socket or the device fails in a way that
cannot be retried. A datagram that cannot be sent, a packet the device refuses, and anything a
peer sends are logged and skipped.
