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

## Threads

All tunnel state is owned by the task that calls `drive` or `serve`. There are no worker
threads, locks, or shared counters. To run several tunnels, run several tasks.

## Errors

`drive` and `serve` return an error only when the socket or the device fails in a way that
cannot be retried. A datagram that cannot be sent, a packet the device refuses, and anything a
peer sends are logged and skipped.
