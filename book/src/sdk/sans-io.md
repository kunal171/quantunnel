# Level 3: no runtime at all

`ClientTunnel` and `ServerTunnel` are plain state machines. They never block, sleep, read a
clock, or touch the system. You tell them what happened and when; they tell you what to do.

That makes them usable on any event loop, in any async runtime or none, and on any platform, and
it makes every behaviour testable in memory.

## The contract

| When this happens | Call | 
|---|---|
| A UDP datagram arrived | `handle_datagram` |
| The host wants to send an inner IP packet | `handle_inner_packet` |
| The time returned by `next_timeout` has come | `handle_timeout` |

Every call takes the current time (`std::time::Instant`) and returns a list of actions to carry
out in order:

| Action | Meaning |
|---|---|
| `SendDatagram` | Send these bytes over UDP |
| `DeliverPacket` | Hand this authenticated inner IP packet to the host |
| `Event` | Something worth logging or showing; needs no I/O |

After any call, `next_timeout()` says when `handle_timeout` must next be called if nothing else
happens. Calling it early is harmless.

A client implements the `tunnel::Endpoint` trait and its actions are `tunnel::Action`. A server
talks to many addresses, so `ServerTunnel::handle_datagram` also takes the source address and
its `ServerAction::SendDatagram` names a destination.

## Looking at a tunnel

Between calls, a tunnel answers questions without side effects: `state()` on a client and
`peer(&id)` or `peers()` on a server say where each relationship is in its lifecycle, and
`traffic()` on a client or `PeerStatus::traffic` on a server say what has been carried; see
[Managing peers on a server](peers.md#traffic).

## A complete example

Two tunnels in one process, with the program acting as the network:

```rust
{{#include ../../../examples/in_memory.rs}}
```

## Writing your own loop

A real loop has the same three branches as the example, plus waiting:

```text
loop {
    wait for the first of:
        a datagram        -> actions = tunnel.handle_datagram(..)
        an inner packet   -> actions = tunnel.handle_inner_packet(..)
        next_timeout()    -> actions = tunnel.handle_timeout(..)

    carry out the actions
}
```

`runtime::event_loop` is exactly this on `tokio`, in under 200 lines, and is a good template.

## Testing your integration

Because time is an argument, a test can move it forward by hand: create the tunnels, deliver
datagrams in whatever order, drop or duplicate some, and call `handle_timeout` with a later
`Instant` to trigger retransmissions, rekeys, and timeouts without waiting.
