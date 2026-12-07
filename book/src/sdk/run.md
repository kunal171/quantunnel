# Level 1: the whole Linux tunnel

`runtime::run` is everything `quantunnel up` does: it loads the keys, creates the TUN interface,
installs routes, DNS policy, and the firewall, runs the tunnel, and undoes all of it afterwards.

You give it a `config::Config` and a future that completes when the tunnel should stop.

## From a file

```rust,ignore
let config = quantunnel::config::Config::load(Path::new("/etc/quantunnel/office.toml"))?;

quantunnel::runtime::run(&config, quantunnel::runtime::shutdown::signal_received()?).await?;
```

## Built in code

`Config` is a plain value with public fields, so a program that gets its settings from a
database or an API never needs a TOML file.

```rust
{{#include ../../../examples/config_in_code.rs}}
```

`Config::validate` applies the same rules to a value built in code as to a file, with the same
error messages. `run` calls it too.

## The shutdown future

Any future works: a signal, a channel, a button in your UI.

```rust,ignore
let (stop, stopped) = tokio::sync::oneshot::channel::<()>();

let tunnel = quantunnel::runtime::run(&config, async { let _ = stopped.await; });
// later, from anywhere: stop.send(())
```

When it completes, `run` removes the kill switch, the DNS policy, and the routes, in that
order, and returns `Ok(())`.

## Reloading

`run_with_reloads` is `run` with one more argument: a channel of `Config` values. A server
applies each one to its peers without stopping. New peers are added, missing ones removed, and
unchanged ones keep their sessions.

```rust,ignore
// What the program does: read the file again when it changes, and on SIGHUP.
let reloads = quantunnel::runtime::shutdown::reload_requested(path)?;

quantunnel::runtime::run_with_reloads(&config, shutdown, reloads).await?;
```

`shutdown::reload_on_change(path, every)` is the same without the signal handler, for a
program that has its own use for `SIGHUP`. Both look at the file's number, time and length,
which costs one `stat` each time, and read it only when one of those differs.

A program with its own source of truth sends configurations built in code:

```rust,ignore
let (apply, reloads) = tokio::sync::mpsc::channel(1);
let tunnel = quantunnel::runtime::run_with_reloads(&config, shutdown, reloads);

// later, when the list of peers changes:
apply.send(new_config).await?;
```

A configuration that fails validation, or whose keys cannot be loaded, is logged and changes
nothing. Only the peers are applied; the interface section takes effect at the next start.

## The status socket

With `interface.status_socket` set, `run` binds that Unix socket before the tunnel starts and
answers every connection with a `runtime::StatusReport` as JSON; `quantunnel status` reads it.
A program that drives its own event loop can do the same with `runtime::StatusSocket` and
the query channel described in [Level 2](event-loops.md#asking-the-tunnel-questions), or build
`StatusReport` values and show them any other way.

## Service managers

When the process was started with `NOTIFY_SOCKET` set, `run` speaks the `sd_notify` protocol on
it: `READY=1` once the tunnel can carry traffic, which for a client is the first completed
handshake and for a server is the moment it listens; `STATUS=` lines such as
`connected to 203.0.113.10:51820` or `3 of 5 peers connected`; `WATCHDOG=1` at half the
interval in `WATCHDOG_USEC`; and `STOPPING=1` when the shutdown future completes. Without the
variables it sends nothing.

A program that drives its own event loop with `runtime::drive` or `runtime::serve` can report
the same way with `runtime::Notifier`:

```rust,ignore
use quantunnel::runtime::Notifier;
use quantunnel::tunnel::Event;

let notifier = Notifier::from_environment()?;   // None outside a service manager

drive(&mut client, &socket, &mut device, shutdown, |event| {
    if let (Some(notifier), Event::Established { .. }) = (&notifier, event) {
        let _ = notifier.ready();
    }
})
.await?;
```

Every method sends one datagram and returns an `io::Error` if the manager is gone. Treat that as
something to log; the tunnel does not depend on it.

## Requirements

- Call it inside a `tokio` runtime. One thread is enough; the tunnel is a single task.
- The process needs `CAP_NET_ADMIN`.
- Without privileges, `runtime::load_keys(&config)` checks the configuration and every key file.
  It is what `quantunnel check` runs.
- Log output goes through the [`log`](https://docs.rs/log) crate. Install any logger you like;
  without one the library is silent.
