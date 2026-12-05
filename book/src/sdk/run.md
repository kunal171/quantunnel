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

## Requirements

- Call it inside a `tokio` runtime. One thread is enough; the tunnel is a single task.
- The process needs `CAP_NET_ADMIN`.
- Without privileges, `runtime::load_keys(&config)` checks the configuration and every key file.
  It is what `quantunnel check` runs.
- Log output goes through the [`log`](https://docs.rs/log) crate. Install any logger you like;
  without one the library is silent.
