# Invites

`quantunnel::invite` is what the `invite`, `join`, and `revoke` commands call. Use it to build
enrolment into your own product: an admin page with an "add device" button, a provisioning
script, an installer that takes an invite.

```rust,ignore
{{#include ../../../examples/sdk_tour.rs:invites}}
```

## The pieces

| Item | What it does |
|---|---|
| `invite::create(config_path, name, &options)` | Adds a device to a server's configuration and returns its `Invite` |
| `Invite::to_text()` / `Invite::from_text()` | The invite as text, for whatever carries it to the device |
| `Invite::save(path)` / `Invite::load(path)` | The same as a file readable by its owner only |
| `invite::accept(&invite, directory)` | Writes the device's configuration and keys; returns their paths |
| `Invite::client_config(directory)` | The device's `Config` as a value, without writing anything |
| `invite::revoke(config_path, name)` | Removes a device from a server's configuration |
| `invite::next_free_address(interface, &taken)` | The address allocation on its own |

`create` and `revoke` change the server's *files*. A running server picks the change up when it
is reloaded: send the new `Config` to `run_with_reloads`, or signal the program with `SIGHUP`.
See [Managing peers on a server](peers.md).

## Without files on the device

A device that keeps its configuration somewhere other than the filesystem does not need
`accept`. An `Invite` has public fields, including `identity` (the device's `PrivateIdentity`)
and `server` (the server's `PublicIdentity`), and `client_config` gives the matching `Config`
value for [level 1](run.md), or you can pass the pieces to a `ClientTunnel` directly.

## Guarantees

- `create` either completes or leaves the server's files as they were. The new configuration
  is parsed and validated before it replaces the old one, and the replacement is a rename.
- `create` validates the *device's* configuration too, so an invite that the device could not
  run, such as a kill switch without a full tunnel, is refused on the server.
- `accept` never overwrites a file, and removes what it wrote if a later step fails. It loads
  the result back and compares it with the invite before returning.
- `revoke` removes exactly one `[[peer]]` block and keeps every other line. If it cannot be
  sure of that, it changes nothing and says to edit the file by hand. It deletes the device's
  public key only if the key is in the `peers` directory, where `create` puts it.

## What an invite is worth

An invite's text contains the device's private identity. `to_text` returns a string that erases
itself when dropped, but whatever you write it to does not. Whoever can read an invite can
connect as that device until it is revoked, so carry it over a channel that is at least as
trusted as the network it gives access to, and let it expire in your own system.
