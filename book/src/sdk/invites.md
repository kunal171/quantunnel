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
| `invite::next_free_address6(interface6, &taken6, host)` | The same for IPv6: the address with the device's host number, or the next free one |

An `Invite` carries `address6` and IPv6 networks in `allowed_ips` when the server's tunnel has
an IPv6 address. Such an invite is written as format version 2 (`INVITE_VERSION`); one without
IPv6 is still written as version 1 (`IPV4_INVITE_VERSION`), which older programs read.
`Invite::version()` says which.

`InviteOptions::expires` takes a `config::Expiry`, the moment the server stops serving the
device: `Expiry::after(SystemTime::now(), Duration::from_secs(86_400))` for a day from now.
`Expiry` is a point in time that never reads a clock itself; it prints and parses as
`2026-12-08T14:00:00Z`, which is also how it stands in the configuration, as
[`expires`](../guide/configuration.md#peer-on-a-client-peer-on-a-server) in the device's block.
`PeerConfig::expires` is the same value read back.

`create` and `revoke` change the server's *files*. A running server picks the change up when it
is reloaded: `shutdown::reload_requested` does that by itself when the file changes, or send
the new `Config` to `run_with_reloads` yourself.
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
trusted as the network it gives access to. An invite does not stop working by itself; give the
device a time limit with `InviteOptions::expires` where it should.

## Creating the server itself

`quantunnel::setup` is what `quantunnel server setup` uses, without the parts that belong to
one machine:

- `setup::create_server(&ServerSetup)` writes a new server's key pair and configuration file,
  and refuses to touch a network that exists. A `ServerSetup` is a plain value: directory,
  name, tunnel address, IPv6 tunnel address if any, port, public endpoint, and whether to pass
  traffic on. `setup::private_ipv6_address()` makes up a private IPv6 network, and
  `setup::has_public_ipv6()` says whether the machine could pass IPv6 on.
- `setup::reachable_address()` is the machine's own address if devices elsewhere could reach
  it, found without sending anything; `setup::is_public` is the test it applies.
- `setup::HostFirewall::commands` are the commands that open a firewall for a server, as a
  person types them; `HostFirewall::steps` are the same as programs and arguments, for only
  the part that is closed, when your program runs them itself.
- `doctor::examine(&ServerFacts)` judges a server from facts you gather (is it running, its
  status report, what its firewalls say) and returns findings with a level and the commands
  that put each right. It runs nothing itself. `quantunnel server doctor` is one way to gather
  the facts; a hosting panel would have its own.

The endpoint is a `net::server_address::ServerAddress`: an address, or a host name with a port.
It is plain text until a tunnel starts; `runtime::resolve::resolve` is the lookup the runtime
uses, for a program that drives its own socket.

The endpoint lands in the configuration's `[server]` section, so `invite::create` needs no
endpoint afterwards. A program that manages servers for people calls `create_server` once and
`invite::create` per device, and never writes a file by hand.
