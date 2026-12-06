# Phase 26: invites

Adding a device used to take six manual steps on two machines: create a key on each side, copy
two public keys across, choose an address nobody else has, and write two configuration files
that agree with each other. Every step is a place to make a mistake, and none of it is
something a person who just wants a private network should have to know.

Phase 26 replaces that with one command on each side.

```text
server:  quantunnel invite office.toml laptop --endpoint 203.0.113.10:51820
device:  quantunnel join laptop.invite
```

It is also the first piece of the path to an application that a non-technical person installs:
a desktop app's "join a network" button needs exactly one thing to accept, and now there is one.

## What an invite is

A small TOML file, written with mode `0600`:

```toml
version     = 1
network     = "office"
name        = "laptop"
address     = "10.210.0.2/24"
endpoint    = "203.0.113.10:51820"
allowed_ips = ["10.210.0.0/24"]
full_tunnel = false
dns         = []
kill_switch = false
server_public_key = "<hex>"
private_key       = "<hex>"
```

It carries the server's public identity and the device's *private* identity. Unknown keys are
refused and so is any version other than 1, so a later format cannot be half-understood.

## Decisions

### The server creates the device's key

The alternative keeps the private key on the device: the device creates a key, sends its public
half to the server, and receives the rest back. That is two trips instead of one, and it needs
either a person to carry files both ways or an enrolment service on the network.

The invite makes the admin a party who has seen the device's key. In this design the server
already carries all of the device's traffic in the clear at its end of the tunnel, so the admin
is already trusted with more than the key gives. The manual procedure stays documented for
anyone who does not accept that, and nothing in the invite format prevents a later enrolment
service where the key never leaves the device.

The real cost is the file in transit: whoever reads it can connect as the device. The command
says so when it writes the file, the book says so, and `revoke` is the answer when it happens.

### The configuration file is edited as text

`invite` appends a `[[peer]]` block and `revoke` cuts one out. Parsing the file and writing it
back would lose the operator's comments and layout, and a tool that reformats a file you wrote
by hand is a tool you stop trusting.

Text surgery is only safe if it is checked, so both commands parse the result with
`Config::from_toml` before it replaces the file. `revoke` also requires that the new
configuration has exactly one peer fewer and that the name is gone; otherwise it changes
nothing and asks for a manual edit. The replacement is a write to a temporary file and a
rename, so a crash leaves either the old file or the new one.

### Address allocation is the lowest free address

`next_free_address` walks the interface's network, skipping the network and broadcast
addresses, the server's own address, and everything covered by an existing peer's
`allowed_ips`. Deterministic, no state file, and a revoked device's address is reused.

### A server may start with no peers

The rule that a server needs at least one `[[peer]]` is gone. It was a guard against an
obviously useless configuration, and it made the natural first step, "start the server, then
invite devices", impossible.

### The invite is validated as the device will see it

`create` builds the device's `Config` and validates it before anything is written. A kill
switch without a full tunnel is refused on the server, where the admin can fix it, and not on
the device, where the person joining cannot.

### `join` never overwrites

`accept` creates every file with `create_new`. A device that has already joined a network of
the same name gets an error naming the file. If a later file cannot be written, the earlier
ones are removed. Before returning it loads what it wrote and compares it with the invite.

## In the library

`quantunnel::invite` is a public module: `create`, `accept`, `revoke`, `Invite`,
`InviteOptions`, `JoinedFiles`, `next_free_address`. The commands are thin wrappers, so an
admin interface or an installer calls the same code. `Invite::client_config` returns a `Config`
value without touching the filesystem, for devices that keep their state somewhere else.

`runtime::key_files::write_public_identity` is new; before, only a whole pair could be written.

## Tests

- 15 unit tests: the text round trip, refusal of text that is not an invite, allocation
  including a full network, a failed invite changing nothing, comments surviving both `create`
  and `revoke`, a peer block being found by its name only, private file modes, and `accept`
  never overwriting or leaving half its files behind.
- 3 command tests: invite then join gives two configurations that both pass `check` and name
  each other's identity; refusals change nothing; revoke removes the device.
- End to end: a device is invited on a running server, the server is reloaded, the device
  joins with nothing but the file, pings through the tunnel, appears by name in
  `quantunnel status`, is revoked, and is cut off.

## Limits

- The endpoint is an address, not a host name. A server with a changing address needs new
  invites; name resolution belongs with the next phases.
- There is no expiry. An invite is valid until its device is revoked.
- A running server needs a reload after `invite` or `revoke`. The commands do not signal it,
  because they do not know which process, if any, runs the file.
- Inner IPv4 only, as everywhere else.
