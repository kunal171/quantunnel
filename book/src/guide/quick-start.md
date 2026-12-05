# Quick start

This connects one client to one server. Both need `quantunnel` installed.

## 1. Create an identity on each machine

```bash
quantunnel keygen server.key server.pub      # on the server
quantunnel keygen laptop.key laptop.pub      # on the client
```

The private file stays where it was made. The public file goes to the other side.

`keygen` prints an *identity ID*, a 64-character fingerprint of the public key.
`quantunnel id <public-key-file>` prints it again, so two people can read it to each other and
know they hold the right key.

## 2. Describe the server

`server.toml`, next to `server.key` and `laptop.pub`:

```toml
[interface]
role        = "server"
address     = "10.210.0.1/24"
private_key = "server.key"
listen      = "0.0.0.0:51820"

[[peer]]
name        = "laptop"
public_key  = "laptop.pub"
allowed_ips = ["10.210.0.2/32"]
```

Add one `[[peer]]` block for each further client, each with its own address.

## 3. Describe the client

`laptop.toml`, next to `laptop.key` and `server.pub`:

```toml
[interface]
role        = "client"
address     = "10.210.0.2/24"
private_key = "laptop.key"

[peer]
public_key  = "server.pub"
endpoint    = "203.0.113.10:51820"     # the server's public address
allowed_ips = ["10.210.0.0/24"]
```

## 4. Check, then run

```bash
quantunnel check laptop.toml         # needs no privileges
sudo quantunnel up server.toml       # on the server
sudo quantunnel up laptop.toml       # on the client; runs until Ctrl+C or SIGTERM
ping 10.210.0.1                      # from the client
```

`quantunnel check` reports the first problem with the key that caused it, for example:

```text
error: interface.address: 10.210.0.0 is the network or broadcast address of 10.210.0.0/24
```

## Next

- Send *all* traffic through the tunnel: [Full tunnel, DNS, and the kill switch](full-tunnel.md).
- Let clients reach the internet through the server: [Running a server](server.md).
- Start the tunnel at boot and keep it running: [Running as a service](systemd.md).
