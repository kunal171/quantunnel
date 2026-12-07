# Security properties and limits

## What the design provides

- Confidentiality and authentication that hold if *either* X25519 or ML-KEM-768 is unbroken.
- Forward secrecy: session keys come from ephemeral keys that are erased after the handshake.
- Mutual authentication against pinned identities. There is no trust on first use.
- The client's identity is encrypted in the handshake, so a passive observer cannot see which
  client is connecting.
- Replay protection for traffic, and a handshake in which nothing is trusted before it is
  proven.
- With the kill switch, no traffic leaves outside the tunnel while it reconnects or after the
  client dies, including while the daemon starts a stopped tunnel again. IPv6 is blocked in
  every full tunnel.

## What it does not provide

- **No audit.** The protocol is this project's own design and has not been reviewed
  independently. Use it with caution, and weigh that before relying on it for sensitive
  traffic.
- An active attacker who impersonates the server can learn which identity ID is connecting. It
  learns nothing else and cannot complete the handshake.
- An [invite file](../guide/invites.md) contains the device's private key, and the person who
  created it has seen that key. Whoever reads the file can connect as the device until it is
  revoked. Invites do not expire.
- Everyone the [daemon](../guide/daemon.md) admits can join a network of their choosing and
  route the device's traffic through it. It admits root alone unless a group is named, and
  then that group's members by user ID, as the kernel reports it for each connection.
- A server given by host name is looked up in DNS before the tunnel exists, so whoever answers
  DNS for the device learns that name. A false answer cannot stand in for the server, whose
  identity is pinned; it can only keep the device from connecting.
- The kill switch starts with the tunnel. Traffic sent before `quantunnel up` is not covered.
- `allow_lan` trusts every private IPv4 range, not only the network the host is attached to.
- A full tunnel sends IPv4 only to the internet; other IPv6 is blocked, not tunnelled. IPv6 between the hosts of the tunnel's own network is carried when both ends are given an IPv6 address.
- Linux only for the complete tunnel. The protocol core is portable.

## Implementation notes

- Private keys and shared secrets are erased from memory when they are dropped.
- Key files must be readable by their owner only, or they are refused.
- Keys, shared secrets, and inner packet contents are never logged.
- The cryptographic primitives come from the RustCrypto and dalek crates; this project
  implements none of them itself.

## Reporting a problem

Please open an issue on [GitHub](https://github.com/kunal171/quantunnel/issues). For anything
that should not be public, use GitHub's private vulnerability reporting on the repository.
