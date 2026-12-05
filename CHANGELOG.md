# Changelog

Notable changes to Quantunnel. Versions follow [semantic versioning](https://semver.org); while
the version is 0.x, a minor release may break the API, the configuration, or the wire protocol,
and says so here.

## Unreleased

### Added

- A `systemd` unit template, `quantunnel@<name>.service`, that runs `/etc/quantunnel/<name>.toml`
  as a `Type=notify` service with a reduced capability set. Released tarballs include it.
- Readiness and status notifications: with `NOTIFY_SOCKET` set, `quantunnel up` reports
  `READY=1` once the tunnel can carry traffic, a status line such as
  `connected to 203.0.113.10:51820`, and `STOPPING=1` on a clean stop.
- `runtime::Notifier` for programs that embed the runtime and run under a service manager.

## 0.2.0

The first tagged release.

### Added

- Kill switch: `kill_switch = true` lets nothing leave the host except through the tunnel, and
  stays in place if the client fails or is killed. `allow_lan = true` keeps private networks
  reachable. `quantunnel kill-switch off` removes one that was left behind.
- IPv6 block: every full tunnel rejects IPv6 leaving the host, unless `block_ipv6 = false`.
- `platform::linux::firewall` for programs that embed the library.
- Multi-peer server: any number of peers on one socket, allowed-IP routing, roaming, address
  cookies under load, and a per-address handshake rate limit.
- Configuration file, validation with errors that name the key, and the single `quantunnel`
  program with `keygen`, `id`, `check`, and `up`.
- Hybrid post-quantum protocol v2: X25519 with ML-KEM-768, rekeying, keepalives.
- Developer book, runnable SDK examples, and an end-to-end test that runs the real binary in
  network namespaces.

### Changed

- **Breaking:** the project, crate, and binary are named `quantunnel` (previously `rust_vpn` and
  `rvpn`). The default interface is `qtun0` and the log variable is `QUANTUNNEL_LOG`.
- **Breaking:** the protocol's domain labels changed with the name. Identity IDs of existing
  keys change, and builds from before the rename cannot connect to builds after it.
- **Breaking:** a server's `[[peer]]` no longer takes an `endpoint`.

### Fixed

- A client that was killed could not start again, because its route to the server was still
  installed.
