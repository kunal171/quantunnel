# Changelog

Notable changes to Quantunnel. Versions follow [semantic versioning](https://semver.org); while
the version is 0.x, a minor release may break the API, the configuration, or the wire protocol,
and says so here.

## Unreleased

### Added

- `quantunnel status` shows, for every peer, what has been carried since the tunnel started:
  packets and bytes each way, rejected frames, rekeys, and how long ago the last handshake and
  the last authenticated frame happened. The JSON report has the same under `traffic`.
- `tunnel::Traffic`, read with `ClientTunnel::traffic()` and in `PeerStatus::traffic`, for
  programs that embed the tunnel.

### Changed

- `tunnel::PeerStatus` has a new field, `traffic`.
- `runtime::status::PeerReport` has a new field, `traffic`; a report written by an older version
  still parses, with zero counts.

## 0.4.0

### Added

- `quantunnel status <config>` asks a running tunnel what it is doing: its state, every peer
  with its state and address, uptime, and on a server the pending handshakes. `--json` prints
  the report as JSON. The tunnel answers on the Unix socket named by the new
  `interface.status_socket` key, which `quantunnel check` also prints.
- The `systemd` unit sets `WatchdogSec=30`, and the tunnel feeds the watchdog from the task that
  runs its event loop, so a hung process is restarted. It also creates `/run/quantunnel` for the
  status socket.
- For programs that embed the runtime: `runtime::queries` to run closures against a tunnel
  inside its event loop (`drive_with_queries`, `serve_with_queries`), `runtime::StatusReport`,
  and `runtime::StatusSocket`.

### Changed

- `config::InterfaceConfig` has a new field, `status_socket`; code that builds one must set it
  (`None` keeps the old behaviour).
- `serde_json` is a direct dependency.

## 0.3.0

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
