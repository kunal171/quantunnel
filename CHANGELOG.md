# Changelog

Notable changes to Quantunnel. Versions follow [semantic versioning](https://semver.org); while
the version is 0.x, a minor release may break the API, the configuration, or the wire protocol,
and says so here.

## Unreleased

- Experimental Linux clients can opt into two interface-bound sockets
  for selective key renewal. Status includes the plan, auxiliary traffic
  and fallback counts. Existing client files retain single-route behavior.
- Rust code constructing `ClientConfig` or `StatusReport` literals must
  add `renewal: None` for the previous behavior. Older JSON reports still
  deserialize. The wire protocol is unchanged.

## 0.33.0

- Split the SDK, Tokio drivers, Linux integration, daemon and CLI into
  independently buildable packages. The desktop remains private.
- **Breaking change for SDK users with defaults disabled.** Enable
  `features = ["linux"]` to retain the previous API, or `["runtime"]` for
  Tokio drivers. The base SDK is now independent of Tokio and TUN.
  Default CLI builds and protocol v2 remain unchanged.

## 0.32.0

### Upgrade notes

- Installers leave daemon access to the administrator. Grant the `quantunnel` group
  only to trusted users. Upgrades preserve disabled services and restart active
  tunnel instances, which may briefly interrupt traffic.
- Rust callers constructing `Request::Join` now supply `InviteText`. The daemon JSON
  remains a string. Exhaustive matches on `Ipv4Error` must handle `Fragmented` and
  `InvalidChecksum`. The tunnel wire protocol remains at version 2.
- [Verify the installer](https://github.com/kunal171/quantunnel/blob/v0.32.0/book/src/guide/install.md#verify-the-automatic-installer)
  before running it. The attested installer embeds release filenames and digests.

### SDK and experiments

- Use `quantunnel = { version = "0.32", default-features = false }` for the SDK.
  The default features also build the Linux CLI.
- Added experimental mobility recovery and selective key renewal over two sockets.
  The CLI and desktop still use one path. See the [renewal study](https://github.com/kunal171/quantunnel/blob/v0.32.0/docs/renewal.md)
  for results and limitations.

### Security and reliability

- Hardened invite handling, private key files, local authorization, Unix sockets,
  service sandboxing, and release asset verification.
- Isolated NAT tables per interface, corrected traffic accounting and ICMP handling,
  and improved daemon recovery, DNS lookup limits and configuration reloads.
- Improved server diagnostics and desktop error reporting. The protocol and
  implementation still await independent security review.

## 0.31.0

### Security

- Updated the desktop application's D-Bus dependencies to `zbus` and `zbus_macros` 5.19.1
  to address [RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html).
  An unknown message header could disconnect an affected application from D-Bus.
- Updated `curve25519-dalek` to 5.1.0 and `serde_json` to 1.0.157 in the workspace lockfile.
  CI now checks the workspace and fuzz dependencies against RustSec.
- Enrollment and revocation now lock the configuration directory during edits.
  If another edit is in progress, retry the request. Peer configuration and daemon
  state use atomic file replacement and directory syncing.
- Release archives, packages, the installer and their checksums now have GitHub
  build attestations. See the [verification instructions](https://github.com/kunal171/quantunnel/blob/v0.31.0/book/src/guide/install.md#verify-a-release-before-installing).

### Added

- Devices can generate their own keys. Administrators enroll a public key with
  `quantunnel invite --public-key` and the device pairs the enrollment file with its
  local key using `quantunnel join --private-key`. Existing invites still work.
- The Rust SDK exposes `Enrollment`, `create_enrollment` and `create_and_save`.
- Added fuzz targets, tunnel benchmarks, and a Linux test for direct DNS traffic
  across client termination and reconnection.

### Fixed

- Disconnecting a full tunnel preserves existing routes to the server.
- An incomplete control request can no longer stall all other daemon clients.
- The server recovers capacity from stalled handshake attempts and binds cached
  replies to their original addresses. Duplicate and stale packet counters are
  rejected before decryption.

## 0.30.0

### Added

- Several networks connected at once. `quantunnel net connect home` no longer needs `office`
  to be disconnected first: each connected network gets an interface of its own, is started
  again by itself if it stops, and all of them come back after a reboot. Two things cannot be
  combined, and the daemon says which network is in the way: a network that takes all of this
  device's traffic must be the only one connected, and two networks whose address ranges
  overlap cannot be connected together.
- `quantunnel net disconnect <network>` disconnects one network, and
  `quantunnel net status <network>` shows one.
- In the desktop application every connected network has its own **Disconnect** and its own
  traffic, the top line names them all, and the icon's menu has an entry for each.
- In the daemon's protocol: an optional `network` in `status` and in `disconnect`. Without it
  `status` describes the first connected network by name.
- A connected network whose interface name is taken by another connected network gets the
  first free `qtunN`.

### Changed

- `quantunnel net disconnect` without a name, and `{"command":"disconnect"}`, now disconnect
  every connected network. The answer names a network only when exactly one was disconnected.
- For programs that use the library: `daemon::Request::Status` and
  `daemon::Request::Disconnect` are now struct variants with an optional `network`; write
  `Request::Status { network: None }` for what `Request::Status` was. `Manager::active` and
  `Manager::retrying` return `Vec<&str>`, and `Manager::restore` returns `Vec<String>`.
- The daemon's state file lists networks. A file written by an earlier version is still read,
  so the network that was connected before an upgrade is connected after it.

## 0.29.0

### Added

- A device for a limited time. `quantunnel invite <network> <name> --expires 24h` (also `30m`,
  `7d`, `2w`) adds a device that the server serves until then and no longer: when the time is
  up a running server cuts it off by itself, and it is refused from then on, also after a
  restart. `quantunnel net invite` takes the same option, and in the desktop application a new
  device can be let in **until I remove it**, **for a day** or **for a week**.
- In a server's configuration: `expires` in a `[[peer]]` block, a date and time with its offset
  from UTC such as `expires = 2026-12-08T14:00:00Z`. Changing or deleting the line changes or
  lifts the limit on a running server.
- `quantunnel check` says until when a peer is served, or that its time is up;
  `quantunnel net servers` and the application's list of devices do the same.
- In the daemon's protocol: `expires_in`, in seconds, in an `invite` request, and `expires` and
  `expired` in a device.
- For programs that use the library: `config::Expiry`, `PeerConfig::expires`,
  `InviteOptions::expires`, `runtime::LoadedPeer::expires`, and `daemon::DeviceInfo::expires`
  and `expired`.

### Changed

- `PeerConfig`, `InviteOptions`, `LoadedPeer`, `daemon::DeviceInfo` and
  `daemon::Request::Invite` have a new field each; code that builds one by naming every field
  needs it, and `..Default::default()` covers `InviteOptions`.
- A configuration with `expires` is refused by earlier versions as an unknown key. Upgrade a
  server before giving one of its devices a limit.

## 0.28.0

### Added

- The desktop application manages the networks this computer runs. Below the networks it has
  joined, the window lists each server with its devices and which of them are connected.
  **Add a device…** names one and, if the server passes traffic on, can send all of the
  device's traffic through it; **Save the invite file…** then writes the one file the device
  needs, readable by its owner alone. **Remove…** beside a device cuts it off. The running
  server takes each change on by itself.
- The invite of a device that was just added is kept in the window until it has been saved,
  and **Remove the device again** takes back a device whose invite is not wanted.

### Changed

- The application asks the daemon for its servers each time it looks. With a daemon older
  than 0.27.0 the list is simply empty.

## 0.27.0

### Added

- The daemon manages the devices of the servers this machine runs, so the person who runs a
  network needs no `sudo` to look after it:
  - `quantunnel net servers` lists the servers, their devices, and which of them are
    connected, from where;
  - `quantunnel net invite <server> <device>` adds a device and writes its invite file, with
    `--full-tunnel`, `--dns`, `--kill-switch` and `--output` as `quantunnel invite` has;
  - `quantunnel net revoke <server> <device>` removes one.

  A running server takes the change on by itself, so nothing is reloaded. The daemon does not
  start or stop servers.
- In the daemon's protocol: the requests `servers`, `invite` and `revoke`, and the answers
  `servers` and `invited`. For programs that use the library: `daemon::Request::{Servers,
  Invite, Revoke}`, `daemon::Response::{Servers, Invited}`, `daemon::ServerInfo`,
  `daemon::DeviceInfo`, and `daemon::InviteText`, which holds an invite's text, is not printed
  by `Debug`, and is erased when dropped.

### Changed

- Everyone the daemon admits can now add devices to this machine's servers and remove them.
  On a machine that runs a server and has people in the `quantunnel` group who should not be
  able to let a device into its network, take them out of the group.
- `daemon::Request` and `daemon::Response` have new variants; a `match` over either needs an
  arm for them.

## 0.26.0

### Added

- A running server sees changes to its configuration file by itself. It looks at the file
  every two seconds and, when it has changed, reads it again and applies the difference to
  its devices, exactly as `SIGHUP` does. A device added with `quantunnel invite` can connect
  within that time, and one removed with `quantunnel revoke` is cut off, however the server
  was started and with nothing to run afterwards.
- For programs that use the library: `runtime::shutdown::reload_on_change(path, every)`, the
  same without a signal handler, and `shutdown::WATCH_INTERVAL`.

### Changed

- `runtime::shutdown::reload_requested` now delivers the configuration when the file changes
  as well as on `SIGHUP`.
- `quantunnel invite` and `quantunnel revoke` no longer tell you to reload a server that was
  started by hand. A server that runs as a service is still reloaded for you, at once.
- Only the configuration file is watched. After replacing a key file it names and nothing
  else, send `SIGHUP` as before.

## 0.25.0

### Added

- The desktop application as an RPM package, `quantunnel-app-<version>-1.<arch>.rpm`, for a
  current Fedora and for RHEL 10 and its relatives. It holds the window, the icon in the
  panel and their desktop entries, and requires the `quantunnel` package at the same version.
  It asks for the C library it was built against (glibc 2.35), so an older system refuses it
  with the reason instead of installing a program that cannot start.
- The one-line installer adds the application on an RPM system that has a desktop and a C
  library new enough, and installs the command alone on the others, as before.
  `--command-only` still leaves the application out everywhere.
- `scripts/app-rpm-check.sh` installs both packages in a Fedora container and checks the
  files, the autostart file kept through an upgrade, and removal, and checks the refusal on
  AlmaLinux 8. CI and the release run it.

### Changed

- A release has 22 files: the application's RPM for each processor family, each with its
  checksum, beside the 18 there were.
- `scripts/get-check.sh` takes the application's RPM as a fourth argument, and also runs on
  Fedora with and without a desktop.

## 0.24.0

### Added

- `server setup` gives a new server an IPv6 address inside the tunnel when the machine has
  IPv6 to the internet: host 1 of a `/64` chosen at random from the private range `fd00::/8`.
  `--address6` says the address instead, and `--no-ipv6` keeps the tunnel to IPv4. A machine
  without IPv6 gets what it got before.
- Invites give the device an IPv6 address when the server's tunnel has one: the address with
  the device's own number (`10.210.0.7` goes with `…::7`), or the next free one. An invite
  with `--full-tunnel` then takes all of IPv6 as well as all of IPv4, and the server lets the
  device send from its two addresses only.
- `server doctor` judges IPv6 forwarding and the IPv6 translation of a server that has an IPv6
  address, and notes when the machine has no IPv6 of its own to pass anything on to.

### Changed

- An invite that carries IPv6 is format version 2, and a device needs this version of
  Quantunnel to join with it; an older one says so. An invite without IPv6 is still version
  1, and every version reads it.
- For programs that use the library: `Invite` has a new field, `address6`, and
  `Invite::allowed_ips` is `Vec<IpCidr>`; `ServerSetup` has a new field, `address6`;
  `ServerFacts` has a new field, `ipv6`. New: `Invite::version`, `IPV4_INVITE_VERSION`,
  `invite::next_free_address6`, `setup::private_ipv6_address`, `setup::has_public_ipv6`,
  `setup::outgoing_address6`, `setup::is_public6`, `doctor::Ipv6Facts`. `INVITE_VERSION` is
  now 2.

## 0.23.0

### Added

- A full tunnel takes IPv6 to the internet. When the device has an IPv6 address in the tunnel
  (`address6`) and the server's `allowed_ips` name `::/0`, two routes, `::/1` and `8000::/1`,
  send every IPv6 destination into the tunnel, as two routes already do for IPv4.
  `quantunnel check` says `IPv6 through the tunnel only`.
- A server with `nat` and an `address6` passes IPv6 on: it turns IPv6 forwarding on and
  installs a second translation table, `quantunnel_nat` in the `ip6` family, for the tunnel's
  IPv6 network, with the same fitting of TCP segment sizes. Both go when the server stops.
- Before it turns IPv6 forwarding on, the server tells every interface that listens to a
  router to keep listening (`accept_ra` from 1 to 2). Without that a Linux machine that
  starts forwarding drops the default route its router announced, and would lose its own
  IPv6. It is put back when the server stops, and nothing is touched if forwarding was
  already on.
- The end-to-end test gives the stand-in internet an IPv6 address the tunnel's network has
  no route back from, and reaches it from a device through the server.

### Changed

- The IPv6 block is unchanged in what it does and now matters in both cases: IPv6 leaves by
  the tunnel or not at all. A configuration without `address6`, or without `::/0`, behaves
  exactly as before.
- For programs that use the library: `FullTunnelPlan::with_ipv6` and `ipv6_routes`;
  `Nat::with_ipv6` and `ipv6_network`; `InstalledNat::enabled_ipv6_forwarding`;
  `ClientConfig::full_tunnel_ipv6`. `Nat::ruleset` returns both tables when there is an IPv6
  network.
- Not yet: IPv6 addresses from invites and `server setup`, and the doctor's view of IPv6.
  `server open-firewall` with saved `iptables` rules opens IPv4 only.

## 0.22.0

### Added

- The Linux tunnel carries IPv6 between the hosts of its network. `address6` in `[interface]`
  gives an end its IPv6 address, and `allowed_ips` takes IPv6 networks beside IPv4 ones in
  the same list. The rule is the one IPv4 has: a device may send only from its own addresses,
  and a server sends a packet only to the device that owns its destination.
- A full tunnel's IPv6 block lets the tunnel's own IPv6 through when the tunnel has an IPv6
  address, and still rejects all other IPv6. The kill switch already let everything through
  the tunnel and nothing else.
- The end-to-end test runs every tunnel with both kinds of address: an IPv6 ping crosses, a
  1280-byte IPv6 packet crosses whole, and a source address the device does not own is
  dropped by the server.

### Changed

- For programs that use the library: `InterfaceConfig` has a new field, `address6`;
  `RemoteServer::allowed_ips`, `PeerConfig::allowed_ips` and `LoadedPeer::allowed_ips` are
  `Vec<IpCidr>`; `firewall::ipv6_block_ruleset` and `InstalledIpv6Block::install` take the
  tunnel interface to let through, or `None`.
- Not yet: IPv6 to the internet through a full tunnel, and IPv6 addresses from invites and
  `server setup`. A configuration without `address6` behaves exactly as before.

## 0.21.0

### Added

- The protocol core carries IPv6 packets. A peer's allowed addresses may be IPv6 networks,
  and an IPv6 packet is held to the same rule as an IPv4 one: it is accepted only from an
  address its sender is allowed, and a server sends it only to the peer that owns its
  destination. Nothing changes on the wire, so both ends still speak protocol version 2.
- In the library: `net::cidr::{Ipv6Cidr, IpCidr}`, `net::ipv6::decode_ipv6_header`, and
  `net::packet::addresses`, which reads the addresses of a packet of either version.
  `RoutingTable` holds networks of both families.

### Changed

- For programs that use the library: `ClientTunnel::new` and `ServerPeer::allowed_ips` take
  `Vec<IpCidr>` where they took `Vec<Ipv4Cidr>`, and `PeerError::DuplicateNetwork` and
  `routing::DuplicateNetwork` hold an `IpCidr`. Networks written as text and parsed in place
  compile unchanged; an `Ipv4Cidr` value converts with `.into()`. `CidrError::HostBitsSet`
  holds an `IpAddr`, and `CidrError` has two new cases for IPv6 text.
- Not yet in the `quantunnel` command or the configuration file: the Linux tunnel still
  carries IPv4 and blocks IPv6. That is the next step.

## 0.20.0

### Changed

- The tunnel now carries packets of at most 1380 bytes by default, where it carried 1440.
  1440 fills a 1500-byte path exactly and so fails on every smaller one: PPPoE lines, mobile
  networks, a server reached over IPv6. There, pages started to load and hung. Nothing has to
  be changed on either end: each end has its own size, and an end that is updated works with
  one that is not.
- For programs that use the library: `InterfaceConfig` has a new field, `mtu`, and
  `runtime::TUN_MTU` is gone. `config::DEFAULT_MTU`, `MIN_MTU` and `MAX_MTU` take its place.

### Added

- `mtu` in `[interface]` sets the size, from 576 to 1440. The guide says when to lower it and
  how to measure what a path carries.
- The end-to-end test checks the size of the real interface, and that a packet of exactly that
  size crosses the tunnel unfragmented.

## 0.19.0

### Added

- `quantunnel server open-firewall <network>` opens the machine's own firewall for a server:
  `ufw`, `firewalld`, or saved `iptables` rules as on Oracle Cloud's Ubuntu images. It runs the
  commands `server setup` used to only print: the server's UDP port in, and traffic passing
  between the tunnel and other networks, saved so that they outlast a restart. It asks the
  firewall first and runs only what is missing, says what it ran, and asks again afterwards.
- `quantunnel server setup --open-firewall` does the same while setting the server up. Without
  the option nothing in a firewall is changed, as before, and the commands are printed.
- `quantunnel server doctor` names that command wherever it finds a firewall in the way.
- `HostFirewall::steps` in the library: the same commands as programs and arguments, for
  only the part that is closed, for programs that run them their own way.
- Every change is now tested against real firewalls: saved `iptables` rules, `ufw` and
  `firewalld`, each asked afterwards with its own tool. This also covers the doctor's
  questions to `firewalld` and `iptables`, which were not tested against the real things.

### Changed

- `get.sh` no longer waits minutes for a download address that does not answer: a connection
  is given 20 seconds, and then tried again.

## 0.18.0

### Added

- Installing in one line. Each release now has a script, `get.sh`, that finds out what the
  system is, downloads the file for it, checks it against its published checksum, and
  installs it:

  ```bash
  curl -fsSL https://github.com/kunal171/quantunnel/releases/latest/download/get.sh | sudo sh
  ```

  Ubuntu from 22.04 and Debian from 12 get the `.deb`; Fedora, RHEL and its relatives, Oracle
  Linux and Amazon Linux get the `.rpm`; everything else, older Ubuntu and Debian included,
  gets the statically linked command with its installer. `--command-only` leaves the desktop
  application out on any system, `--version` installs a named release, and `--from` takes the
  files from a directory instead of the network. A file that does not match its checksum is
  refused before anything is installed.
- The installer in the release archives works on systems with BusyBox in place of the usual
  user tools, such as Alpine.
- Every change is now tested by running the script on Ubuntu 22.04 and 20.04, Debian 12,
  Oracle Linux 9 and Alpine, and each release is tested with the files it publishes.

## 0.17.0

### Added

- The command as a statically linked program, for both processor families:
  `quantunnel-<version>-<arch>-unknown-linux-musl.tar.gz`, with the installer and the
  services. It needs nothing of the system it runs on, so it runs where the other builds do
  not: RHEL 8 and 9, Rocky, AlmaLinux, Oracle Linux, Amazon Linux, and older or more
  unusual distributions. This is the build for servers.
- An RPM package, `quantunnel-<version>-1.<arch>.rpm`, with that command and the services. It
  installs on Fedora, RHEL and its relatives from 8 on, Oracle Linux and Amazon Linux. It does not contain the desktop application.
- Every change is now tested with real tunnels inside AlmaLinux 8 and Oracle Linux 9, against
  their own `nftables` and `iproute`, and the RPM is installed on both, on Fedora and on Amazon Linux.

### Changed

- Nothing in the `.deb` or the `-gnu` archive: they still contain the desktop application and
  still need the C library of Ubuntu 22.04 or Debian 12.

## 0.16.0

### Added

- `quantunnel server doctor [<network>]` looks at a server and says what is wrong and what to
  run: whether the service runs and starts at boot, whether anything has reached the server,
  where devices are told to find it, what this machine's firewall (`ufw`, `firewalld`, saved
  `iptables` rules) says about the port and about passing traffic on, and whether forwarding
  and translation are in place. It exits with `1` when something has to be put right, changes
  nothing, and asks nobody outside the machine.
- A server counts the datagrams that reach its port, from anyone. `quantunnel status` shows the
  count as `arrived`, and the status socket's JSON has it as `server.datagrams_received`. Zero
  on a server that devices have tried to reach means a firewall drops them on the way.
- `server setup` ends by naming the doctor command for the new server.
- **SDK:** `quantunnel::doctor` (`examine`, `ServerFacts`, `Finding`, `Level`) and
  `ServerTunnel::datagrams_received`.

### Changed

- **SDK:** `ServerReport` has a new field, `datagrams_received`. Code that builds one by hand
  has to set it; reports read from older servers have it as zero.

## 0.15.0

### Added

- A server can be given by host name: `endpoint = "vpn.example.com:51820"` in a client's
  `[peer]` and a server's `[server]`, `quantunnel server setup --endpoint vpn.example.com`,
  and `quantunnel invite --endpoint vpn.example.com:51820`. Invites carry the name to the
  device. This is for a server whose address changes, such as one at home behind a dynamic DNS
  name.
- The name is looked up each time a tunnel starts, before anything on the system is changed. A
  name that cannot be found is reported by name and leaves nothing behind. A running tunnel
  keeps the address it found; if the server has moved, disconnect and connect again.
- The daemon remembers the address each name last stood for, so a tunnel it starts again
  behind a held kill switch, where no lookup can get out, still finds its server.

### Changed

- **SDK:** `RemoteServer::endpoint`, `ServerConfig::endpoint`, `Invite::endpoint`,
  `InviteOptions::endpoint`, `ServerSetup::endpoint` and `NetworkInfo::endpoint` are a
  `net::server_address::ServerAddress` where they were a `SocketAddr`. `SocketAddr` converts
  with `.into()`. The daemon's JSON is unchanged for addresses.
- An invite that names its server cannot be read by versions before this one. Invites with an
  address are unchanged.

## 0.14.0

### Added

- An icon in the desktop's panel. Its colour shows whether the computer is connected,
  connecting, not connected, or in need of attention, and its menu connects and disconnects
  each network and opens the window. It starts at login and when the window is opened;
  `quantunnel-app --tray` starts it by hand. It works where the panel takes
  `StatusNotifierItem` icons: KDE Plasma, Xfce, Cinnamon, MATE, LXQt, Budgie, and GNOME with
  the AppIndicator extension, which Ubuntu has switched on.
- The installer and the package add `/etc/xdg/autostart/quantunnel-tray.desktop`, which is
  what starts the icon. In the package it is a configuration file, so a change to it survives
  an upgrade.

### Changed

- Starting the application while its window is open brings that window to the front instead
  of opening a second one.

## 0.13.0

### Added

- Packages for 64-bit Arm: `quantunnel_<version>_arm64.deb` and
  `quantunnel-<version>-aarch64-unknown-linux-gnu.tar.gz`, beside the x86-64 ones. They run on
  Ampere and Graviton servers and on a Raspberry Pi with a 64-bit system.

### Changed

- The packages are built on Ubuntu 22.04 instead of the newest release, so they install on
  Ubuntu 22.04 and Debian 12 and everything newer. Before, they needed Ubuntu 24.04 or
  Debian 13.
- The whole test suite, including the end-to-end, `systemd`, installer and package checks,
  runs on Ubuntu 22.04 for both processor families on every change.

## 0.12.0

### Added

- `quantunnel server setup [<network>] --endpoint <address>` creates a server in one command:
  its keys, its configuration in `/etc/quantunnel`, and the service `quantunnel@<network>`,
  enabled and started. It prints the commands that open `ufw`, `firewalld`, or saved
  `iptables` rules when it finds one of them.
- A `[server]` section in a server's configuration, with two optional keys:
  - `endpoint`, where devices reach the server. Invites carry it, so `--endpoint` is no longer
    needed on every `quantunnel invite`.
  - `nat = true`, which has the server pass its devices' traffic on to the internet: it turns
    on IPv4 forwarding and installs an address translation while it runs, and removes both
    when it stops.
- `quantunnel invite` and `quantunnel revoke` take a network's name in place of the path to
  its file in `/etc/quantunnel`, and reload the server themselves when it runs as a service.
- `quantunnel check` shows a server's endpoint and whether it passes traffic on.
- The `setup` module: `create_server`, `ServerSetup`, `reachable_address`, `is_public`,
  `HostFirewall`. `firewall::Nat` and `InstalledNat`.

### Changed

- `ServerConfig` has two new fields, `endpoint` and `nat`. Code that builds one by hand needs
  them.
- `quantunnel invite` now ends by pointing at the application and `quantunnel net join`.
- A status socket's directory is created if it is missing.

## 0.11.0

### Added

- The daemon starts again a tunnel that ends by itself, after one second, then two, four, and
  so on up to a minute between attempts, until it works or someone disconnects. The network
  shows as `reconnecting` with the reason meanwhile, in `quantunnel net list`, in
  `quantunnel net status`, and in the application.
- `Manager::attention` and `Manager::tend` for programs that drive a manager themselves,
  `Manager::retrying`, `Manager::with_retry_pauses`, and `Manager::with_release` with the
  `Release` type.

### Changed

- A network being reconnected is still the one in use: connecting another, or leaving it, is
  refused until it is disconnected. `connect` on it makes the next attempt at once.
- A network whose tunnel ended by itself is `reconnecting`, not `failed`. `failed` now means
  only that a connection someone asked for could not start. A restored connection that cannot
  start is tried again too, instead of waiting for the next start of the daemon.
- `disconnect` removes the kill switch that a failed tunnel left in place, and so does a
  connection that was asked for and could not start. Before, the device stayed closed until
  `quantunnel kill-switch off`.

### Fixed

- A tunnel whose interface was deleted went on running and reported itself connected while
  carrying nothing. It now ends with "the interface … was removed"; under the daemon and
  under `quantunnel@.service` it is then started again.

## 0.10.0

### Added

- A Debian package, `quantunnel_<version>_amd64.deb`, in every release: the command, the
  application, and the daemon, installed under `/usr`, with the daemon started.
- The daemon remembers the network that is connected and connects it again when it starts,
  so a connection comes back after a reboot. `disconnect` forgets it; `--no-restore` turns
  this off, and `--state` says where it is remembered.
- The application offers **Allow me to use Quantunnel…** to a person who is not in the
  `quantunnel` group yet. It asks the desktop for an administrator's password and adds them.
- `Manager::remembering` and `Manager::restore`; `ControlSocket::bind_checked` for a rule of
  your own about who is admitted; `daemon::is_member`; `Response::Forbidden`.

### Changed

- With `--group`, the daemon no longer relies on the socket file's group. Anyone can connect,
  and the daemon admits root, its own user, and the group's members by the user ID the kernel
  reports, read from `/etc/passwd` and `/etc/group` for each connection. **Being added to the
  group takes effect at once; logging out and in is no longer needed.** Being removed does
  too.
- A user who is not admitted gets `{"result":"forbidden",…}` instead of a refused connection.
- The daemon's unit has a state directory, `/var/lib/quantunnel`, and no longer needs
  `CAP_CHOWN`. Install it again.

### Security

- A process that runs with the `quantunnel` group but as a user who is not a member is no
  longer admitted: the user decides, not the process's groups.
- Users and groups that exist only in a directory service are not found. Such a user is
  refused, never admitted by mistake.

## 0.9.0

### Added

- `quantunnel-app`, a desktop application for Linux: it lists the networks this device has
  joined, connects and disconnects them, joins a network from an invite file that is chosen,
  dropped on the window, or pasted, and removes one. It talks to the daemon and needs no
  privileges. It is a separate crate in `app/`, so the library and the command do not build a
  window toolkit.
- `install.sh` in the release archive installs the command, the application, and the daemon,
  starts the daemon, and adds the person who ran it to the `quantunnel` group.
  `install.sh --uninstall` removes them and keeps `/etc/quantunnel`.
- A desktop entry and an icon for the application.

### Changed

- The release archive now contains `quantunnel-app`, `install.sh`, and `desktop/`.
- The repository is a Cargo workspace. `cargo build` still builds only the library and the
  command; `cargo build --workspace` builds the application too.

## 0.8.0

### Added

- `quantunnel daemon` runs a service that connects this device to its networks when asked on
  a Unix socket, so that connecting needs no privileges. It runs one network at a time and
  removes routes, DNS settings, and the kill switch when it disconnects or stops.
- `quantunnel net list|status|connect|disconnect|join|leave` asks the daemon. `list` and
  `status` print JSON with `--json`.
- `packaging/systemd/quantunnel-daemon.service`, and `packaging/sysusers.d/quantunnel.conf`
  for the `quantunnel` group whose members may use the daemon.
- The `daemon` module: `Request` and `Response` (one line of JSON each way), `Manager`,
  `ControlSocket`, `daemon::request` as the client, and `daemon::run`.
  `examples/daemon_control.rs` shows both sides.
- `runtime::run_embedded` runs a tunnel that reports nothing to the service manager, for a
  program that starts and stops tunnels while it keeps running.
- `invite::leave` removes what `invite::accept` wrote, and `JoinedFiles::new` says where
  those files are.

### Security

- Everyone who may use the daemon's socket can join a network of their choosing and route the
  device's traffic through it. The socket is its owner's alone unless `--group` is given.

## 0.7.0

### Added

- `quantunnel invite <config> <name>` adds a device to a server: it chooses a free address,
  creates the device's identity, adds the peer to the configuration file without disturbing
  the rest of it, and writes one invite file.
- `quantunnel join <invite>` turns that file into the device's configuration and keys. It
  never overwrites a file.
- `quantunnel revoke <config> <name>` removes a device from a server's configuration.
- The `invite` module makes all three available to programs: `invite::create`,
  `invite::accept`, `invite::revoke`, `Invite`, `InviteOptions`, and `next_free_address`.
- `runtime::key_files::write_public_identity` writes a public key on its own.

### Changed

- A server configuration with no `[[peer]]` is now valid, so a server can be started before
  its first device is invited.

### Security

- An invite file contains the device's private key. It is created readable by its owner only;
  send it over a trusted channel and delete it after use.

## 0.6.0

### Added

- A running server applies changes to its peers on `SIGHUP`, which is what `systemctl reload`
  now sends: new peers are added, missing ones are removed and cut off at once, and everyone
  else stays connected. A configuration that is not valid changes nothing.
- `runtime::run_with_reloads` takes a channel of `Config` values, for programs that manage
  peers from their own source of truth, and `runtime::shutdown::reload_requested` makes one
  from `SIGHUP` and a file.
- `QueryHandle::change` runs a closure with exclusive access to a tunnel inside its event loop,
  so `add_peer` and `remove_peer` can be called on a server that `serve_with_queries` is
  running. `examples/live_peers.rs` shows it.

### Changed

- `SIGHUP` no longer ends `quantunnel up`. A client logs that it ignores it.
- The unit file has `ExecReload=`. Install it again to use `systemctl reload`.

## 0.5.0

### Added

- Licence: MIT or Apache-2.0, at your option.
- `scripts/systemd-check.sh` runs the shipped unit under a real `systemd`; CI runs it on every
  push.

- `quantunnel status` shows, for every peer, what has been carried since the tunnel started:
  packets and bytes each way, rejected frames, rekeys, and how long ago the last handshake and
  the last authenticated frame happened. The JSON report has the same under `traffic`.
- `tunnel::Traffic`, read with `ClientTunnel::traffic()` and in `PeerStatus::traffic`, for
  programs that embed the tunnel.

### Changed

- `tunnel::PeerStatus` has a new field, `traffic`.
- `runtime::status::PeerReport` has a new field, `traffic`; a report written by an older version
  still parses, with zero counts.
- The status socket is created with mode `0600` whatever the umask is.

### Fixed

- **Kill switch under systemd:** the unit had the default 90-second start timeout. A client
  whose server was unreachable was stopped with `SIGTERM` when it expired, which removed the
  kill switch until the restart five seconds later. The unit now sets
  `TimeoutStartSec=infinity`. If you installed the unit from 0.3.0 or 0.4.0, install it again.
- A status reader that connected and never read could keep every later reader waiting. A
  reader now has two seconds to take its report.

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
