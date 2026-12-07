# Status and roadmap

| Area | State |
|---|---|
| Protocol v2: hybrid post-quantum handshake, rekeying, keepalives | Done |
| Linux client: TUN, full-tunnel routes, DNS policy | Done |
| Configuration file and the `quantunnel` command | Done |
| Multi-peer server with roaming, cookies, and rate limiting | Done |
| Kill switch and IPv6 leak blocking | Done |
| Automated end-to-end test with real interfaces | Done |
| systemd service with readiness notification and watchdog | Done |
| Status socket and `quantunnel status`, with traffic statistics | Done |
| Adding and removing peers while the server runs | Done |
| Invites: one command to add a device, one to join | Done |
| A daemon with a local control API, so applications need no privileges | Done |
| A desktop application for Linux, and an installer | Done |
| A Debian package, and connections that come back after a reboot | Done |
| A tunnel that stops is started again, with its kill switch held in between | Done |
| A server set up in one command, passing traffic on by itself | Done |
| Packages for x86-64 and Arm, from Ubuntu 22.04 and Debian 12 on | Done |
| A statically linked command and an `.rpm`, for servers on any Linux | Done |
| An icon in the panel that shows the state and connects from its menu | Done |
| A server found by host name, for one whose address changes | Done |
| `server doctor`: why a device cannot connect, and what to run | Done |
| Installing in one line, on any Linux | Done |
| `server open-firewall`: ufw, firewalld and saved iptables rules opened on request | Done |
| A packet size that fits smaller paths, and can be set | Done |
| IPv6 inside the tunnel: the protocol core | Done |
| IPv6 inside the tunnel: the Linux tunnel, between the hosts of its network | Done |
| IPv6 to the internet: through a full tunnel, with the server passing it on | Done |
| IPv6 addresses from `server setup` and invites, and the doctor's view of IPv6 | Done |
| The desktop application as an `.rpm`, for Fedora and RHEL 10 desktops | Done |
| A running server that sees changes to its devices by itself, with no reload | Done |
| A server's devices listed, added and removed through the daemon, without root | Done |
| Devices added and removed by clicking, in the desktop application | Done |
| A device for a limited time, which the server cuts off by itself | Done |
| Several networks connected at once | Done |
| A test between real machines | Next |
| Other platforms | Later |

How it is built, and the reasoning behind it, is in
[architecture.md](https://github.com/kunal171/quantunnel/blob/master/docs/architecture.md).

Changes between releases are listed in the
[changelog](https://github.com/kunal171/quantunnel/blob/master/CHANGELOG.md).
