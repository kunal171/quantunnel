# Install

## Requirements

- Linux on x86-64
- `iproute2` (the `ip` command)
- `systemd-resolved`, only for the `dns` option
- `nftables` (the `nft` command), only for the kill switch and the IPv6 block
- For the desktop application: a desktop with OpenGL, which every current one has

## The Debian package

For Ubuntu 24.04 or later, Debian 13 or later, and distributions built on them. Each
[release](https://github.com/kunal171/quantunnel/releases) has a `.deb` and its SHA-256
checksum.

```bash
sudo apt install ./quantunnel_*_amd64.deb
```

It installs the same things as the installer below, under `/usr`. `sudo apt remove quantunnel`
removes the programs and keeps your networks; `sudo apt purge quantunnel` also deletes
`/etc/quantunnel` and with it this computer's keys.

## The installer

For any other distribution with `systemd`. Each release also has an archive:

```bash
tar xzf quantunnel-*-x86_64-unknown-linux-gnu.tar.gz
cd quantunnel-*/
sudo ./install.sh
```

This installs:

| What | Where |
|---|---|
| `quantunnel`, the command | `/usr/local/bin` |
| `quantunnel-app`, [the desktop application](app.md) | `/usr/local/bin`, with an entry in your applications menu |
| [The daemon](daemon.md), enabled and started | `quantunnel-daemon.service` |
| The unit for [tunnels that start at boot](systemd.md) | `quantunnel@.service` |
| The `quantunnel` group, with you in it | Takes effect at once |

Running it again upgrades in place. `sudo ./install.sh --uninstall` removes all of it and
leaves your networks in `/etc/quantunnel` alone.

Use the package or the installer, not both: one installs to `/usr` and the other to
`/usr/local`.

On a server you do not need the daemon or the application; installing only the command is
enough:

```bash
sudo install -m 0755 quantunnel-*/quantunnel /usr/local/bin/
```

## From source

You need a stable Rust toolchain.

```bash
git clone https://github.com/kunal171/quantunnel
cd quantunnel
cargo build --release --workspace
scripts/package.sh target/release /tmp/quantunnel-release
sudo /tmp/quantunnel-release/install.sh
```

`cargo build --release` on its own builds only the command and the library, without the
window toolkit.

## As a dependency

See the [SDK overview](../sdk/overview.md).
