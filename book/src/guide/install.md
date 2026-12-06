# Install

## Requirements

- Linux on a 64-bit Intel or AMD processor (x86-64) or a 64-bit Arm one (aarch64), with the
  C library of Ubuntu 22.04 or Debian 12, or a newer one
- `iproute2` (the `ip` command)
- `systemd-resolved`, only for the `dns` option
- `nftables` (the `nft` command), only for the kill switch and the IPv6 block, and for a
  server that passes its devices' traffic on
- For the desktop application: a desktop with OpenGL, which every current one has

## The Debian package

For Ubuntu 22.04 or later, Debian 12 or later, and distributions built on them. Each
[release](https://github.com/kunal171/quantunnel/releases) has a `.deb` for each processor
family, and its SHA-256 checksum:

| Processor | File | `uname -m` says |
|---|---|---|
| Intel or AMD, 64-bit | `quantunnel_<version>_amd64.deb` | `x86_64` |
| Arm, 64-bit: Ampere and Graviton servers, Raspberry Pi 3 and later with a 64-bit system | `quantunnel_<version>_arm64.deb` | `aarch64` |

```bash
sudo apt install ./quantunnel_*_"$(dpkg --print-architecture)".deb
```

`apt` refuses the file for the other processor, and refuses either on a system whose C library
is too old, instead of installing something that cannot run.

It installs the same things as the installer below, under `/usr`. `sudo apt remove quantunnel`
removes the programs and keeps your networks; `sudo apt purge quantunnel` also deletes
`/etc/quantunnel` and with it this computer's keys.

## The installer

For any other distribution with `systemd`. Each release also has an archive:

```bash
tar xzf quantunnel-*-"$(uname -m)"-unknown-linux-gnu.tar.gz
cd quantunnel-*/
sudo ./install.sh
```

This installs:

| What | Where |
|---|---|
| `quantunnel`, the command | `/usr/local/bin` |
| `quantunnel-app`, [the desktop application](app.md) | `/usr/local/bin`, with an entry in your applications menu and one in `/etc/xdg/autostart` that shows its icon in the panel at login |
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
