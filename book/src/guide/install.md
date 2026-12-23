# Install

## In one line

```bash
curl -fsSL https://github.com/kunal171/quantunnel/releases/latest/download/get.sh | sudo sh
```

The script finds out what the system is, downloads the file for it from the latest release,
checks it against the checksum published beside it, and installs it. Which file that is, is
the table [below](#which-file): the `.deb` on Ubuntu from 22.04 and Debian from 12, the `.rpm`
on Fedora, RHEL and its relatives (and the application's `.rpm` beside it where there is a
desktop and a C library new enough), and the statically linked command with
[its installer](#the-installer) everywhere else, older Ubuntu and Debian included. It needs
`curl` or `wget`, and ends by naming the next command.

On a server, where the desktop application is of no use, ask for the command alone. This
works on every system:

```bash
curl -fsSL https://github.com/kunal171/quantunnel/releases/latest/download/get.sh | sudo sh -s -- --command-only
```

| Option | What it does |
|---|---|
| `--command-only` | Installs the statically linked command and the services, whatever the system. |
| `--version X.Y.Z` | Installs that release. Each release's script installs the release it came with. |
| `--from DIRECTORY` | Takes the release's files from a directory instead of downloading them, for a machine without a connection. |

To read the script before running it, download it first:

```bash
curl -fsSLO https://github.com/kunal171/quantunnel/releases/latest/download/get.sh
less get.sh
sudo sh get.sh
```

The checksum guards against a file damaged on the way. It comes from the same place as the
file, so it does not guard against a release that was itself tampered with. The script and the
files are fetched over HTTPS only.

Running it again installs the same release again, or a newer one over an older one; your
networks in `/etc/quantunnel` are left alone. To remove Quantunnel, use what installed it:
`sudo apt remove quantunnel`, `sudo dnf remove quantunnel`, or the archive's
`sudo ./install.sh --uninstall`.

The rest of this page is the same thing by hand.

## Verify a release before installing

For releases with GitHub build attestations, download the file you plan to use
and check its provenance before running it or installing it as root. Use a
[GitHub CLI with attestation support](https://cli.github.com/manual/gh_attestation_verify).
Set `tag` to the exact release tag you intend to install. Version 0.30.0
and earlier only provide checksums.

```bash
tag="$(gh release view --repo kunal171/quantunnel --json tagName --jq .tagName)"
file="get.sh"
gh release download "$tag" --repo kunal171/quantunnel --pattern "$file" &&
  gh attestation verify "$file" --repo kunal171/quantunnel \
    --signer-workflow kunal171/quantunnel/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag"
```

Run this in an empty directory. To verify a package or archive, set `file` to
its exact release filename. Each check applies only to that file. The installer
checks subsequent downloads with SHA-256. For provenance verification of the
package itself, verify the package separately and install the verified local
copy using the instructions below. If verification fails, stop before installing.

## Which file

Each [release](https://github.com/kunal171/quantunnel/releases) has these, for 64-bit Intel
and AMD processors (`x86_64`, `amd64`) and for 64-bit Arm ones (`aarch64`, `arm64`), each with
its SHA-256 checksum:

| Your system | Take | It contains |
|---|---|---|
| Ubuntu 22.04 or later, Debian 12 or later, and relatives | [`quantunnel_<version>_<arch>.deb`](#the-debian-package) | The command, the services, the desktop application |
| Fedora, RHEL, Rocky, AlmaLinux, Oracle Linux (8 or later), Amazon Linux | [`quantunnel-<version>-1.<arch>.rpm`](#the-rpm-package) | The command and the services |
| The same with a desktop: a current Fedora, RHEL 10 and its relatives | also [`quantunnel-app-<version>-1.<arch>.rpm`](#the-desktop-application-on-rpm-systems) | The desktop application |
| Any other Linux, or any server | [`quantunnel-<version>-<arch>-unknown-linux-musl.tar.gz`](#any-linux-the-static-command) | The command and the services, with an installer |
| Another desktop distribution with a current C library | [`quantunnel-<version>-<arch>-unknown-linux-gnu.tar.gz`](#the-installer) | Everything, with an installer |

`uname -m` says which processor you have.

## Requirements

- Linux on a 64-bit Intel or AMD processor (x86-64) or a 64-bit Arm one (aarch64)
- For the desktop application, and for the `.deb`, the `quantunnel-app` `.rpm` and the `-gnu`
  archive that contain it: the C library of Ubuntu 22.04 or Debian 12, or a newer one
  (glibc 2.35). The `quantunnel` `.rpm` and the `-musl` archive have no such requirement.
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

## The RPM package

For Fedora, RHEL and its relatives from version 8 on (Rocky, AlmaLinux, Oracle Linux), Amazon
Linux:

```bash
sudo dnf install ./quantunnel-*-1."$(uname -m)".rpm
```

It contains the `quantunnel` command, linked statically, and the services: everything a server
needs, and everything a device needs to connect from the command line. The desktop application
is a [package of its own](#the-desktop-application-on-rpm-systems). The daemon is enabled and started, and whoever ran `sudo` is put in the
`quantunnel` group, as with the other packages.

`sudo dnf remove quantunnel` removes the programs and keeps your networks in `/etc/quantunnel`.

These systems run `firewalld`. [`quantunnel server setup`](server.md) prints the commands that
open it, and [`quantunnel server doctor`](server.md#when-a-device-cannot-connect) says whether
it is in the way.

### The desktop application on RPM systems

The window and the icon in the panel are in a second package, `quantunnel-app`, which needs the
first at the same version. Install the two together:

```bash
sudo dnf install ./quantunnel-*-1."$(uname -m)".rpm
```

with both files in the directory. The application is linked against the system's C library,
so its package asks for glibc 2.35 or newer: a current Fedora, and RHEL 10 and its relatives.
On an older system, RHEL 9 and its relatives among them, `dnf` refuses it and says why, and
the command's package installs as before.

`sudo dnf remove quantunnel-app` removes the application and leaves the command;
`sudo dnf remove quantunnel` removes both. The file that starts the icon at login,
`/etc/xdg/autostart/quantunnel-tray.desktop`, is kept as you edited it through upgrades.

## Any Linux: the static command

The `-musl` archive holds the same command as the `.rpm`: it is linked statically, so it does
not depend on the system's C library and runs on distributions older or more unusual than the
packages support. It is the one to take for a server.

```bash
tar xzf quantunnel-*-"$(uname -m)"-unknown-linux-musl.tar.gz
cd quantunnel-*-musl/
sudo ./install.sh
```

The installer is [the one described below](#the-installer), without the desktop application.
To install only the command:

```bash
sudo install -m 0755 quantunnel /usr/local/bin/
```

The statically linked command looks host names up by itself, in `/etc/hosts` and then with the
resolvers in `/etc/resolv.conf`. It does not use the system's other name sources, such as
mDNS (`.local` names).

## The installer

For any other distribution with `systemd` and a current C library. Each release also has an
archive with the desktop application in it:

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

On a server you do not need the daemon or the application. Take
[the static command](#any-linux-the-static-command) there.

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
