# Install

## Verify a release before installing

Start in a new private directory with an authenticated
[GitHub CLI that supports attestation verification](https://cli.github.com/manual/gh_attestation_verify).
Choose the exact tag from the [releases](https://github.com/kunal171/quantunnel/releases).
Verify downloads as your normal user before granting root privileges. Stop if any check
fails. A checksum downloaded alongside a package can be replaced along with the package.

### Verify a package directly

For v0.31.0, verify each package or archive directly. Its installer only checked sidecar
checksums. Versions through v0.30.0 have no build attestations. This example downloads
the v0.31.0 Debian package. For another system use the exact [filename below](#which-file).
For two RPMs run the checks for each file before installing either.

```bash
tag=v0.31.0
file="quantunnel_0.31.0_$(dpkg --print-architecture).deb"
gh release download "$tag" --repo kunal171/quantunnel --pattern "$file" &&
  gh attestation verify "$file" --repo kunal171/quantunnel \
    --signer-workflow kunal171/quantunnel/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" &&
  sudo apt install "./$file"
```

### Verify the automatic installer

For releases containing the new installer, set `tag` to the exact published tag you
intend to use. This command stops before installation if the script lacks embedded
package digests. Never pipe a downloaded script into a privileged shell.

```bash
gh release download "${tag:?Set tag to the exact release tag first}" \
    --repo kunal171/quantunnel --pattern get.sh &&
  gh attestation verify get.sh --repo kunal171/quantunnel \
    --signer-workflow kunal171/quantunnel/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" &&
  grep -q '^pinned_digest()' get.sh &&
  sudo sh ./get.sh
```

The attestation covers the installer's version and embedded SHA-256 digests. The
installer checks the exact filename and digest of each selected package before
installing anything. This also works offline. Transfer the verified script and
the packages over a trusted channel and protect them from changes after verification.
These checks depend on trusting the release workflow and the local verifier.

| Option | What it does |
|---|---|
| `--command-only` | Installs the static command and services without the desktop. |
| `--from DIRECTORY` | Checks local packages against the verified script for that same release. |
| `--version X.Y.Z` | For a different version, requires online GitHub CLI attestation verification of each package as the installing user. Prefer verifying the matching script as your normal user. |

The script chooses the package for your system and uses curl or wget for downloads.
To remove Quantunnel use `sudo apt remove quantunnel`, `sudo dnf remove quantunnel`,
or the archive's `sudo ./install.sh --uninstall`.

## Grant daemon access

The installers in this revision create the `quantunnel` group and leave account membership
to the administrator. Earlier releases through v0.31.0 could enroll the installing user.
Check existing membership with `getent group quantunnel`.

Only grant access to trusted users. Members can change routing for the entire computer.
Choose **Allow me to use Quantunnel…** in the desktop app or run the following command
with the intended account name in place of `alice`.

```bash
sudo usermod -aG quantunnel alice
```

Upgrades restart active `quantunnel@…` tunnels, which can briefly interrupt traffic.
Removing the package stops those tunnels and disables their automatic startup.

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
is a [package of its own](#the-desktop-application-on-rpm-systems). The daemon is enabled and started.
[Grant daemon access](#grant-daemon-access) separately.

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
| The `quantunnel` group | [Grant daemon access](#grant-daemon-access) explicitly |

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
