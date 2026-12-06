#!/usr/bin/env bash
# Builds a Debian package from a release directory.
#
#   scripts/build-deb.sh <release-directory> <output-directory>
#
# The release directory is what scripts/package.sh assembles. The package
# installs to /usr, where the installer script uses /usr/local, so the two
# never overwrite each other; use one or the other.

set -Eeuo pipefail

RELEASE="$(realpath "$1")"
OUTPUT="$(realpath -m "$2")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

for file in quantunnel quantunnel-app desktop/quantunnel.desktop desktop/quantunnel-tray.desktop \
    systemd/quantunnel-daemon.service; do
    [ -f "$RELEASE/$file" ] || { echo "$RELEASE/$file is missing" >&2; exit 1; }
done

VERSION="$("$RELEASE/quantunnel" --version | cut -d' ' -f2)"
ARCH="$(dpkg --print-architecture)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
chmod 0755 "$STAGE"

install -D -m 0755 "$RELEASE/quantunnel" "$STAGE/usr/bin/quantunnel"
install -D -m 0755 "$RELEASE/quantunnel-app" "$STAGE/usr/bin/quantunnel-app"
install -D -m 0644 "$RELEASE/sysusers.d/quantunnel.conf" "$STAGE/usr/lib/sysusers.d/quantunnel.conf"
install -D -m 0644 "$RELEASE/desktop/quantunnel.desktop" \
    "$STAGE/usr/share/applications/quantunnel.desktop"
install -D -m 0644 "$RELEASE/desktop/quantunnel.svg" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps/quantunnel.svg"
# The icon in the panel, started for everyone who logs in to a desktop.
install -D -m 0644 "$RELEASE/desktop/quantunnel-tray.desktop" \
    "$STAGE/etc/xdg/autostart/quantunnel-tray.desktop"

# The units name the program by its full path, which is /usr/bin here.
for unit in quantunnel-daemon.service quantunnel@.service; do
    install -D -m 0644 "$RELEASE/systemd/$unit" "$STAGE/usr/lib/systemd/system/$unit"
    sed -i 's|/usr/local/bin/quantunnel|/usr/bin/quantunnel|g' "$STAGE/usr/lib/systemd/system/$unit"
    ! grep -q '/usr/local/bin' "$STAGE/usr/lib/systemd/system/$unit" ||
        { echo "$unit still names /usr/local/bin" >&2; exit 1; }
done

DOC="$STAGE/usr/share/doc/quantunnel"
install -D -m 0644 "$RELEASE/README.md" "$DOC/README.md"
gzip -9 -n -c "$RELEASE/CHANGELOG.md" >"$DOC/changelog.gz"
chmod 0644 "$DOC/changelog.gz"
install -d -m 0755 "$DOC/examples"
install -m 0644 "$RELEASE"/examples/*.toml "$DOC/examples/"
cat >"$DOC/copyright" <<COPYRIGHT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: quantunnel
Source: https://github.com/kunal171/quantunnel

Files: *
Copyright: The Quantunnel contributors
License: MIT or Apache-2.0
 Licensed under either of the MIT licence or the Apache License, Version
 2.0, at your option. The full texts are in the source repository as
 LICENSE-MIT and LICENSE-APACHE. On Debian systems the Apache License,
 Version 2.0 is also in /usr/share/common-licenses/Apache-2.0.
COPYRIGHT
chmod 0644 "$DOC/copyright"

# The oldest C library the programs can run on is the newest symbol version
# they ask for.
depends="iproute2"
if command -v objdump >/dev/null 2>&1; then
    glibc="$(objdump -T "$RELEASE/quantunnel" "$RELEASE/quantunnel-app" |
        grep -o 'GLIBC_[0-9][0-9.]*' | cut -d_ -f2 | sort -V | tail -n 1)"
    depends="libc6 (>= ${glibc}), ${depends}"
else
    depends="libc6, ${depends}"
fi

mkdir -p "$STAGE/DEBIAN"
cat >"$STAGE/DEBIAN/control" <<CONTROL
Package: quantunnel
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: kunal171 <kunal171@users.noreply.github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)
Depends: ${depends}
Recommends: nftables, systemd, pkexec | policykit-1
Homepage: https://kunal171.github.io/quantunnel/
Description: post-quantum VPN with a desktop application
 Quantunnel connects this computer to private networks over a tunnel whose
 key agreement combines X25519 with ML-KEM-768, so traffic recorded today
 stays private against a future quantum computer.
 .
 This package contains the quantunnel command, the Quantunnel desktop
 application, and the background service that makes the connections, so
 that connecting needs no administrator's password.
CONTROL

# Someone who edits the file to switch the icon off keeps that through an
# upgrade.
echo /etc/xdg/autostart/quantunnel-tray.desktop >"$STAGE/DEBIAN/conffiles"
chmod 0644 "$STAGE/DEBIAN/conffiles"

for script in postinst prerm postrm; do
    install -m 0755 "$ROOT/packaging/deb/$script" "$STAGE/DEBIAN/$script"
done

mkdir -p "$OUTPUT"
PACKAGE="$OUTPUT/quantunnel_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$PACKAGE" >/dev/null
echo "$PACKAGE"
