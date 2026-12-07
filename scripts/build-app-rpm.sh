#!/usr/bin/env bash
# Builds the RPM package of the desktop application from a release directory.
#
#   scripts/build-app-rpm.sh <release-directory> <output-directory>
#
# The release directory is what scripts/package.sh assembles from the
# ordinary build, the one the Debian package is made from. The application
# draws a window, so unlike the command it is linked against the system's C
# library: the package runs where that library is at least as new as the
# one it was built against, which it says in its requirements, so that an
# older system refuses it instead of installing a program that cannot start.
#
# The package holds the application only. The command and the services are
# the `quantunnel` package (scripts/build-rpm.sh), which this one requires
# at the same version.
#
# Needs: rpmbuild (the `rpm` package on Debian and Ubuntu, `rpm-build` on
# RPM distributions), objdump.

set -Eeuo pipefail

RELEASE="$(realpath "$1")"
OUTPUT="$(realpath -m "$2")"

for file in quantunnel quantunnel-app desktop/quantunnel.desktop desktop/quantunnel-tray.desktop \
    desktop/quantunnel.svg LICENSE-MIT LICENSE-APACHE; do
    [ -f "$RELEASE/$file" ] || { echo "$RELEASE/$file is missing" >&2; exit 1; }
done

VERSION="$("$RELEASE/quantunnel-app" --version | cut -d' ' -f2)"
[ "$VERSION" = "$("$RELEASE/quantunnel" --version | cut -d' ' -f2)" ] ||
    { echo "the application and the command are different versions" >&2; exit 1; }

# The oldest C library the application can run on is the newest symbol
# version it asks for.
GLIBC="$(objdump -T "$RELEASE/quantunnel-app" | grep -o 'GLIBC_[0-9][0-9.]*' | cut -d_ -f2 |
    sort -V | tail -n 1)"
[ -n "$GLIBC" ] || { echo "could not tell which C library the application needs" >&2; exit 1; }

ARCH="$(uname -m)"
TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT

cat >"$TOP/quantunnel-app.spec" <<'SPEC'
# The application is built already; nothing here compiles, strips or scans it.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_payload w6.gzdio
%global _source_payload w6.gzdio

Name:           quantunnel-app
Version:        %{pkg_version}
Release:        1
Summary:        Post-quantum VPN: the desktop application
License:        MIT OR Apache-2.0
URL:            https://kunal171.github.io/quantunnel/
AutoReqProv:    no
Requires:       quantunnel = %{pkg_version}
Requires:       glibc >= %{pkg_glibc}
Recommends:     polkit

%description
Quantunnel connects this computer to private networks over a tunnel whose
key agreement combines X25519 with ML-KEM-768, so traffic recorded today
stays private against a future quantum computer.

This package contains the Quantunnel desktop application: a window to join
a network from an invite file and connect with one click, and an icon in
the panel that shows whether this computer is connected. The quantunnel
package, which this one brings with it, makes the connections.

%install
install -D -m 0755 %{release_dir}/quantunnel-app %{buildroot}%{_bindir}/quantunnel-app
install -D -m 0644 %{release_dir}/desktop/quantunnel.desktop \
    %{buildroot}%{_datadir}/applications/quantunnel.desktop
install -D -m 0644 %{release_dir}/desktop/quantunnel.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/quantunnel.svg
# The icon in the panel, started for everyone who logs in to a desktop.
install -D -m 0644 %{release_dir}/desktop/quantunnel-tray.desktop \
    %{buildroot}%{_sysconfdir}/xdg/autostart/quantunnel-tray.desktop
install -d -m 0755 %{buildroot}%{_datadir}/licenses/quantunnel-app
install -m 0644 %{release_dir}/LICENSE-MIT %{release_dir}/LICENSE-APACHE \
    %{buildroot}%{_datadir}/licenses/quantunnel-app/

%files
%{_bindir}/quantunnel-app
%{_datadir}/applications/quantunnel.desktop
%{_datadir}/icons/hicolor/scalable/apps/quantunnel.svg
# Someone who edits the file to switch the icon off keeps that through an
# upgrade.
%config(noreplace) %{_sysconfdir}/xdg/autostart/quantunnel-tray.desktop
%{_datadir}/licenses/quantunnel-app

%post
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q %{_datadir}/applications || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f %{_datadir}/icons/hicolor || :
fi

%postun
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q %{_datadir}/applications || :
fi
SPEC

rpmbuild -bb --quiet \
    --define "_topdir $TOP" \
    --define "pkg_version $VERSION" \
    --define "pkg_glibc $GLIBC" \
    --define "release_dir $RELEASE" \
    --target "$ARCH" \
    "$TOP/quantunnel-app.spec" >&2

mkdir -p "$OUTPUT"
PACKAGE="$OUTPUT/quantunnel-app-${VERSION}-1.${ARCH}.rpm"
cp "$TOP/RPMS/$ARCH/quantunnel-app-${VERSION}-1.${ARCH}.rpm" "$PACKAGE"
echo "$PACKAGE"
