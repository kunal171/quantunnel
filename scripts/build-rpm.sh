#!/usr/bin/env bash
# Builds an RPM package from a release directory.
#
#   scripts/build-rpm.sh <release-directory> <output-directory>
#
# The release directory is what scripts/package.sh assembles from the
# statically linked command. The package holds the command and its
# services, not the desktop application, so it needs nothing of the system
# it is installed on and suits every RPM distribution: Fedora, RHEL and its
# relatives from 8 on, Oracle Linux, Amazon Linux, openSUSE.
#
# Needs: rpmbuild (the `rpm` package on Debian and Ubuntu, `rpm-build` on
# RPM distributions).

set -Eeuo pipefail

RELEASE="$(realpath "$1")"
OUTPUT="$(realpath -m "$2")"

for file in quantunnel systemd/quantunnel-daemon.service systemd/quantunnel@.service \
    sysusers.d/quantunnel.conf README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE; do
    [ -f "$RELEASE/$file" ] || { echo "$RELEASE/$file is missing" >&2; exit 1; }
done

# A program linked against this machine's C library would not start on a
# system with an older one, which is the reason for this package.
if command -v readelf >/dev/null 2>&1 && readelf -d "$RELEASE/quantunnel" | grep -q NEEDED; then
    echo "$RELEASE/quantunnel is not statically linked; build it for a -linux-musl target" >&2
    exit 1
fi

VERSION="$("$RELEASE/quantunnel" --version | cut -d' ' -f2)"
ARCH="$(uname -m)"
TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT

cat >"$TOP/quantunnel.spec" <<'SPEC'
# The command is built already; nothing here compiles, strips or scans it.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
# Read by every rpm since RHEL 8, whatever this machine's defaults are.
%global _binary_payload w6.gzdio
%global _source_payload w6.gzdio

Name:           quantunnel
Version:        %{pkg_version}
Release:        1
Summary:        Post-quantum VPN: the command and its services
License:        MIT OR Apache-2.0
URL:            https://kunal171.github.io/quantunnel/
AutoReqProv:    no
Requires:       iproute
Requires(pre):  shadow-utils
Recommends:     nftables

%description
Quantunnel connects computers to private networks over a tunnel whose key
agreement combines X25519 with ML-KEM-768, so traffic recorded today stays
private against a future quantum computer.

This package contains the quantunnel command, which runs a server or a
device, and the services that keep them running. The command is linked
statically and runs on any Linux system.

%install
install -D -m 0755 %{release_dir}/quantunnel %{buildroot}%{_bindir}/quantunnel
install -D -m 0644 %{release_dir}/sysusers.d/quantunnel.conf \
    %{buildroot}%{_prefix}/lib/sysusers.d/quantunnel.conf

# The units name the program by its full path, which is /usr/bin here.
for unit in quantunnel-daemon.service quantunnel@.service; do
    install -D -m 0644 %{release_dir}/systemd/$unit \
        %{buildroot}%{_prefix}/lib/systemd/system/$unit
    sed -i 's|/usr/local/bin/quantunnel|%{_bindir}/quantunnel|g' \
        %{buildroot}%{_prefix}/lib/systemd/system/$unit
    ! grep -q '/usr/local/bin' %{buildroot}%{_prefix}/lib/systemd/system/$unit
done

install -d -m 0755 %{buildroot}%{_docdir}/quantunnel/examples
install -m 0644 %{release_dir}/README.md %{release_dir}/CHANGELOG.md \
    %{buildroot}%{_docdir}/quantunnel/
install -m 0644 %{release_dir}/examples/*.toml %{buildroot}%{_docdir}/quantunnel/examples/
install -d -m 0755 %{buildroot}%{_datadir}/licenses/quantunnel
install -m 0644 %{release_dir}/LICENSE-MIT %{release_dir}/LICENSE-APACHE \
    %{buildroot}%{_datadir}/licenses/quantunnel/

%files
%{_bindir}/quantunnel
%{_prefix}/lib/systemd/system/quantunnel-daemon.service
%{_prefix}/lib/systemd/system/quantunnel@.service
%{_prefix}/lib/sysusers.d/quantunnel.conf
%{_docdir}/quantunnel
%{_datadir}/licenses/quantunnel

%pre
# The group whose members may use the daemon.
getent group quantunnel >/dev/null || groupadd -r quantunnel

%post
# Whoever asked for the installation is the person who wants to use it.
user="${SUDO_USER:-}"
if [ -n "$user" ] && [ "$user" != root ] && id "$user" >/dev/null 2>&1; then
    if ! id -nG "$user" | tr ' ' '\n' | grep -qx quantunnel; then
        usermod -aG quantunnel "$user" || :
    fi
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    systemctl enable quantunnel-daemon.service >/dev/null 2>&1 || :
    # Restarted, so that an upgrade runs the new program. A network that
    # was connected is connected again by the daemon itself.
    systemctl restart quantunnel-daemon.service || :
    # A server that runs is restarted too, and no other is started.
    if [ "$1" -gt 1 ]; then
        systemctl try-restart 'quantunnel@*.service' || :
    fi
fi

%preun
# Not on upgrade: the new version restarts the services.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now quantunnel-daemon.service >/dev/null 2>&1 || :
    systemctl stop 'quantunnel@*.service' >/dev/null 2>&1 || :
fi

%postun
# The networks and keys in /etc/quantunnel are kept, and so is the group.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi
SPEC

rpmbuild -bb --quiet \
    --define "_topdir $TOP" \
    --define "pkg_version $VERSION" \
    --define "release_dir $RELEASE" \
    --target "$ARCH" \
    "$TOP/quantunnel.spec" >&2

mkdir -p "$OUTPUT"
PACKAGE="$OUTPUT/quantunnel-${VERSION}-1.${ARCH}.rpm"
cp "$TOP/RPMS/$ARCH/quantunnel-${VERSION}-1.${ARCH}.rpm" "$PACKAGE"
echo "$PACKAGE"
