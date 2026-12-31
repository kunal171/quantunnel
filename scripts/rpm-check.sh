#!/usr/bin/env bash
# Installs the RPM package on the systems it is for, in containers, checks
# that the command works there, and removes it again.
#
#   scripts/rpm-check.sh <package.rpm> [image...]
#
# Nothing on the host is changed. A container has no service manager, so
# this checks the package and the command; the services are checked by
# scripts/systemd-check.sh, and the tunnel on these systems by running
# scripts/e2e.sh in the same containers.
#
# Needs: docker.

set -Eeuo pipefail

PACKAGE="$(realpath "$1")"
shift
# The oldest of the family, the one Oracle Cloud offers first, a current
# Fedora, and Amazon's.
IMAGES=("$@")
[ "${#IMAGES[@]}" -gt 0 ] || IMAGES=(almalinux:8 oraclelinux:9 fedora:latest amazonlinux:2023)

CHECKS=0

# What runs inside each container. It prints one "ok" line per check and
# stops at the first that fails.
inside='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }

install="dnf install -y -q"
command -v dnf >/dev/null 2>&1 || install="microdnf install -y"
SUDO_USER=nobody $install /package.rpm >/dev/null 2>&1 || {
    $install /package.rpm >&2 || true
    fail "the package does not install"
}
echo "ok   the package installs with its dependencies"

[ "$(quantunnel --version)" = "quantunnel $VERSION" ] || fail "quantunnel --version says $(quantunnel --version)"
echo "ok   the command runs on this system'"'"'s C library"

getent group quantunnel >/dev/null || fail "the quantunnel group was not created"
case ",$(getent group quantunnel | cut -d: -f4)," in
    *,nobody,*) fail "installation granted daemon access without approval" ;;
esac
# Not the documents: container images are set up to leave those out.
for file in /usr/lib/systemd/system/quantunnel-daemon.service \
    /usr/lib/systemd/system/quantunnel@.service /usr/lib/sysusers.d/quantunnel.conf \
    /usr/share/licenses/quantunnel/LICENSE-MIT; do
    [ -f "$file" ] || fail "$file is missing"
done
grep -q "^ExecStart=/usr/bin/quantunnel " /usr/lib/systemd/system/quantunnel@.service ||
    fail "the unit does not start /usr/bin/quantunnel"
echo "ok   the group, the units and the licences are in place"

# A whole server, short of starting it: a container has no service manager.
printed="$(quantunnel server setup office --endpoint vpn.example.com --no-start)" ||
    fail "server setup failed"
case "$printed" in
    *"reached at vpn.example.com:51820"*) ;;
    *) fail "server setup printed: $printed" ;;
esac
quantunnel check /etc/quantunnel/office.toml >/dev/null || fail "the new server is not valid"
quantunnel invite office laptop --full-tunnel --kill-switch --output /tmp/laptop.invite >/dev/null ||
    fail "inviting a device failed"
quantunnel join /tmp/laptop.invite --dir /tmp/device >/dev/null || fail "joining failed"
quantunnel check /tmp/device/office.toml >/dev/null || fail "the device is not valid"
echo "ok   a server is set up and a device invited and joined"

if examined="$(quantunnel server doctor office 2>&1)"; then
    fail "the doctor found nothing wrong with a server that is not running"
fi
case "$examined" in
    *"problem  The server is not running."*) ;;
    *) fail "the doctor printed: $examined" ;;
esac
echo "ok   the doctor looks at it"

rpm -e quantunnel || fail "the package does not remove"
[ ! -e /usr/bin/quantunnel ] || fail "removing left the command behind"
[ -f /etc/quantunnel/office.toml ] || fail "removing deleted the networks"
echo "ok   removing takes the command away and keeps the networks"
'

VERSION="$(rpm -qp --queryformat '%{VERSION}' "$PACKAGE" 2>/dev/null)" ||
    VERSION="$(basename "$PACKAGE" | sed -E 's/^quantunnel-([0-9.]+)-.*/\1/')"

for image in "${IMAGES[@]}"; do
    echo "--- $image"
    printed="$(docker run --rm -e VERSION="$VERSION" -v "$PACKAGE:/package.rpm:ro" "$image" \
        sh -c "$inside")" || {
        echo "$printed"
        echo "FAIL: the package does not work on $image" >&2
        exit 1
    }
    echo "$printed"
    CHECKS=$((CHECKS + $(echo "$printed" | grep -c '^ok ')))
done

echo
echo "all $CHECKS checks passed"
