#!/usr/bin/env bash
# Runs the one-line installer, packaging/get.sh, on the systems it has to
# tell apart, in containers, and checks that each gets the file meant for it.
#
#   scripts/get-check.sh <package.deb> <package.rpm> <static release directory>
#
# The three are what scripts/build-deb.sh, scripts/build-rpm.sh and
# scripts/package.sh make. The script takes them from a directory instead
# of the network, which is the one thing that differs from a real run.
# Nothing on the host is changed.
#
# Needs: docker.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEB="$(realpath "$1")"
RPM="$(realpath "$2")"
STATIC="$(realpath "$3")"

VERSION="$(dpkg-deb --field "$DEB" Version)"
MACHINE="$(uname -m)"
CHECKS=0

FILES="$(mktemp -d)"
trap 'rm -rf "$FILES"' EXIT
chmod 0755 "$FILES"

# The files as a release names them, each with its checksum.
mkdir "$FILES/release"
cp "$DEB" "$FILES/release/quantunnel_${VERSION}_$(dpkg-deb --field "$DEB" Architecture).deb"
cp "$RPM" "$FILES/release/quantunnel-${VERSION}-1.${MACHINE}.rpm"
archive="quantunnel-${VERSION}-${MACHINE}-unknown-linux-musl"
cp -r "$STATIC" "$FILES/$archive"
tar -czf "$FILES/release/$archive.tar.gz" -C "$FILES" "$archive"
rm -rf "${FILES:?}/$archive"
(cd "$FILES/release" && for file in quantunnel*; do sha256sum "$file" > "$file.sha256"; done)

# The script as a release publishes it: with its version filled in.
"$ROOT/scripts/stamp-get.sh" "$VERSION" "$FILES/get.sh"
cp "$ROOT/packaging/get.sh" "$FILES/get-unreleased.sh"

# What runs inside each container. It prints one "ok" line per check and
# stops at the first that fails. Plain sh: one of the systems has BusyBox.
inside='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }

if printed="$(sh /files/get-unreleased.sh --from /files/release 2>&1)"; then
    fail "a copy without a version installed something"
fi
case "$printed" in
    *"not from a release"*) ;;
    *) fail "a copy without a version printed: $printed" ;;
esac
echo "ok   a copy that is not from a release asks for a version"

cp -r /files/release /tmp/damaged
for file in /tmp/damaged/*.deb /tmp/damaged/*.rpm /tmp/damaged/*.tar.gz; do
    echo damage >> "$file"
done
if printed="$(sh /files/get.sh --from /tmp/damaged $OPTIONS 2>&1)"; then
    fail "a damaged file was installed"
fi
case "$printed" in
    *"does not match its checksum; nothing was installed"*) ;;
    *) fail "a damaged file printed: $printed" ;;
esac
[ ! -e /usr/bin/quantunnel ] && [ ! -e /usr/local/bin/quantunnel ] ||
    fail "a damaged file left a command behind"
echo "ok   a file that does not match its checksum is refused"

printed="$(sh /files/get.sh --from /files/release $OPTIONS 2>&1)" || {
    echo "$printed" >&2
    fail "the script failed"
}
case "$printed" in
    *"$EXPECTED"*) ;;
    *) fail "expected \"$EXPECTED\" in: $printed" ;;
esac
echo "ok   this system gets: $EXPECTED"

case "$printed" in
    *"quantunnel $VERSION is installed."*) ;;
    *) fail "the script did not name what it installed: $printed" ;;
esac
[ -x "$COMMAND" ] || fail "$COMMAND is not there"
[ "$("$COMMAND" --version)" = "quantunnel $VERSION" ] || fail "$COMMAND --version says $("$COMMAND" --version)"
case "$printed" in
    *"sudo ${COMMAND#/usr/bin/} server setup <name>"*) ;;
    *) fail "the next step is not a command that works here: $printed" ;;
esac
echo "ok   the command is installed, runs, and is named in the next step"

grep -q "^quantunnel:" /etc/group || fail "the quantunnel group was not created"
echo "ok   the group is there"

"$COMMAND" server setup office --endpoint vpn.example.com --no-start >/dev/null ||
    fail "server setup failed"
"$COMMAND" check /etc/quantunnel/office.toml >/dev/null || fail "the new server is not valid"
echo "ok   a server is set up with what was installed"

sh /files/get.sh --from /files/release $OPTIONS >/dev/null 2>&1 || fail "a second run failed"
[ -f /etc/quantunnel/office.toml ] || fail "a second run deleted the networks"
echo "ok   running it again is harmless"
'

# check <image> <options> <the line that says what was installed> <where the command is>
check() {
    local image="$1" options="$2" expected="$3" command="$4" printed
    echo "--- $image${options:+ with $options}"
    printed="$(docker run --rm -e VERSION="$VERSION" -e OPTIONS="$options" \
        -e EXPECTED="$expected" -e COMMAND="$command" -v "$FILES:/files:ro" "$image" \
        sh -c "$inside")" || {
        echo "$printed"
        echo "FAIL: the script does not work on $image" >&2
        exit 1
    }
    echo "$printed"
    CHECKS=$((CHECKS + $(echo "$printed" | grep -c '^ok ')))
}

DEB_LINE="Installing the Debian package"
RPM_LINE="Installing the RPM package"
ARCHIVE_LINE="Installing the command and its services"

check ubuntu:22.04 "" "$DEB_LINE" /usr/bin/quantunnel
check debian:12 "" "$DEB_LINE" /usr/bin/quantunnel
# Older than the Debian package supports: the static command instead.
check ubuntu:20.04 "" "$ARCHIVE_LINE" /usr/local/bin/quantunnel
check oraclelinux:9 "" "$RPM_LINE" /usr/bin/quantunnel
# Neither kind of package, and BusyBox for a shell.
check alpine:3 "" "$ARCHIVE_LINE" /usr/local/bin/quantunnel
check ubuntu:22.04 "--command-only" "$ARCHIVE_LINE" /usr/local/bin/quantunnel

echo
echo "all $CHECKS checks passed"
