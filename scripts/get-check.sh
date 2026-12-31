#!/usr/bin/env bash
# Runs the installer, packaging/get.sh, on the systems it has to
# tell apart, in containers, and checks that each gets the file meant for it.
#
#   scripts/get-check.sh <package.deb> <package.rpm> <static release directory> <app.rpm>
#
# The four are what scripts/build-deb.sh, scripts/build-rpm.sh,
# scripts/package.sh and scripts/build-app-rpm.sh make. The script takes them from a directory instead
# of the network, which is the one thing that differs from a real run.
# Nothing on the host is changed.
#
# Needs: docker.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEB="$(realpath "$1")"
RPM="$(realpath "$2")"
STATIC="$(realpath "$3")"
APP_RPM="$(realpath "$4")"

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
cp "$APP_RPM" "$FILES/release/quantunnel-app-${VERSION}-1.${MACHINE}.rpm"
archive="quantunnel-${VERSION}-${MACHINE}-unknown-linux-musl"
cp -r "$STATIC" "$FILES/$archive"
tar -czf "$FILES/release/$archive.tar.gz" -C "$FILES" "$archive"
rm -rf "${FILES:?}/$archive"
(cd "$FILES/release" && for file in quantunnel*; do sha256sum "$file" > "$file.sha256"; done)

# The script as a release publishes it: with its version filled in.
"$ROOT/scripts/stamp-get.sh" "$VERSION" "$FILES/get.sh" "$FILES/release"
cp "$ROOT/packaging/get.sh" "$FILES/get-unreleased.sh"

# What runs inside each container. It prints one "ok" line per check and
# stops at the first that fails. Plain sh: one of the systems has BusyBox.
inside='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }

# What makes this container the kind of system the check is about.
eval "$PREPARE"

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
    sha256sum "$file" > "$file.sha256"
done
if printed="$(sh /files/get.sh --from /tmp/damaged $OPTIONS 2>&1)"; then
    fail "a damaged file was installed"
fi
case "$printed" in
    *"does not match its checksum; nothing was installed"*) ;;
    *) fail "a damaged file printed: $printed" ;;
esac
[ ! -e /usr/bin/quantunnel ] && [ ! -e /usr/local/bin/quantunnel ] &&
    [ ! -e /usr/bin/quantunnel-app ] || fail "a damaged file left a program behind"
echo "ok   replacing both package and sidecar cannot change the trusted digest"

printed="$(sh /files/get.sh --from /files/release $OPTIONS 2>&1)" || {
    echo "$printed" >&2
    fail "the script failed"
}
case "$printed" in
    *"$EXPECTED"*) ;;
    *) fail "expected \"$EXPECTED\" in: $printed" ;;
esac
echo "ok   this system gets: $(echo "$EXPECTED" | head -n 1)"

case "$printed" in
    *"quantunnel $VERSION is installed."*) ;;
    *) fail "the script did not name what it installed: $printed" ;;
esac
[ -x "$COMMAND" ] || fail "$COMMAND is not there"
[ "$("$COMMAND" --version)" = "quantunnel $VERSION" ] || fail "$COMMAND --version says $("$COMMAND" --version)"
case "$printed" in
    *"sudo quantunnel server setup <name>"*) ;;
    *) fail "the next step is not a command that works here: $printed" ;;
esac
echo "ok   the command is installed, runs, and is named in the next step"

grep -q "^quantunnel:" /etc/group || fail "the quantunnel group was not created"
echo "ok   the group is there"

if [ "$APP" = yes ]; then
    [ -x /usr/bin/quantunnel-app ] || fail "the desktop application is not there"
    [ -f /usr/share/applications/quantunnel.desktop ] || fail "the application has no desktop entry"
    echo "ok   the desktop application came with it"
else
    [ ! -e /usr/bin/quantunnel-app ] && [ ! -e /usr/local/bin/quantunnel-app ] ||
        fail "the desktop application was installed where it was not meant to be"
    echo "ok   the desktop application was left out"
fi

"$COMMAND" server setup office --endpoint vpn.example.com --no-start >/dev/null ||
    fail "server setup failed"
"$COMMAND" check /etc/quantunnel/office.toml >/dev/null || fail "the new server is not valid"
echo "ok   a server is set up with what was installed"

sh /files/get.sh --from /files/release $OPTIONS >/dev/null 2>&1 || fail "a second run failed"
[ -f /etc/quantunnel/office.toml ] || fail "a second run deleted the networks"
echo "ok   running it again is harmless"
'

# check <image> <options> <the line that says what was installed> <where the command is>
#       <whether the application comes too: yes or no> [what to do to the container first]
check() {
    local image="$1" options="$2" expected="$3" command="$4" app="$5" prepare="${6:-}" printed
    echo "--- $image${options:+ with $options}${prepare:+ after: $prepare}"
    printed="$(docker run --rm -e VERSION="$VERSION" -e OPTIONS="$options" \
        -e EXPECTED="$expected" -e COMMAND="$command" -e APP="$app" -e PREPARE="$prepare" \
        -v "$FILES:/files:ro" "$image" \
        sh -c "$inside")" || {
        echo "$printed"
        echo "FAIL: the script does not work on $image" >&2
        exit 1
    }
    echo "$printed"
    CHECKS=$((CHECKS + $(echo "$printed" | grep -c '^ok ')))
}

DEB_LINE="Installing the Debian package"
# With its line break, so that it is not also the start of the line below.
RPM_LINE="Installing the RPM package
"
RPM_APP_LINE="Installing the RPM packages: the command and the desktop application"
ARCHIVE_LINE="Installing the command and its services"
DESKTOP="mkdir -p /usr/share/wayland-sessions && touch /usr/share/wayland-sessions/gnome.desktop"

check ubuntu:22.04 "" "$DEB_LINE" /usr/bin/quantunnel yes
check debian:12 "" "$DEB_LINE" /usr/bin/quantunnel yes
# Older than the Debian package supports: the static command instead.
check ubuntu:20.04 "" "$ARCHIVE_LINE" /usr/local/bin/quantunnel no
check oraclelinux:9 "" "$RPM_LINE" /usr/bin/quantunnel no
# A desktop, on a C library older than the application's package takes.
check oraclelinux:9 "" "$RPM_LINE" /usr/bin/quantunnel no "$DESKTOP"
# A server and a desktop of a current Fedora.
check fedora:latest "" "$RPM_LINE" /usr/bin/quantunnel no
check fedora:latest "" "$RPM_APP_LINE" /usr/bin/quantunnel yes "$DESKTOP"
check fedora:latest "--command-only" "$ARCHIVE_LINE" /usr/local/bin/quantunnel no "$DESKTOP"
# Neither kind of package, and BusyBox for a shell.
check alpine:3 "" "$ARCHIVE_LINE" /usr/local/bin/quantunnel no
check ubuntu:22.04 "--command-only" "$ARCHIVE_LINE" /usr/local/bin/quantunnel no

echo
echo "all $CHECKS checks passed"
