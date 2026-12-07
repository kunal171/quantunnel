#!/usr/bin/env bash
# Installs the desktop application's RPM package, with the command's, on the
# systems it is for, in containers; checks what it put there; and removes
# it again. On a system whose C library is older than the application was
# built against, checks instead that the package is refused.
#
#   scripts/app-rpm-check.sh <quantunnel.rpm> <quantunnel-app.rpm> [image...]
#
# Nothing on the host is changed. A container has no desktop, so this checks
# the package; the window is checked by the application's own tests and the
# icon in the panel by scripts/tray-check.sh.
#
# Needs: docker.

set -Eeuo pipefail

COMMAND="$(realpath "$1")"
APP="$(realpath "$2")"
shift 2
# A current Fedora, where desktops that take RPM packages mostly are, and
# the oldest of the RHEL family, whose C library is older than any build.
IMAGES=("$@")
[ "${#IMAGES[@]}" -gt 0 ] || IMAGES=(fedora:latest almalinux:8)

CHECKS=0
INSTALLED=0

# What runs inside each container. It prints one "ok" line per check and
# stops at the first that fails.
inside='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }

version="$(rpm -qp --queryformat "%{VERSION}" /app.rpm 2>/dev/null)"
needed="$(rpm -qp --requires /app.rpm 2>/dev/null | sed -n "s/^glibc >= //p")"
here="$(rpm -q --queryformat "%{VERSION}" glibc)"
[ -n "$version" ] && [ -n "$needed" ] || fail "the package does not say what it is or needs"

rpm -qp --requires /app.rpm 2>/dev/null | grep -qx "quantunnel = $version" ||
    fail "the application does not require the command at its own version"

if dnf install -y -q /app.rpm >/dev/null 2>&1; then
    fail "the application installed without the command"
fi
echo "ok   the application is not installed without the command"

if [ "$(printf "%s\n%s\n" "$needed" "$here" | sort -V | head -n 1)" != "$needed" ]; then
    if dnf install -y -q /command.rpm /app.rpm >/dev/null 2>&1; then
        fail "the package installed on a C library ($here) older than it needs ($needed)"
    fi
    [ ! -e /usr/bin/quantunnel-app ] || fail "a refused package left the application behind"
    echo "ok   refused here: the C library is $here and the application needs $needed"
    exit 0
fi

dnf install -y -q /command.rpm /app.rpm >/dev/null 2>&1 || {
    dnf install -y /command.rpm /app.rpm >&2 || true
    fail "the packages do not install"
}
echo "ok   installed: the command and the application together"

[ "$(quantunnel-app --version)" = "quantunnel-app $version" ] ||
    fail "quantunnel-app --version says $(quantunnel-app --version)"
[ "$(quantunnel --version)" = "quantunnel $version" ] ||
    fail "the command and the application are different versions"
echo "ok   the application runs on this system'"'"'s C library, at the command'"'"'s version"

for file in /usr/share/applications/quantunnel.desktop \
    /usr/share/icons/hicolor/scalable/apps/quantunnel.svg \
    /usr/share/licenses/quantunnel-app/LICENSE-MIT; do
    [ -f "$file" ] || fail "$file is missing"
done
grep -qx "Exec=quantunnel-app" /usr/share/applications/quantunnel.desktop ||
    fail "the desktop entry does not start the application"
echo "ok   the desktop entry, the icon and the licences are in place"

autostart=/etc/xdg/autostart/quantunnel-tray.desktop
[ -f "$autostart" ] || fail "nothing starts the icon in the panel at login"
grep -qx "Exec=quantunnel-app --tray" "$autostart" || fail "$autostart does not start the icon"
rpm -qc quantunnel-app | grep -qx "$autostart" ||
    fail "$autostart is not kept through upgrades as a configuration file"
sed -i "s/^X-GNOME-Autostart-enabled=true$/X-GNOME-Autostart-enabled=false/" "$autostart"
dnf reinstall -y -q /app.rpm >/dev/null 2>&1 || fail "installing again failed"
grep -qx "X-GNOME-Autostart-enabled=false" "$autostart" ||
    fail "installing again switched the icon back on"
echo "ok   the icon in the panel starts at login, and switching that off survives an upgrade"

if rpm -e quantunnel >/dev/null 2>&1; then
    fail "the command was removed from under the application"
fi
# The file that was edited is kept beside where it was, which rpm says.
rpm -e quantunnel-app 2>/dev/null || fail "the application does not remove"
[ ! -e /usr/bin/quantunnel-app ] || fail "removing left the application behind"
[ ! -e /usr/share/applications/quantunnel.desktop ] || fail "removing left the desktop entry behind"
[ "$(quantunnel --version)" = "quantunnel $version" ] ||
    fail "removing the application took the command with it"
echo "ok   removing the application leaves the command, which cannot go first"
'

for image in "${IMAGES[@]}"; do
    echo "--- $image"
    printed="$(docker run --rm -v "$COMMAND:/command.rpm:ro" -v "$APP:/app.rpm:ro" "$image" \
        sh -c "$inside")" || {
        echo "$printed"
        echo "FAIL: the application's package does not behave on $image" >&2
        exit 1
    }
    echo "$printed"
    CHECKS=$((CHECKS + $(echo "$printed" | grep -c '^ok ')))
    # grep fails when it counts none, which is an answer here.
    INSTALLED=$((INSTALLED + $(echo "$printed" | grep -c '^ok   installed' || true)))
done

# Refusals alone would prove nothing about the application.
[ "$INSTALLED" -gt 0 ] || {
    echo "FAIL: the package was not installed on any of: ${IMAGES[*]}" >&2
    exit 1
}

echo
echo "all $CHECKS checks passed"
