#!/usr/bin/env bash
# Installs from a release directory with the shipped installer, checks that
# the result works, and uninstalls again.
#
#   sudo scripts/install-check.sh <release-directory>
#
# Like scripts/systemd-check.sh this changes the host and is meant for CI.
# It refuses to run where Quantunnel is already installed.

set -Eeuo pipefail

RELEASE="$(realpath "$1")"
CHECKS=0
# shellcheck source=scripts/package-instance-check.sh
source "$(dirname "$0")/package-instance-check.sh"
CREATED_CONFIG=

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running here" >&2; exit 1; }

for path in /usr/local/bin/quantunnel /usr/local/bin/quantunnel-app \
    /etc/systemd/system/quantunnel-daemon.service /run/quantunnel-daemon \
    /etc/xdg/autostart/quantunnel-tray.desktop; do
    [ ! -e "$path" ] || { echo "$path already exists; not touching it" >&2; exit 1; }
done
[ -e /etc/quantunnel ] || CREATED_CONFIG=yes

cleanup() {
    cleanup_instances
    "$RELEASE/install.sh" --uninstall >/dev/null 2>&1 || true
    [ -z "$CREATED_CONFIG" ] || rm -rf /etc/quantunnel /var/lib/quantunnel
    groupdel quantunnel 2>/dev/null || true
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    journalctl -u quantunnel-daemon.service --no-pager -n 20 >&2 || true
    exit 1
}
trap 'fail "command failed at line $LINENO"' ERR

pass() {
    CHECKS=$((CHECKS + 1))
    echo "ok   $*"
}

before="$(stat -c '%a %U %G' /usr/local/bin)"
printed="$(SUDO_USER=nobody "$RELEASE/install.sh")" || fail "the installer failed"
[[ "$printed" == *"its service is running"* ]] || fail "unexpected output: $printed"
pass "the installer runs"

[ "$(stat -c '%a %U %G' /usr/local/bin)" = "$before" ] ||
    fail "the installer changed /usr/local/bin from '$before' to '$(stat -c '%a %U %G' /usr/local/bin)'"
pass "directories that already existed keep their owner and mode"

[ "$(systemctl is-active quantunnel-daemon.service)" = active ] || fail "the service is not active"
[ "$(systemctl is-enabled quantunnel-daemon.service)" = enabled ] || fail "the service is not enabled"
pass "the service is running and starts at boot"

if id -nG nobody | tr ' ' '\n' | grep -qx quantunnel; then
    fail "installation granted daemon access without approval"
fi
usermod -aG quantunnel nobody
# With nobody's own groups only: being in the group file is what counts.
listed="$(setpriv --reuid=nobody --regid=nogroup --clear-groups quantunnel net list)" ||
    fail "a member of the group could not ask the daemon"
[[ "$listed" == *"no networks yet"* ]] || fail "unexpected answer: $listed"
pass "the installed command reaches the installed service without privileges"

if [ -f "$RELEASE/quantunnel-app" ]; then
    [ "$(quantunnel-app --version)" = "quantunnel-app $(quantunnel --version | cut -d' ' -f2)" ] ||
        fail "the application and the command are different versions"
    [ -f /usr/local/share/applications/quantunnel.desktop ] || fail "no desktop entry"
    [ -f /usr/local/share/icons/hicolor/scalable/apps/quantunnel.svg ] || fail "no icon"
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate /usr/local/share/applications/quantunnel.desktop ||
            fail "the desktop entry is not valid"
    fi
    pass "the application is installed with its desktop entry"

    autostart=/etc/xdg/autostart/quantunnel-tray.desktop
    [ -f "$autostart" ] || fail "nothing starts the icon in the panel at login"
    grep -qx 'Exec=quantunnel-app --tray' "$autostart" || fail "$autostart does not start the icon"
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$autostart" || fail "the autostart entry is not valid"
    fi
    pass "the icon in the panel starts at login"
fi

# A second run is an upgrade, not an error.
prepare_instances
gpasswd -d nobody quantunnel >/dev/null
SUDO_USER=nobody "$RELEASE/install.sh" >/dev/null || fail "installing twice failed"
[ "$(systemctl is-active quantunnel-daemon.service)" = active ] || fail "the service is not active after an upgrade"
check_instance_upgrade
if id -nG nobody | tr ' ' '\n' | grep -qx quantunnel; then
    fail "upgrade restored revoked daemon access"
fi
pass "installing again upgrades in place"

systemctl disable --now quantunnel-daemon.service
"$RELEASE/install.sh" >/dev/null || fail "upgrade with disabled daemon failed"
if systemctl is-enabled --quiet quantunnel-daemon.service || systemctl is-active --quiet quantunnel-daemon.service; then
    fail "upgrade re-enabled or started a disabled daemon"
fi
pass "a disabled and stopped daemon stays that way on upgrade"


"$RELEASE/install.sh" --uninstall >/dev/null || fail "uninstalling failed"
check_instance_removal
[ ! -e /usr/local/bin/quantunnel ] || fail "the command was left behind"
[ ! -e /etc/systemd/system/quantunnel-daemon.service ] || fail "the unit was left behind"
[ ! -e /etc/xdg/autostart/quantunnel-tray.desktop ] || fail "the autostart entry was left behind"
[ "$(systemctl is-active quantunnel-daemon.service || true)" != active ] || fail "the service still runs"
pass "uninstalling removes the programs and stops the service"

trap - ERR
echo "all $CHECKS checks passed"
