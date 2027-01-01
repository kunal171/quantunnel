#!/usr/bin/env bash
# Installs the Debian package the way a person would, checks that the
# result works, and removes it again.
#
#   sudo scripts/deb-check.sh <package.deb>
#
# Like scripts/install-check.sh this changes the host and is meant for CI.
# It refuses to run where Quantunnel is already installed.

set -Eeuo pipefail

PACKAGE="$(realpath "$1")"
CHECKS=0
# shellcheck source=scripts/package-instance-check.sh
source "$(dirname "$0")/package-instance-check.sh"
HAD_GROUP=

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running here" >&2; exit 1; }

for path in /usr/bin/quantunnel /usr/local/bin/quantunnel /etc/quantunnel /var/lib/quantunnel \
    /run/quantunnel-daemon; do
    [ ! -e "$path" ] || { echo "$path already exists; not touching it" >&2; exit 1; }
done
! getent group quantunnel >/dev/null || HAD_GROUP=yes

cleanup() {
    cleanup_instances
    DEBIAN_FRONTEND=noninteractive apt-get purge -y quantunnel >/dev/null 2>&1 || true
    [ -n "$HAD_GROUP" ] || groupdel quantunnel 2>/dev/null || true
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

as_nobody() { setpriv --reuid=nobody --regid=nogroup --clear-groups "$@"; }

[ "$(dpkg-deb --field "$PACKAGE" Package)" = quantunnel ] || fail "the package is not called quantunnel"
dpkg-deb --contents "$PACKAGE" | grep -q '/usr/local' && fail "the package installs to /usr/local"
pass "the package is well formed and installs to /usr"

# apt, not dpkg: it resolves the dependencies the package declares.
SUDO_USER=nobody DEBIAN_FRONTEND=noninteractive apt-get install -y "$PACKAGE" >/dev/null ||
    fail "the package did not install"
pass "the package installs with its dependencies"

[ "$(systemctl is-active quantunnel-daemon.service)" = active ] || fail "the service is not active"
[ "$(systemctl is-enabled quantunnel-daemon.service)" = enabled ] || fail "the service is not enabled"
[[ "$(systemctl show quantunnel-daemon.service --property ExecStart --value)" == *"/usr/bin/quantunnel daemon"* ]] ||
    fail "the unit does not start /usr/bin/quantunnel"
pass "the service runs the packaged program and starts at boot"

if id -nG nobody | tr ' ' '\n' | grep -qx quantunnel; then
    fail "installation granted daemon access without approval"
fi
usermod -aG quantunnel nobody
listed="$(as_nobody quantunnel net list 2>&1)" ||
    fail "an explicitly authorized user cannot use it: $listed"
[[ "$listed" == *"no networks yet"* ]] || fail "unexpected answer: $listed"
pass "an explicitly authorized user can use it at once, without privileges"

[ "$(quantunnel-app --version)" = "quantunnel-app $(quantunnel --version | cut -d' ' -f2)" ] ||
    fail "the application and the command are different versions"
[ -f /usr/share/applications/quantunnel.desktop ] || fail "no desktop entry"
[ -f /usr/share/icons/hicolor/scalable/apps/quantunnel.svg ] || fail "no icon"
pass "the application is installed with its desktop entry"

autostart=/etc/xdg/autostart/quantunnel-tray.desktop
[ -f "$autostart" ] || fail "nothing starts the icon in the panel at login"
grep -qx 'Exec=quantunnel-app --tray' "$autostart" || fail "$autostart does not start the icon"
dpkg-query --showformat='${Conffiles}\n' --show quantunnel | grep -q " $autostart " ||
    fail "$autostart is not kept through upgrades as a configuration file"
pass "the icon in the panel starts at login, and switching that off survives an upgrade"

# Installing the same package again is what an upgrade does.
prepare_instances
gpasswd -d nobody quantunnel >/dev/null
PKEXEC_UID="$(id -u nobody)" SUDO_USER="" DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "$PACKAGE" >/dev/null ||
    fail "installing again failed"
[ "$(systemctl is-active quantunnel-daemon.service)" = active ] || fail "the service is not active after an upgrade"
check_instance_upgrade
if id -nG nobody | tr ' ' '\n' | grep -qx quantunnel; then
    fail "upgrade restored revoked daemon access"
fi
pass "an upgrade leaves the service running"

systemctl disable --now quantunnel-daemon.service
DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "$PACKAGE" >/dev/null || fail "upgrade with disabled daemon failed"
if systemctl is-enabled --quiet quantunnel-daemon.service || systemctl is-active --quiet quantunnel-daemon.service; then
    fail "upgrade re-enabled or started a disabled daemon"
fi
pass "a disabled and stopped daemon stays that way on upgrade"


# Removing keeps the networks; purging forgets them.
install -d -m 0700 /etc/quantunnel
touch /etc/quantunnel/kept.toml
DEBIAN_FRONTEND=noninteractive apt-get remove -y quantunnel >/dev/null || fail "removing failed"
check_instance_removal
[ ! -e /usr/bin/quantunnel ] || fail "the command was left behind"
[ "$(systemctl is-active quantunnel-daemon.service || true)" != active ] || fail "the service still runs"
[ -f /etc/quantunnel/kept.toml ] || fail "removing the package deleted the networks"
pass "removing stops the service and keeps the networks"

DEBIAN_FRONTEND=noninteractive apt-get purge -y quantunnel >/dev/null || fail "purging failed"
[ ! -e /run/quantunnel ] || fail "purging kept the instance runtime directory"
[ ! -e /etc/quantunnel ] || fail "purging kept the networks"
[ ! -e /var/lib/quantunnel ] || fail "purging kept the daemon's state"
[ ! -e /etc/xdg/autostart/quantunnel-tray.desktop ] || fail "purging kept the autostart entry"
pass "purging forgets the networks"

trap - ERR
echo "all $CHECKS checks passed"
