#!/bin/sh
# Installs Quantunnel from an unpacked release archive, or removes it again.
#
#   sudo ./install.sh              install and start the service
#   sudo ./install.sh --uninstall  remove the programs and the service
#
# Installing never touches /etc/quantunnel, where your networks and keys
# are, and neither does uninstalling.

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin
UNITS=/etc/systemd/system
SYSUSERS=/etc/sysusers.d
APPLICATIONS=/usr/local/share/applications
ICONS=/usr/local/share/icons/hicolor/scalable/apps
# Started for everyone who logs in to a desktop.
AUTOSTART=/etc/xdg/autostart

[ "$(id -u)" -eq 0 ] || { echo "run this with sudo" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    if [ -d /run/systemd/system ] && [ -f "$UNITS/quantunnel@.service" ]; then
        systemctl stop 'quantunnel@*.service' || exit 1
        # Disabling the template removes links for inactive instances too.
        systemctl disable quantunnel@.service >/dev/null || exit 1
        systemctl disable --runtime quantunnel@.service >/dev/null || true
    fi
    if [ -d /run/systemd/system ]; then
        systemctl disable --now quantunnel-daemon.service 2>/dev/null || true
    fi
    rm -f "$BIN/quantunnel" "$BIN/quantunnel-app" \
        "$UNITS/quantunnel-daemon.service" "$UNITS/quantunnel@.service" \
        "$SYSUSERS/quantunnel.conf" \
        "$APPLICATIONS/quantunnel.desktop" "$ICONS/quantunnel.svg" \
        "$AUTOSTART/quantunnel-tray.desktop"
    [ ! -d /run/systemd/system ] || systemctl daemon-reload
    echo "Quantunnel is removed."
    echo "Your networks and keys are still in /etc/quantunnel; delete that directory and"
    echo "/var/lib/quantunnel to forget them."
    echo "The quantunnel group was kept; remove it with: groupdel quantunnel"
    exit 0
fi

[ $# -eq 0 ] || { echo "usage: $0 [--uninstall]" >&2; exit 2; }

for file in quantunnel systemd/quantunnel-daemon.service systemd/quantunnel@.service \
    sysusers.d/quantunnel.conf; do
    [ -f "$HERE/$file" ] || { echo "$HERE/$file is missing; run this from the unpacked release" >&2; exit 1; }
done

if [ -f "$HERE/quantunnel-app" ]; then
    for file in quantunnel.desktop quantunnel.svg quantunnel-tray.desktop; do
        [ -f "$HERE/desktop/$file" ] || { echo "Missing desktop/$file" >&2; exit 1; }
    done
fi

upgrade=no
[ ! -f "$UNITS/quantunnel-daemon.service" ] || upgrade=yes

# mkdir -p leaves a directory that already exists as it is; `install` would
# reset its owner and mode.
mkdir -p "$BIN"
install -m 0755 "$HERE/quantunnel" "$BIN/quantunnel"

# The desktop application is optional: a server has no use for it.
if [ -f "$HERE/quantunnel-app" ]; then
    install -m 0755 "$HERE/quantunnel-app" "$BIN/quantunnel-app"
    mkdir -p "$APPLICATIONS" "$ICONS"
    install -m 0644 "$HERE/desktop/quantunnel.desktop" "$APPLICATIONS/quantunnel.desktop"
    install -m 0644 "$HERE/desktop/quantunnel.svg" "$ICONS/quantunnel.svg"
    # The icon in the panel, from the next login on. Opening the
    # application starts it too.
    mkdir -p "$AUTOSTART"
    install -m 0644 "$HERE/desktop/quantunnel-tray.desktop" "$AUTOSTART/quantunnel-tray.desktop"
fi

mkdir -p "$UNITS" "$SYSUSERS"
install -m 0644 "$HERE/systemd/quantunnel-daemon.service" "$UNITS/quantunnel-daemon.service"
install -m 0644 "$HERE/systemd/quantunnel@.service" "$UNITS/quantunnel@.service"
install -m 0644 "$HERE/sysusers.d/quantunnel.conf" "$SYSUSERS/quantunnel.conf"

# The group whose members may use the daemon.
group_exists() {
    if command -v getent >/dev/null 2>&1; then
        getent group quantunnel >/dev/null
    else
        grep -q '^quantunnel:' /etc/group
    fi
}
if ! group_exists; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers "$SYSUSERS/quantunnel.conf"
    elif command -v groupadd >/dev/null 2>&1; then
        groupadd --system quantunnel
    else
        # BusyBox, as on Alpine.
        addgroup -S quantunnel
    fi
fi

echo "To grant daemon access to a trusted account, run sudo usermod -aG quantunnel USERNAME"

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$upgrade" = yes ]; then
        systemctl try-restart quantunnel-daemon.service
        systemctl try-restart 'quantunnel@*.service' || echo "Check the tunnel services after upgrade" >&2
        echo "Quantunnel is upgraded. Service enablement is unchanged."
    else
        systemctl enable --now quantunnel-daemon.service >/dev/null
        echo "Quantunnel is installed and its service is running."
    fi
else
    echo "Quantunnel is installed. This system has no systemd; start the service with:"
    echo "  sudo quantunnel daemon --group quantunnel"
fi

if [ -f "$HERE/quantunnel-app" ]; then
    echo "Open \"Quantunnel\" from your applications, or run: quantunnel-app"
else
    echo "Join a network with:  quantunnel net join <invite-file>"
fi
