#!/bin/sh
# Installs Quantunnel from an unpacked release archive, or removes it again.
#
#   sudo ./install.sh              install, start the service, and let you use it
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
if ! getent group quantunnel >/dev/null; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers "$SYSUSERS/quantunnel.conf"
    elif command -v groupadd >/dev/null 2>&1; then
        groupadd --system quantunnel
    else
        # BusyBox, as on Alpine.
        addgroup -S quantunnel
    fi
fi

# Whoever ran sudo is the person who wants to use it.
user="${SUDO_USER:-}"
added=
if [ -n "$user" ] && [ "$user" != root ] && id "$user" >/dev/null 2>&1; then
    if ! id -nG "$user" | tr ' ' '\n' | grep -qx quantunnel; then
        if command -v usermod >/dev/null 2>&1; then
            usermod -aG quantunnel "$user"
        else
            addgroup "$user" quantunnel
        fi
        added=yes
    fi
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable quantunnel-daemon.service >/dev/null 2>&1
    # Restarted, so that an upgrade runs the new program.
    systemctl restart quantunnel-daemon.service
    echo "Quantunnel is installed and its service is running."
else
    echo "Quantunnel is installed. This system has no systemd; start the service with:"
    echo "  sudo quantunnel daemon --group quantunnel"
fi

if [ -n "$added" ]; then
    echo "$user may now use it."
elif [ -z "$user" ] || [ "$user" = root ]; then
    echo "To let a user connect without sudo:  usermod -aG quantunnel <user>"
fi

if [ -f "$HERE/quantunnel-app" ]; then
    echo "Open \"Quantunnel\" from your applications, or run: quantunnel-app"
else
    echo "Join a network with:  quantunnel net join <invite-file>"
fi
