#!/usr/bin/env bash
# Checks the icon in the desktop's panel the way a panel uses it: over the
# session's D-Bus, against a real daemon.
#
# It needs no desktop and no privileges. The session bus is a private one,
# the daemon runs as the person running this, and a daemon without
# privileges can do everything but start a tunnel, which is itself one of
# the things checked: the icon must say that a connection could not be made.
#
#   scripts/tray-check.sh [directory with quantunnel and quantunnel-app]
#
# Needs: dbus-run-session, busctl, python3.
set -euo pipefail

BUILT="$(cd "${1:-target/debug}" && pwd)"
BINARY="$BUILT/quantunnel"
APP="$BUILT/quantunnel-app"

if [ -z "${TRAY_CHECK_INSIDE:-}" ]; then
    [ "$(id -u)" -ne 0 ] || {
        echo "run this as an ordinary user: as root the daemon would start the tunnel" >&2
        exit 1
    }

    for tool in dbus-run-session busctl python3; do
        command -v "$tool" >/dev/null || {
            echo "$tool is needed" >&2
            exit 1
        }
    done

    [ -x "$BINARY" ] && [ -x "$APP" ] || {
        echo "build first: cargo build --workspace" >&2
        exit 1
    }

    # A session bus of this check's own.
    TRAY_CHECK_INSIDE=1 exec dbus-run-session -- "$0" "$BUILT"
fi

WORK="$(mktemp -d)"
DAEMON_PID=
TRAY_PID=
WINDOW_PID=
CHECKS=0

cleanup() {
    for pid in $TRAY_PID $DAEMON_PID $WINDOW_PID; do
        kill "$pid" 2>/dev/null || true
    done

    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    [ ! -f "$WORK/tray.log" ] || sed 's/^/  tray: /' "$WORK/tray.log" >&2
    [ ! -f "$WORK/daemon.log" ] || tail -n 20 "$WORK/daemon.log" | sed 's/^/  daemon: /' >&2
    exit 1
}

pass() {
    CHECKS=$((CHECKS + 1))
    echo "ok   $*"
}

mkdir -m 700 "$WORK/run"
export XDG_RUNTIME_DIR="$WORK/run"

SOCKET="$WORK/control.sock"
ITEM=

net() { "$BINARY" net --socket "$SOCKET" "$@"; }

tray() { "$APP" --tray --socket "$SOCKET" "$@"; }

# The icon's name on the bus: the specification's, with the process in it.
find_item() {
    ITEM="$(busctl --user list --no-legend |
        awk -v pid="$TRAY_PID" '$1 ~ "^org.kde.StatusNotifierItem-" pid "-" { print $1; exit }')"
    [ -n "$ITEM" ]
}

property() {
    busctl --user get-property "$ITEM" /StatusNotifierItem org.kde.StatusNotifierItem "$1"
}

# The menu as lines of "<id> <enabled> <label>".
menu() {
    busctl --user --json=short call -- "$ITEM" /MenuBar com.canonical.dbusmenu \
        GetLayout iias 0 -1 0 | python3 -c '
import json, sys

def plain(value):
    # busctl wraps a variant as {"type": ..., "data": ...}.
    while isinstance(value, dict) and "data" in value:
        value = value["data"]
    return value

def walk(node):
    number, properties, children = plain(node)
    label = plain(properties.get("label", ""))
    if label:
        enabled = plain(properties.get("enabled", True))
        print(number, "yes" if enabled else "no", label)
    for child in children:
        walk(child)

walk(json.load(sys.stdin)["data"][1])
'
}

# The menu without the numbers: "<enabled> <label>".
lines() { menu | sed 's/^[0-9]* //'; }

# click <label>: what a panel sends when the person picks that line.
click() {
    local number
    number="$(menu | awk -v label="$1" '{ id = $1; $1 = $2 = ""; sub(/^  /, "") } $0 == label { print id; exit }')"
    [ -n "$number" ] || fail "the menu has no \"$1\":
$(menu)"
    busctl --user call "$ITEM" /MenuBar com.canonical.dbusmenu Event isvu \
        "$number" clicked s "" 0 >/dev/null
}

# title_becomes <text> <description>: waits, since the icon follows the
# daemon a moment behind.
title_becomes() {
    local seen=
    for _ in $(seq 1 60); do
        seen="$(property Title)"
        if [ "$seen" = "s \"Quantunnel: $1\"" ]; then
            pass "$2"
            return
        fi
        sleep 0.25
    done
    fail "$2: the title is $seen"
}

# menu_has <line> <description>
menu_has() {
    for _ in $(seq 1 40); do
        if lines | grep -qxF "$1"; then
            pass "$2"
            return
        fi
        sleep 0.25
    done
    fail "$2: expected \"$1\" in:
$(lines)"
}

# --- without a daemon -------------------------------------------------------

# Not through the function: the process to watch is the program's own.
"$APP" --tray --socket "$SOCKET" >"$WORK/tray.log" 2>&1 &
TRAY_PID=$!

for _ in $(seq 1 40); do
    find_item && break
    sleep 0.25
done
[ -n "$ITEM" ] || fail "the icon did not appear on the bus"
pass "the icon appears without a panel to register with"

title_becomes "The Quantunnel service is not running" "it says when the service is not running"
[ "$(property Id)" = 's "quantunnel"' ] || fail "the icon's id is $(property Id)"
[ "$(property IconPixmap | cut -d' ' -f2)" = 5 ] || fail "the icon is not offered in five sizes"
pass "it carries its own picture in five sizes"

[ "$(lines)" = "no The Quantunnel service is not running
yes Open Quantunnel
yes Hide this icon" ] || fail "the menu without a daemon is:
$(lines)"
pass "its menu then offers only the window"

tray || fail "a second icon did not end cleanly"
[ "$(busctl --user list --no-legend | grep -c '^org.kde.StatusNotifierItem-')" = 1 ] ||
    fail "a second start put a second icon on the bus"
pass "a second start leaves the one icon alone"

# --- with a daemon ----------------------------------------------------------

"$BINARY" daemon --dir "$WORK/networks" --socket "$SOCKET" --state "$WORK/daemon.json" \
    >"$WORK/daemon.log" 2>&1 &
DAEMON_PID=$!

title_becomes "Not connected" "it finds the service when it starts"
menu_has "no No networks yet. Open Quantunnel to join one." \
    "with no networks it says where to get one"

"$BINARY" server setup home_office --dir "$WORK/server" --endpoint 203.0.113.1 --no-start \
    >/dev/null
"$BINARY" invite "$WORK/server/home_office.toml" laptop --full-tunnel --kill-switch \
    --output "$WORK/laptop.invite" >/dev/null
net join "$WORK/laptop.invite" >/dev/null

# The menu protocol doubles an underscore that is meant as one.
menu_has "yes Connect to home__office" "a joined network appears in the menu"

click "Connect to home__office"
title_becomes "Could not connect to home_office" \
    "a click asks the daemon, and a connection that cannot be made is reported"
net list | grep -q "^home_office  *failed " || fail "the daemon does not report the failure:
$(net list)"
pass "the daemon saw the request the click made"
menu_has "yes Connect to home__office" "the network can be tried again"

net leave home_office >/dev/null
title_becomes "Not connected" "a network that is left is gone from the icon"

# --- the window -------------------------------------------------------------

# A stand-in for the open window: it listens where the window does, counts
# the times it is asked to show itself, and answers as the window would.
python3 - "$XDG_RUNTIME_DIR/quantunnel-app.sock" "$WORK/shown" <<'WINDOW' &
import socket, sys

listener = socket.socket(socket.AF_UNIX)
listener.bind(sys.argv[1])
listener.listen()

while True:
    caller, _ = listener.accept()
    if caller.recv(16) == b"show\n":
        with open(sys.argv[2], "a") as shown:
            shown.write("shown\n")
        caller.sendall(b"show\n")
    caller.close()
WINDOW
WINDOW_PID=$!

for _ in $(seq 1 40); do
    [ -S "$XDG_RUNTIME_DIR/quantunnel-app.sock" ] && break
    sleep 0.25
done

# shown_times <count> <description>
shown_times() {
    for _ in $(seq 1 40); do
        if [ "$(wc -l <"$WORK/shown" 2>/dev/null || echo 0)" = "$1" ]; then
            pass "$2"
            return
        fi
        sleep 0.25
    done
    fail "$2: the window was asked $(wc -l <"$WORK/shown" 2>/dev/null || echo 0) times"
}

# No display is offered: a start that tried to open a window would fail.
env -u DISPLAY -u WAYLAND_DISPLAY "$APP" --socket "$SOCKET" ||
    fail "starting the application while its window is open did not end cleanly"
shown_times 1 "starting the application again brings the open window to the front"

click "Open Quantunnel"
shown_times 2 "\"Open Quantunnel\" in the menu does the same"

busctl --user call "$ITEM" /StatusNotifierItem org.kde.StatusNotifierItem Activate ii 0 0
shown_times 3 "and so does a click on the icon"

kill "$WINDOW_PID"
wait "$WINDOW_PID" 2>/dev/null || true
WINDOW_PID=

# --- going away -------------------------------------------------------------

kill "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=
title_becomes "The Quantunnel service is not running" "it notices the service stopping"

click "Hide this icon"
for _ in $(seq 1 40); do
    kill -0 "$TRAY_PID" 2>/dev/null || break
    sleep 0.25
done
! kill -0 "$TRAY_PID" 2>/dev/null || fail "\"Hide this icon\" left the process running"
wait "$TRAY_PID" || fail "the icon did not end cleanly when hidden"
TRAY_PID=
! find_item || fail "a hidden icon is still on the bus"
pass "\"Hide this icon\" takes it off the bus and ends the process"

echo
echo "all $CHECKS checks passed"
