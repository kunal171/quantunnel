#!/usr/bin/env bash
# Runs the shipped systemd unit under a real systemd, as a server on
# loopback, and checks what the unit promises.
#
#   sudo scripts/systemd-check.sh [path-to-quantunnel]
#
# Unlike scripts/e2e.sh this changes the host: it installs the binary to
# /usr/local/bin, the unit to /etc/systemd/system, and a configuration to
# /etc/quantunnel, and removes them again. It is meant for CI and for a
# machine you are setting up anyway, and refuses to overwrite an existing
# installation.

set -Eeuo pipefail

BINARY="$(realpath "${1:-target/debug/quantunnel}")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=selfcheck
UNIT="quantunnel@$NAME.service"
INSTALLED_BINARY=/usr/local/bin/quantunnel
INSTALLED_UNIT=/etc/systemd/system/quantunnel@.service
CONFIG_DIR=/etc/quantunnel
SOCKET="/run/quantunnel/$NAME.sock"
CHECKS=0

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running here" >&2; exit 1; }

for path in "$INSTALLED_BINARY" "$INSTALLED_UNIT" "$CONFIG_DIR" /run/quantunnel; do
    [ ! -e "$path" ] || { echo "$path already exists; not touching it" >&2; exit 1; }
done

cleanup() {
    systemctl stop "$UNIT" 2>/dev/null || true
    rm -f "$INSTALLED_BINARY" "$INSTALLED_UNIT"
    rm -rf "$CONFIG_DIR" /run/quantunnel
    systemctl daemon-reload
    systemctl reset-failed "$UNIT" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    systemctl status "$UNIT" --no-pager >&2 || true
    journalctl -u "$UNIT" --no-pager -n 30 >&2 || true
    exit 1
}
trap 'fail "command failed at line $LINENO"' ERR

pass() {
    CHECKS=$((CHECKS + 1))
    echo "ok   $*"
}

property() { systemctl show "$UNIT" --property "$1" --value; }

# --- install -----------------------------------------------------------------

install -m 0755 "$BINARY" "$INSTALLED_BINARY"
install -m 0644 "$ROOT/packaging/systemd/quantunnel@.service" "$INSTALLED_UNIT"
install -d -m 0700 "$CONFIG_DIR"

quantunnel keygen "$CONFIG_DIR/server.key" "$CONFIG_DIR/server.pub" >/dev/null
quantunnel keygen "$CONFIG_DIR/peer.key" "$CONFIG_DIR/peer.pub" >/dev/null

cat >"$CONFIG_DIR/$NAME.toml" <<TOML
[interface]
role          = "server"
name          = "qtuncheck"
address       = "10.213.77.1/24"
private_key   = "server.key"
listen        = "127.0.0.1:51877"
status_socket = "$SOCKET"

[[peer]]
name        = "peer"
public_key  = "peer.pub"
allowed_ips = ["10.213.77.2/32"]
TOML

systemctl daemon-reload

# --- the unit file -----------------------------------------------------------

problems="$(systemd-analyze verify "$UNIT" 2>&1 | grep -F "quantunnel@" || true)"
[ -z "$problems" ] || fail "systemd-analyze verify: $problems"
pass "systemd accepts the unit file"

[ "$(property Type)" = notify ] || fail "the unit is not Type=notify"
[ "$(property TimeoutStartUSec)" = infinity ] ||
    fail "the unit has a start timeout: $(property TimeoutStartUSec)"
pass "the unit has no start timeout, so a waiting client keeps its kill switch"

# --- start -------------------------------------------------------------------

systemctl start "$UNIT" || fail "the unit did not start"
[ "$(systemctl is-active "$UNIT")" = active ] || fail "the unit is not active"
pass "the unit starts and reports ready under its sandbox"

ip link show qtuncheck >/dev/null 2>&1 || fail "the tunnel interface is missing"
pass "the tunnel interface exists"

status_line="$(property StatusText)"
[[ "$status_line" == *"0 of 1 peers connected"* ]] || fail "unexpected status line: $status_line"
pass "systemctl shows the tunnel's status line"

[ "$(stat -c %a "$SOCKET")" = 600 ] || fail "the status socket has mode $(stat -c %a "$SOCKET")"
pass "the status socket is private to its owner"

report="$(quantunnel status "$CONFIG_DIR/$NAME.toml")"
[[ "$report" == *"role       server"* ]] || fail "quantunnel status did not report the server"
pass "quantunnel status reads the running service"

[ "$(property WatchdogUSec)" != 0 ] || fail "the watchdog is off"
pass "the watchdog is armed"

# --- reload ------------------------------------------------------------------

quantunnel keygen "$CONFIG_DIR/second.key" "$CONFIG_DIR/second.pub" >/dev/null
cat >>"$CONFIG_DIR/$NAME.toml" <<TOML

[[peer]]
name        = "second"
public_key  = "second.pub"
allowed_ips = ["10.213.77.3/32"]
TOML

systemctl reload "$UNIT" || fail "systemctl reload failed"

reloaded=
for _ in $(seq 1 40); do
    report="$(quantunnel status "$CONFIG_DIR/$NAME.toml")"
    if [[ "$report" == *"peer       second "* ]]; then
        reloaded=yes
        break
    fi
    sleep 0.25
done
[ -n "$reloaded" ] || fail "the peer added to the configuration did not appear after a reload"
[ "$(systemctl is-active "$UNIT")" = active ] || fail "the unit is not active after a reload"
pass "systemctl reload adds a peer without restarting the service"

status_line="$(property StatusText)"
[[ "$status_line" == *"0 of 2 peers connected"* ]] || fail "unexpected status line: $status_line"
pass "the status line counts the new peer"

# --- stop --------------------------------------------------------------------

systemctl stop "$UNIT"
[ "$(systemctl is-active "$UNIT" || true)" = inactive ] ||
    fail "the unit is $(systemctl is-active "$UNIT" || true) after stop"
pass "the unit stops cleanly"

ip link show qtuncheck >/dev/null 2>&1 && fail "the tunnel interface outlived the service"
[ ! -e "$SOCKET" ] || fail "the status socket outlived the service"
pass "nothing is left behind"

trap - ERR
echo "all $CHECKS checks passed"
