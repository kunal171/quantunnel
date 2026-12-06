#!/usr/bin/env bash
# End-to-end test of the quantunnel binary with real TUN interfaces, routes,
# and nftables, inside throwaway network namespaces.
#
#   cargo build && scripts/e2e.sh [path-to-quantunnel]
#
# Run as root it isolates itself in new network and mount namespaces. Run as
# an ordinary user it also creates a user namespace, where that is permitted,
# so it needs no privileges. Nothing on the host is changed either way.
#
# Exits nonzero on the first failed check.

set -Eeuo pipefail

BINARY="$(realpath "${1:-target/debug/quantunnel}")"

if [ -z "${QUANTUNNEL_E2E_INNER:-}" ]; then
    flags=(--net --mount)
    [ "$(id -u)" -eq 0 ] || flags+=(--user --map-root-user)

    exec env QUANTUNNEL_E2E_INNER=1 unshare "${flags[@]}" "$0" "$BINARY"
fi

SERVER_NS=qtun-server
CLIENT_NS=qtun-client
SERVER_OUTER=192.168.77.1
CLIENT_OUTER=192.168.77.2
SERVER_OUTER6=fd00:77::1
CLIENT_OUTER6=fd00:77::2
SERVER_INNER=10.210.0.1
CLIENT_INNER=10.210.0.2
PORT=51820

WORK="$(mktemp -d)"
SERVER_PID=
CLIENT_CONFIG="$WORK/client.toml"
CLIENT_PID=
NOTIFY_PID=
NOTIFY_SOCK=
WATCHDOG_USEC_E2E=
CHECKS=0

cleanup() {
    [ -z "$CLIENT_PID" ] || kill -KILL "$CLIENT_PID" 2>/dev/null || true
    [ -z "$SERVER_PID" ] || kill -KILL "$SERVER_PID" 2>/dev/null || true
    [ -z "$NOTIFY_PID" ] || kill -KILL "$NOTIFY_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

show_logs() {
    for log in "$WORK"/*.log; do
        echo "--- $(basename "$log")" >&2
        tail -n 20 "$log" >&2
    done
}

fail() {
    echo "FAIL: $*" >&2
    show_logs
    exit 1
}

trap 'echo "FAIL: command failed at line $LINENO" >&2; show_logs' ERR

pass() {
    CHECKS=$((CHECKS + 1))
    echo "ok   $*"
}

server() { nsenter --net="/run/netns/$SERVER_NS" "$@"; }
client() { nsenter --net="/run/netns/$CLIENT_NS" "$@"; }

# reaches <description> <address>: one echo request must be answered.
reaches() {
    client ping -c 1 -W 1 "$2" >/dev/null 2>&1 || fail "$1: $2 should be reachable"
    pass "$1"
}

# blocked <description> <address>: one echo request must go unanswered.
blocked() {
    if client ping -c 1 -W 1 "$2" >/dev/null 2>&1; then
        fail "$1: $2 should not be reachable"
    fi
    pass "$1"
}

# Waits until the tunnel carries a packet, or fails.
wait_for_tunnel() {
    for _ in $(seq 1 40); do
        if client ping -c 1 -W 1 "$SERVER_INNER" >/dev/null 2>&1; then
            pass "$1"
            return
        fi
        sleep 0.25
    done
    fail "$1: no reply through the tunnel"
}

wait_for_exit() {
    for _ in $(seq 1 40); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.25
    done
    fail "process $1 did not stop"
}

has_table() { client nft list table inet "$1" >/dev/null 2>&1; }

# status_says <config> <pattern> <description>: `quantunnel status` on the
# configuration must print a line matching the pattern.
status_says() {
    local printed
    printed="$("$BINARY" status "$WORK/$1")" || fail "$3: quantunnel status failed"
    echo "$printed" | grep -q "$2" || fail "$3: expected '$2' in:
$printed"
    pass "$3"
}

# wait_for_notification <line> <description>: the service manager stand-in
# must have received exactly this sd_notify line.
wait_for_notification() {
    for _ in $(seq 1 40); do
        if grep -qx "$1" "$WORK/notify.log"; then
            pass "$2"
            return
        fi
        sleep 0.25
    done
    fail "$2: $1 was not received"
}

write_client_config() {
    cat >"$WORK/client.toml" <<EOF
[interface]
role        = "client"
address     = "$CLIENT_INNER/24"
private_key = "client.key"
status_socket = "$WORK/client-status.sock"

[peer]
public_key  = "server.pub"
endpoint    = "$SERVER_OUTER:$PORT"
allowed_ips = ["0.0.0.0/0"]

[client]
full_tunnel = true
$1
EOF
}

start_client() {
    # Not through client(): a function in the background runs in a subshell,
    # and the signal must reach the tunnel process itself. An empty
    # NOTIFY_SOCKET or WATCHDOG_USEC is the same as none.
    nsenter --net="/run/netns/$CLIENT_NS" \
        env NOTIFY_SOCKET="$NOTIFY_SOCK" WATCHDOG_USEC="$WATCHDOG_USEC_E2E" \
        "$BINARY" up "$CLIENT_CONFIG" \
        >>"$WORK/client.log" 2>&1 &
    CLIENT_PID=$!
}

stop_client() {
    kill -"$1" "$CLIENT_PID"
    wait_for_exit "$CLIENT_PID"
    wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=
}

# --- namespaces -------------------------------------------------------------

# `ip netns` keeps its namespaces under /run/netns, which an unprivileged
# user cannot create on the host. This /run is private to the script.
mount -t tmpfs tmpfs /run

ip netns add "$SERVER_NS"
ip netns add "$CLIENT_NS"
ip link add qtun-veth-s netns "$SERVER_NS" type veth peer name qtun-veth-c netns "$CLIENT_NS"

server ip link set lo up
server ip addr add "$SERVER_OUTER/24" dev qtun-veth-s
server ip addr add "$SERVER_OUTER6/64" dev qtun-veth-s nodad
server ip link set qtun-veth-s up

client ip link set lo up
client ip addr add "$CLIENT_OUTER/24" dev qtun-veth-c
client ip addr add "$CLIENT_OUTER6/64" dev qtun-veth-c nodad
client ip link set qtun-veth-c up

# --- keys and configuration -------------------------------------------------

"$BINARY" keygen "$WORK/server.key" "$WORK/server.pub" >/dev/null
"$BINARY" keygen "$WORK/client.key" "$WORK/client.pub" >/dev/null

cat >"$WORK/server.toml" <<EOF
[interface]
role        = "server"
address     = "$SERVER_INNER/24"
private_key = "server.key"
listen      = "$SERVER_OUTER:$PORT"
status_socket = "$WORK/server-status.sock"

[[peer]]
name        = "client"
public_key  = "client.pub"
allowed_ips = ["$CLIENT_INNER/32"]
EOF

write_client_config "kill_switch = true"
"$BINARY" check "$WORK/server.toml" >/dev/null
"$BINARY" check "$WORK/client.toml" >/dev/null
pass "both configurations pass quantunnel check"

# --- before the tunnel ------------------------------------------------------

reaches "IPv4 to the server's outer address works before the tunnel" "$SERVER_OUTER"
reaches "IPv6 to the server's outer address works before the tunnel" "$SERVER_OUTER6"

nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/server.toml" \
    >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

# --- kill switch ------------------------------------------------------------

start_client
wait_for_tunnel "the tunnel comes up with the kill switch on"
has_table quantunnel_killswitch || fail "the kill switch table is missing"
pass "the kill switch table is installed"

# --- status socket ----------------------------------------------------------

status_says client.toml "^role       client$" "quantunnel status reaches the client"
status_says client.toml "^peer       server .*, established at $SERVER_OUTER:$PORT$" \
    "the client reports its session with the server"
status_says server.toml "^peer       client .*, established at $CLIENT_OUTER:" \
    "the server reports the peer and the address it heard it from"
status_says server.toml "^handshakes 0 pending$" "the server reports no pending handshakes"
# wait_for_tunnel pinged through the tunnel, so both ends have carried packets.
status_says client.toml "^           sent [1-9][0-9]* packets* (.*), received [1-9][0-9]* packets* (.*), 0 rekeys, handshake .* ago, heard .* ago$" \
    "the client reports the packets it carried"
status_says server.toml "^           sent [1-9][0-9]* packets* (.*), received [1-9][0-9]* packets* (.*), 0 rekeys" \
    "the server reports the packets it carried for the peer"
"$BINARY" status --json "$WORK/server.toml" | grep -q '"pending_handshakes": 0' ||
    fail "status --json should print the report as JSON"
pass "quantunnel status --json prints JSON"
blocked "the kill switch blocks IPv4 outside the tunnel" "$SERVER_OUTER"
blocked "the kill switch blocks IPv6" "$SERVER_OUTER6"

stop_client KILL
has_table quantunnel_killswitch || fail "the kill switch disappeared with the killed client"
pass "the kill switch survives SIGKILL"
blocked "IPv4 stays blocked after the client is killed" "$SERVER_OUTER"
blocked "IPv6 stays blocked after the client is killed" "$SERVER_OUTER6"

start_client
wait_for_tunnel "a new client replaces the stale kill switch and reconnects"
blocked "IPv4 outside the tunnel is still blocked" "$SERVER_OUTER"
status_says client.toml "^role       client$" \
    "a new client replaces the stale status socket of the killed one"

stop_client TERM
has_table quantunnel_killswitch && fail "a clean stop left the kill switch behind"
pass "a clean stop removes the kill switch"
reaches "IPv4 works again after a clean stop" "$SERVER_OUTER"
reaches "IPv6 works again after a clean stop" "$SERVER_OUTER6"
client ip route show | grep -q "0.0.0.0/1" && fail "a clean stop left full-tunnel routes behind"
pass "a clean stop removes the full-tunnel routes"
[ -e "$WORK/client-status.sock" ] && fail "a clean stop left the status socket behind"
pass "a clean stop removes the status socket"

# --- quantunnel kill-switch off ---------------------------------------------

start_client
wait_for_tunnel "the tunnel comes up again"
stop_client KILL
blocked "the host is closed after another kill" "$SERVER_OUTER"
client "$BINARY" kill-switch off | grep -q "kill switch removed" ||
    fail "kill-switch off did not report a removal"
pass "quantunnel kill-switch off removes a stale kill switch"
reaches "IPv4 works after kill-switch off" "$SERVER_OUTER"
client "$BINARY" kill-switch off | grep -q "no kill switch is installed" ||
    fail "kill-switch off should report that nothing is installed"
pass "quantunnel kill-switch off is harmless when nothing is installed"

# --- allow_lan --------------------------------------------------------------

write_client_config "kill_switch = true
allow_lan = true"
start_client
wait_for_tunnel "the tunnel comes up with allow_lan"
reaches "allow_lan keeps a private network reachable" "$SERVER_OUTER"
blocked "allow_lan does not open IPv6" "$SERVER_OUTER6"
stop_client TERM

# --- IPv6 block without a kill switch ---------------------------------------

write_client_config ""
start_client
wait_for_tunnel "the tunnel comes up without a kill switch"
has_table quantunnel_ipv6 || fail "the IPv6 block table is missing"
has_table quantunnel_killswitch && fail "a kill switch was installed without being asked for"
blocked "a full tunnel blocks IPv6 by default" "$SERVER_OUTER6"
reaches "without a kill switch the server's outer address stays reachable" "$SERVER_OUTER"
stop_client TERM
has_table quantunnel_ipv6 && fail "a clean stop left the IPv6 block behind"
reaches "IPv6 works again after the tunnel stops" "$SERVER_OUTER6"

write_client_config "block_ipv6 = false"
start_client
wait_for_tunnel "the tunnel comes up with block_ipv6 = false"
reaches "block_ipv6 = false leaves IPv6 alone" "$SERVER_OUTER6"
stop_client TERM

# --- reload -----------------------------------------------------------------

# wait_for_log <file> <pattern> <description>: the line must appear.
wait_for_log() {
    for _ in $(seq 1 40); do
        if grep -q "$2" "$WORK/$1"; then
            pass "$3"
            return
        fi
        sleep 0.25
    done
    fail "$3: no line matching '$2' in $1"
}

# write_server_peers <peer sections>: rewrites the server's configuration.
write_server_peers() {
    cat >"$WORK/server.toml" <<EOF
[interface]
role        = "server"
address     = "$SERVER_INNER/24"
private_key = "server.key"
listen      = "$SERVER_OUTER:$PORT"
status_socket = "$WORK/server-status.sock"
$1
EOF
}

CLIENT_PEER="
[[peer]]
name        = \"client\"
public_key  = \"client.pub\"
allowed_ips = [\"$CLIENT_INNER/32\"]"
OTHER_PEER="
[[peer]]
name        = \"other\"
public_key  = \"other.pub\"
allowed_ips = [\"10.210.0.9/32\"]"

"$BINARY" keygen "$WORK/other.key" "$WORK/other.pub" >/dev/null

write_client_config ""
start_client
wait_for_tunnel "the tunnel comes up before the reloads"

# A second peer appears; the connected one must not notice.
write_server_peers "$CLIENT_PEER$OTHER_PEER"
kill -HUP "$SERVER_PID"
wait_for_log server.log "reloaded: 1 added, 0 removed, 0 replaced, 0 renamed, 1 unchanged" \
    "SIGHUP adds a peer to the running server"
reaches "the connected peer keeps its session through a reload" "$SERVER_INNER"
status_says server.toml "^peer       other .*, handshaking$" "the new peer is in the status report"

# A configuration that is not valid changes nothing.
write_server_peers "$CLIENT_PEER
[[peer]]
name        = \"other\"
public_key  = \"other.pub\"
allowed_ips = [\"$CLIENT_INNER/32\"]"
kill -HUP "$SERVER_PID"
wait_for_log server.log "reload failed; nothing was changed: peer\[1\].allowed_ips" \
    "a reload with an invalid configuration is refused and says why"
reaches "the tunnel is untouched by the refused reload" "$SERVER_INNER"

# The connected peer is revoked.
write_server_peers "$OTHER_PEER"
kill -HUP "$SERVER_PID"
wait_for_log server.log "reloaded: 0 added, 1 removed, 0 replaced, 0 renamed, 1 unchanged" \
    "SIGHUP removes a peer from the running server"
blocked "a removed peer is cut off at once" "$SERVER_INNER"

# A client has nothing to reload, and SIGHUP must not end it.
kill -HUP "$CLIENT_PID"
wait_for_log client.log "reload ignored" "a client survives SIGHUP and says it changes nothing"
kill -0 "$CLIENT_PID" || fail "the client died on SIGHUP"
stop_client TERM

# Enrolled again, it connects again. The other peer only gets a new name,
# which also makes this reload's log line different from the first one.
write_server_peers "$CLIENT_PEER${OTHER_PEER/\"other\"/\"spare\"}"
kill -HUP "$SERVER_PID"
wait_for_log server.log "reloaded: 1 added, 0 removed, 0 replaced, 1 renamed, 0 unchanged" \
    "SIGHUP enrols the peer again and renames another"
status_says server.toml "^peer       spare .*, handshaking$" "the renamed peer has its new name"
start_client
wait_for_tunnel "a peer that was added back connects"
stop_client TERM

# --- invites ----------------------------------------------------------------

# One command on the server, one on the device, no key or configuration
# written by hand.
"$BINARY" invite "$WORK/server.toml" phone --endpoint "$SERVER_OUTER:$PORT" \
    --network office --output "$WORK/phone.invite" >/dev/null
[ "$(stat -c %a "$WORK/phone.invite")" = 600 ] || fail "the invite file is not private"
pass "quantunnel invite adds a device and writes a private invite file"

kill -HUP "$SERVER_PID"
wait_for_log server.log "reloaded: 1 added, 0 removed, 0 replaced, 0 renamed, 2 unchanged" \
    "the running server takes the invited device on when reloaded"

"$BINARY" join "$WORK/phone.invite" --dir "$WORK/phone" >/dev/null
"$BINARY" check "$WORK/phone/office.toml" >/dev/null
pass "quantunnel join writes a configuration that passes check"

CLIENT_CONFIG="$WORK/phone/office.toml"
start_client
wait_for_tunnel "a device connects with nothing but its invite"
status_says server.toml "^peer       phone .*, established at $CLIENT_OUTER:" \
    "the server knows the invited device by name"

"$BINARY" revoke "$WORK/server.toml" phone >/dev/null
kill -HUP "$SERVER_PID"
wait_for_log server.log "reloaded: 0 added, 1 removed, 0 replaced, 0 renamed, 2 unchanged" \
    "quantunnel revoke and a reload remove the device"
blocked "a revoked device is cut off" "$SERVER_INNER"
stop_client TERM
CLIENT_CONFIG="$WORK/client.toml"

# --- readiness notification -------------------------------------------------

if command -v python3 >/dev/null; then
    NOTIFY_SOCK="$WORK/notify.sock"
    : >"$WORK/notify.log"

    # A stand-in for systemd: receives sd_notify datagrams and writes them down.
    python3 - "$NOTIFY_SOCK" "$WORK/notify.log" <<'PY' &
import socket, sys
listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
listener.bind(sys.argv[1])
with open(sys.argv[2], "a", buffering=1) as log:
    while True:
        log.write(listener.recv(4096).decode(errors="replace"))
PY
    NOTIFY_PID=$!
    for _ in $(seq 1 40); do
        [ -S "$NOTIFY_SOCK" ] && break
        sleep 0.05
    done
    [ -S "$NOTIFY_SOCK" ] || fail "the notification listener did not start"

    write_client_config ""
    WATCHDOG_USEC_E2E=1000000
    start_client
    wait_for_tunnel "the tunnel comes up with a notification socket"
    wait_for_notification "READY=1" "the client reports READY=1 once it has a session"
    wait_for_notification "STATUS=connected to $SERVER_OUTER:$PORT" \
        "the client reports whom it is connected to"
    wait_for_notification "WATCHDOG=1" "the client feeds a one-second watchdog"
    stop_client TERM
    wait_for_notification "STOPPING=1" "the client reports STOPPING=1 on a clean stop"

    kill "$NOTIFY_PID"
    NOTIFY_PID=
    NOTIFY_SOCK=
    WATCHDOG_USEC_E2E=
else
    echo "skip readiness notification: python3 is not installed"
fi

echo "all $CHECKS checks passed"
