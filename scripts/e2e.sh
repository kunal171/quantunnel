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
SERVER_INNER6=fd00:210::1
CLIENT_INNER6=fd00:210::2
PORT=51820

WORK="$(mktemp -d)"
SERVER_PID=
SECOND_SERVER_PID=
CLIENT_CONFIG="$WORK/client.toml"
CLIENT_PID=
NOTIFY_PID=
NOTIFY_SOCK=
DAEMON_PID=
WATCHDOG_USEC_E2E=
CHECKS=0

cleanup() {
    [ -z "$CLIENT_PID" ] || kill -KILL "$CLIENT_PID" 2>/dev/null || true
    [ -z "$SERVER_PID" ] || kill -KILL "$SERVER_PID" 2>/dev/null || true
    [ -z "$SECOND_SERVER_PID" ] || kill -KILL "$SECOND_SERVER_PID" 2>/dev/null || true
    [ -z "$NOTIFY_PID" ] || kill -KILL "$NOTIFY_PID" 2>/dev/null || true
    [ -z "$DAEMON_PID" ] || kill -KILL "$DAEMON_PID" 2>/dev/null || true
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

# Count DNS packets at the far end of the physical link. A send error
# alone cannot tell us whether anything actually crossed the link.
check_outer_dns() {
    local expected="$1" description="$2" rules
    # A query for the A record of probe.test, sent directly to the host
    # whose UDP tunnel port must remain reachable through the kill switch.
    client bash -c 'printf "\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x04test\x00\x00\x01\x00\x01" >"/dev/udp/$1/53"' \
        bash "$SERVER_OUTER" 2>/dev/null || [ "$expected" = blocked ] || fail "$description: send failed"
    sleep 0.2
    rules="$(server nft list chain inet dns_probe incoming)"
    # The initial control query is the only packet until the final control.
    local count=1
    if [ "$expected" = after ]; then count=2; fi
    [[ "$rules" == *"counter packets $count bytes "* ]] || fail "$description: $rules"
    pass "$description"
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
address6    = "$CLIENT_INNER6/64"
private_key = "client.key"
status_socket = "$WORK/client-status.sock"

[peer]
public_key  = "server.pub"
endpoint    = "$SERVER_OUTER:$PORT"
allowed_ips = ["0.0.0.0/0", "$SERVER_INNER6/128"]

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
address6    = "$SERVER_INNER6/64"
private_key = "server.key"
listen      = "$SERVER_OUTER:$PORT"
status_socket = "$WORK/server-status.sock"
mtu         = 1400

[[peer]]
name        = "client"
public_key  = "client.pub"
allowed_ips = ["$CLIENT_INNER/32", "$CLIENT_INNER6/128"]
EOF

write_client_config "kill_switch = true"
"$BINARY" check "$WORK/server.toml" >/dev/null
"$BINARY" check "$WORK/client.toml" >/dev/null
pass "both configurations pass quantunnel check"

# --- before the tunnel ------------------------------------------------------

reaches "IPv4 to the server's outer address works before the tunnel" "$SERVER_OUTER"
reaches "IPv6 to the server's outer address works before the tunnel" "$SERVER_OUTER6"

server nft -f - <<EOF
table inet dns_probe {
    chain incoming {
        type filter hook input priority 0; policy accept;
        iifname "qtun-veth-s" ip daddr $SERVER_OUTER udp dport 53 counter
    }
}
EOF
check_outer_dns before "a DNS query crosses the physical link before connecting"

# The server already has an administrator-supplied host route. Connecting
# and disconnecting must leave it intact.
client ip -4 route add "$SERVER_OUTER/32" dev qtun-veth-c proto static

nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/server.toml" \
    >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

# --- kill switch ------------------------------------------------------------

start_client
wait_for_tunnel "the tunnel comes up with the kill switch on"
has_table quantunnel_killswitch || fail "the kill switch table is missing"
pass "the kill switch table is installed"

# --- packet size ------------------------------------------------------------

link="$(client ip link show qtun0)"
[[ "$link" == *" mtu 1380 "* ]] || fail "the client's interface does not have the default size: $link"
link="$(server ip link show qtun0)"
[[ "$link" == *" mtu 1400 "* ]] || fail "the server's interface does not have the configured size: $link"
pass "the interface carries the default packet size, or the configured one"

# 1352 bytes of data, 8 of ICMP and 20 of IPv4 are exactly 1380, and may not
# be fragmented.
client ping -c 1 -W 2 -M do -s 1352 "$SERVER_INNER" >/dev/null 2>&1 ||
    fail "a packet of exactly the tunnel's size did not cross it"
pass "a packet of exactly the tunnel's size crosses it whole"
if client ping -c 1 -W 1 -M do -s 1353 "$SERVER_INNER" >/dev/null 2>&1; then
    fail "a packet larger than the tunnel's size crossed it unfragmented"
fi
pass "a larger one is refused before it is sent"

# --- IPv6 inside the tunnel -------------------------------------------------

# Into a variable first: a grep that stops at its first match would end the
# command that feeds it, and the pipeline would count as failed.
addresses="$(client ip -6 address show dev qtun0)"
[[ "$addresses" == *"inet6 $CLIENT_INNER6/64"* ]] ||
    fail "the client's interface has no IPv6 address: $addresses"
addresses="$(server ip -6 address show dev qtun0)"
[[ "$addresses" == *"inet6 $SERVER_INNER6/64"* ]] ||
    fail "the server's interface has no IPv6 address: $addresses"
pass "both interfaces have their IPv6 address"
reaches "IPv6 crosses the tunnel, with the kill switch on" "$SERVER_INNER6"
# 1232 bytes of data, 8 of ICMPv6 and 40 of IPv6 are 1280: what every IPv6
# path must carry whole.
client ping -6 -c 1 -W 2 -M do -s 1232 "$SERVER_INNER6" >/dev/null 2>&1 ||
    fail "an IPv6 packet of 1280 bytes did not cross the tunnel"
pass "an IPv6 packet of the smallest size every path must carry crosses it whole"
# The server gives the address to this peer alone: a packet that claims
# another source is dropped at the server, so nothing answers.
client ip -6 address add fd00:210::66/64 dev qtun0 nodad
if client ping -6 -c 1 -W 1 -I fd00:210::66 "$SERVER_INNER6" >/dev/null 2>&1; then
    fail "the server answered an IPv6 address the peer does not own"
fi
client ip -6 address del fd00:210::66/64 dev qtun0
pass "an IPv6 source the peer does not own is dropped by the server"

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
check_outer_dns blocked "direct DNS is blocked while connected"

stop_client KILL
has_table quantunnel_killswitch || fail "the kill switch disappeared with the killed client"
pass "the kill switch survives SIGKILL"
blocked "IPv4 stays blocked after the client is killed" "$SERVER_OUTER"
blocked "IPv6 stays blocked after the client is killed" "$SERVER_OUTER6"
check_outer_dns blocked "direct DNS stays blocked after SIGKILL"

start_client
wait_for_tunnel "a new client replaces the stale kill switch and reconnects"
blocked "IPv4 outside the tunnel is still blocked" "$SERVER_OUTER"
check_outer_dns blocked "direct DNS stays blocked after reconnecting"
status_says client.toml "^role       client$" \
    "a new client replaces the stale status socket of the killed one"

stop_client TERM
has_table quantunnel_killswitch && fail "a clean stop left the kill switch behind"
pass "a clean stop removes the kill switch"
reaches "IPv4 works again after a clean stop" "$SERVER_OUTER"
reaches "IPv6 works again after a clean stop" "$SERVER_OUTER6"
check_outer_dns after "direct DNS works after a clean stop"
server nft delete table inet dns_probe
client ip route show | grep -q "0.0.0.0/1" && fail "a clean stop left full-tunnel routes behind"
pass "a clean stop removes the full-tunnel routes"
client ip -4 route show exact "$SERVER_OUTER/32" proto static | grep -q "dev qtun-veth-c" ||
    fail "a clean stop removed the pre-existing server route"
pass "a clean stop preserves the pre-existing server route"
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
reaches "the block lets the tunnel's own IPv6 through" "$SERVER_INNER6"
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
address6    = "$SERVER_INNER6/64"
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
allowed_ips = [\"$CLIENT_INNER/32\", \"$CLIENT_INNER6/128\"]"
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

# Nobody tells the server: it sees that its file has changed.
wait_for_log server.log "reloaded: 1 added, 0 removed, 0 replaced, 0 renamed, 2 unchanged" \
    "the running server takes the invited device on by itself"

"$BINARY" join "$WORK/phone.invite" --dir "$WORK/phone" >/dev/null
"$BINARY" check "$WORK/phone/office.toml" >/dev/null
pass "quantunnel join writes a configuration that passes check"

CLIENT_CONFIG="$WORK/phone/office.toml"
start_client
wait_for_tunnel "a device connects with nothing but its invite"
status_says server.toml "^peer       phone .*, established at $CLIENT_OUTER:" \
    "the server knows the invited device by name"

"$BINARY" revoke "$WORK/server.toml" phone >/dev/null
wait_for_log server.log "reloaded: 0 added, 1 removed, 0 replaced, 0 renamed, 2 unchanged" \
    "quantunnel revoke removes the device from the running server"
blocked "a revoked device is cut off" "$SERVER_INNER"
stop_client TERM
CLIENT_CONFIG="$WORK/client.toml"

# --- daemon -----------------------------------------------------------------

# The service a desktop application talks to: it holds the privileges, and
# every step below is a request on its socket.
DAEMON_SOCK="$WORK/daemon-run/control.sock"
net() { "$BINARY" net --socket "$DAEMON_SOCK" "$@"; }

# net_says <pattern> <description> <net arguments...>
net_says() {
    local pattern="$1" description="$2" printed
    shift 2
    printed="$(net "$@")" || fail "$description: quantunnel net $* failed"
    echo "$printed" | grep -q "$pattern" || fail "$description: expected '$pattern' in:
$printed"
    pass "$description"
}

start_daemon() {
    nsenter --net="/run/netns/$CLIENT_NS" \
        "$BINARY" daemon --dir "$WORK/daemon-networks" --socket "$DAEMON_SOCK" \
        --state "$WORK/daemon-state/daemon.json" \
        >>"$WORK/daemon.log" 2>&1 &
    DAEMON_PID=$!
    for _ in $(seq 1 40); do
        [ -S "$DAEMON_SOCK" ] && return
        sleep 0.05
    done
    fail "the daemon did not open its socket"
}

"$BINARY" invite "$WORK/server.toml" tablet --endpoint "$SERVER_OUTER:$PORT" \
    --network work --full-tunnel --kill-switch --output "$WORK/tablet.invite" >/dev/null
kill -HUP "$SERVER_PID"
for _ in $(seq 1 40); do
    "$BINARY" status "$WORK/server.toml" | grep -q "^peer       tablet " && break
    sleep 0.25
done
status_says server.toml "^peer       tablet .*, handshaking$" "the server expects the new device"

start_daemon
net_says "no networks yet" "a new daemon has no networks" list
net_says "^joined work$" "the daemon joins a network from an invite" join "$WORK/tablet.invite"
net_says "^work  *disconnected  *10\.210\.0\..*/24 via $SERVER_OUTER:$PORT, full tunnel, kill switch$" \
    "the daemon lists the network it joined" list
blocked "nothing is connected before the daemon is asked" "$SERVER_INNER"

net_says "^connected to work$" "net connect returns once the tunnel carries traffic" connect work
reaches "traffic flows through the tunnel the daemon started" "$SERVER_INNER"
has_table quantunnel_killswitch || fail "the daemon's tunnel has no kill switch"
pass "the daemon's tunnel installs its kill switch"
net_says "^work  *connected " "the daemon reports the network as connected" list
net_says "^peer       server .*, established at $SERVER_OUTER:$PORT$" \
    "net status carries the tunnel's own report" status
net_says '"state": "connected"' "the same is available as JSON" list --json
status_says server.toml "^peer       tablet .*, established at $CLIENT_OUTER:" \
    "the server sees the device the daemon connected"

net_says "^disconnected from work$" "net disconnect stops the tunnel" disconnect
blocked "nothing flows after a disconnect" "$SERVER_INNER"
! has_table quantunnel_killswitch || fail "a disconnect left the kill switch behind"
! client ip link show qtun0 >/dev/null 2>&1 || fail "a disconnect left the interface behind"
pass "a disconnect removes the kill switch and the interface"
net_says "^not connected$" "the daemon is idle again" status

net_says "^connected to work$" "the same daemon connects a second time" connect work
reaches "traffic flows again" "$SERVER_INNER"

# A tunnel that ends by itself is started again: nobody disconnected it.
# net_becomes <pattern> <description>
net_becomes() {
    local pattern="$1" description="$2"
    for _ in $(seq 1 60); do
        if net list | grep -q "$pattern"; then
            pass "$description"
            return
        fi
        sleep 0.25
    done
    fail "$description: expected '$pattern' in:
$(net list)
$(tail -n 20 "$WORK/daemon.log")"
}

# daemon_logs <text> <description>: the daemon's log must come to contain it.
daemon_logs() {
    for _ in $(seq 1 60); do
        if grep -q "$1" "$WORK/daemon.log"; then
            pass "$2"
            return
        fi
        sleep 0.25
    done
    fail "$2: the daemon never logged '$1'"
}

client ip link delete qtun0
daemon_logs "work is no longer connected" "the daemon notices a tunnel whose interface was deleted"
daemon_logs "connecting work again" "and starts it again without being asked"
net_becomes "^work  *connected " "the tunnel that was started again connects"
reaches "traffic flows through the tunnel that was started again" "$SERVER_INNER"
has_table quantunnel_killswitch || fail "the tunnel that was started again has no kill switch"
pass "the tunnel that was started again has its kill switch"

# While it cannot start, the device stays closed, and it is still the
# network in use. Something else holding the interface's name is enough.
client ip link delete qtun0
client ip link add qtun0 type dummy
net_becomes "^work  *reconnecting " "a tunnel that cannot start is shown as reconnecting"
has_table quantunnel_killswitch || fail "the kill switch went while the tunnel was being started again"
blocked "the kill switch holds between attempts" "$SERVER_OUTER"
pass "the kill switch holds while the tunnel is being started again"

# Disconnecting ends the attempts and opens the device again.
net_says "^disconnected from work$" "a network being reconnected can be disconnected" disconnect
! has_table quantunnel_killswitch || fail "disconnecting left the failed tunnel's kill switch"
pass "disconnecting removes what the failed tunnel left"
reaches "the device is open again" "$SERVER_OUTER"
net_says "^work  *disconnected " "and it stays disconnected" list
client ip link delete qtun0
net_says "^connected to work$" "it connects again once the name is free" connect work
reaches "traffic flows once more" "$SERVER_INNER"

# Stopping the service is a clean disconnect.
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" || fail "the daemon did not exit cleanly on SIGTERM"
DAEMON_PID=
! has_table quantunnel_killswitch || fail "a stopped daemon left the kill switch behind"
! client ip link show qtun0 >/dev/null 2>&1 || fail "a stopped daemon left the interface behind"
[ ! -e "$DAEMON_SOCK" ] || fail "a stopped daemon left its socket behind"
pass "SIGTERM disconnects, removes the kill switch, and removes the socket"

# What was connected when the daemon stopped is connected again when it
# starts, as after a reboot: nobody asked for it to end.
start_daemon
restored=
for _ in $(seq 1 40); do
    if net list | grep -q "^work  *connected "; then
        restored=yes
        break
    fi
    sleep 0.25
done
[ -n "$restored" ] || fail "a restarted daemon did not connect the network again"
pass "a restarted daemon connects what was connected before"
reaches "traffic flows through the restored tunnel" "$SERVER_INNER"
has_table quantunnel_killswitch || fail "the restored tunnel has no kill switch"
pass "the restored tunnel has its kill switch"

# What the person disconnected stays disconnected.
net_says "^disconnected from work$" "the restored network can be disconnected" disconnect
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
start_daemon
net_says "^work  *disconnected " "a network that was disconnected is not connected again" list
blocked "nothing flows after that restart" "$SERVER_INNER"
net_says "^left work" "net leave forgets the network" leave work
[ ! -e "$WORK/daemon-networks/work.key" ] || fail "leaving kept the private key"
pass "leaving deletes the device's key"
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=

"$BINARY" revoke "$WORK/server.toml" tablet >/dev/null
kill -HUP "$SERVER_PID"

# --- a server found by name -------------------------------------------------

# Names are looked up in a hosts file of this test's own; the mount
# namespace is private, so the host's file is only covered here.
echo "$SERVER_OUTER vpn.test" >"$WORK/hosts"
mount --bind "$WORK/hosts" /etc/hosts

"$BINARY" invite "$WORK/server.toml" roamer --endpoint "vpn.test:$PORT" \
    --network named --full-tunnel --kill-switch --output "$WORK/roamer.invite" >/dev/null
grep -q "^endpoint = \"vpn.test:$PORT\"$" "$WORK/roamer.invite" ||
    fail "the invite does not carry the server's name"
pass "an invite carries the server's name"
kill -HUP "$SERVER_PID"
for _ in $(seq 1 40); do
    "$BINARY" status "$WORK/server.toml" | grep -q "^peer       roamer " && break
    sleep 0.25
done

start_daemon
net_says "^joined named$" "a device joins a network whose server is named" join "$WORK/roamer.invite"
net_says "^named  *disconnected  *10\.210\.0\..*/24 via vpn.test:$PORT, full tunnel, kill switch$" \
    "the network is listed with the server's name" list
net_says "^connected to named$" "it connects to the address the name stands for" connect named
daemon_logs "vpn.test is at $SERVER_OUTER" "the name is looked up when the tunnel starts"
reaches "traffic flows through the tunnel to the named server" "$SERVER_INNER"
net_says "^peer       server .*, established at $SERVER_OUTER:$PORT$" \
    "the tunnel reports the address it found" status

# A tunnel that stops is started again behind its kill switch, where no
# lookup can get out. Here the name is gone altogether; the address it had
# is used.
: >"$WORK/hosts"
client ip link delete qtun0
daemon_logs "could not look up vpn.test" "a name that cannot be looked up again is noticed"
daemon_logs "using $SERVER_OUTER, where it was last found" "and the address it had is used"
net_becomes "^named  *connected " "the tunnel comes back without the lookup"
reaches "traffic flows again through it" "$SERVER_INNER"
net_says "^disconnected from named$" "it disconnects" disconnect

# A name nobody knows is said plainly, and nothing is left behind.
"$BINARY" invite "$WORK/server.toml" lost --endpoint "nowhere.test:$PORT" \
    --network lost --full-tunnel --kill-switch --output "$WORK/lost.invite" >/dev/null
net join "$WORK/lost.invite" >/dev/null
# How long the lookup takes to fail depends on the system's resolver: at once
# where it can tell nothing will answer, or only after its own timeouts. A
# connect that has stopped waiting by then is still told in the log.
net connect lost >"$WORK/lost.out" 2>&1 || true
for _ in $(seq 1 120); do
    grep -q "could not find the server nowhere.test" "$WORK/lost.out" "$WORK/daemon.log" && break
    sleep 0.25
done
grep -q "could not find the server nowhere.test" "$WORK/lost.out" "$WORK/daemon.log" ||
    fail "a server whose name cannot be found was not reported by name:
$(cat "$WORK/lost.out")"
pass "a server whose name cannot be found is reported by name"
# Where the failure came late the daemon keeps trying; that ends here.
net disconnect >/dev/null 2>&1 || true
! has_table quantunnel_killswitch || fail "a tunnel that never started left a kill switch"
! client ip link show qtun0 >/dev/null 2>&1 || fail "a tunnel that never started left an interface"
pass "and nothing was changed for it"
reaches "the device is as open as before" "$SERVER_OUTER"

net leave lost >/dev/null
net leave named >/dev/null
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=
umount /etc/hosts

"$BINARY" revoke "$WORK/server.toml" roamer >/dev/null
"$BINARY" revoke "$WORK/server.toml" lost >/dev/null
kill -HUP "$SERVER_PID"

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

# --- a server set up in one command, passing traffic on ---------------------

# The first server is not needed any more, and both want the interface name.
kill -TERM "$SERVER_PID"
wait_for_exit "$SERVER_PID"
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=

# A third namespace stands in for the internet. It knows only the network it
# is on: it has no route to the tunnel's addresses or to the client's, so an
# answer from it proves the server put its own address on the packet.
INTERNET_NS=qtun-internet
SERVER_UPLINK=198.51.100.1
INTERNET=198.51.100.2
NAT_PORT=51821

ip netns add "$INTERNET_NS"
ip link add qtun-up-s netns "$SERVER_NS" type veth peer name qtun-up-i netns "$INTERNET_NS"
server ip addr add "$SERVER_UPLINK/24" dev qtun-up-s
server ip link set qtun-up-s up
nsenter --net="/run/netns/$INTERNET_NS" ip link set lo up
nsenter --net="/run/netns/$INTERNET_NS" ip addr add "$INTERNET/24" dev qtun-up-i
nsenter --net="/run/netns/$INTERNET_NS" ip link set qtun-up-i up

forwarding() { server cat /proc/sys/net/ipv4/ip_forward; }
# A new namespace starts with the host's setting, whatever that is.
server sh -c 'echo 0 >/proc/sys/net/ipv4/ip_forward'
[ "$(forwarding)" = 0 ] || fail "forwarding could not be turned off for the test"

printed="$("$BINARY" server setup e2e --dir "$WORK/setup" \
    --endpoint "$SERVER_OUTER" --port "$NAT_PORT")" ||
    fail "quantunnel server setup failed"
echo "$printed" | grep -q "^reached at $SERVER_OUTER:$NAT_PORT$" ||
    fail "server setup did not say where the server is reached:
$printed"
pass "server setup creates a server from nothing"

# No --endpoint: the server's file knows where it is reached.
"$BINARY" invite "$WORK/setup/e2e.toml" traveller --full-tunnel --kill-switch \
    --output "$WORK/traveller.invite" >/dev/null || fail "inviting to the new server failed"
"$BINARY" join "$WORK/traveller.invite" --dir "$WORK/traveller" >/dev/null
grep -q "endpoint *= *\"$SERVER_OUTER:$NAT_PORT\"" "$WORK/traveller/e2e.toml" ||
    fail "the invite did not carry the server's endpoint"
pass "an invite to it needs no endpoint"

# The doctor judges the server from where the server is. Outside the
# service's directory a server has no status socket unless it is given one.
sed -i "/^listen /a status_socket = \"$WORK/setup/e2e.sock\"" "$WORK/setup/e2e.toml"
doctor() { server "$BINARY" server doctor "$WORK/setup/e2e.toml" 2>&1; }

# doctor_says <text> <description>
doctor_says() {
    local printed
    printed="$(doctor)" || true
    echo "$printed" | grep -qF "$1" || fail "$2: expected '$1' in:
$printed"
    pass "$2"
}

if printed="$(doctor)"; then
    fail "the doctor found nothing wrong with a server that is not running:
$printed"
fi
echo "$printed" | grep -qF "problem  The server is not running." ||
    fail "the doctor did not say the server is not running:
$printed"
echo "$printed" | grep -qF "sudo quantunnel up $WORK/setup/e2e.toml" ||
    fail "the doctor did not say how to start the server:
$printed"
pass "the doctor says a stopped server is the problem, and how to start it"

nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/setup/e2e.toml" \
    >"$WORK/nat-server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
    [ -S "$WORK/setup/e2e.sock" ] && break
    sleep 0.25
done

doctor_says "Nothing has arrived on UDP port $NAT_PORT since the server started" \
    "the doctor sees that nothing has reached a server nobody has tried"

CLIENT_CONFIG="$WORK/traveller/e2e.toml"
start_client
wait_for_tunnel "a device connects to the server that was set up"

[ "$(forwarding)" = 1 ] || fail "the server did not turn forwarding on"
server nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "the server did not install its translation"
pass "the server turns forwarding on and installs its translation"

reaches "the device reaches the internet through the server" "$INTERNET"
blocked "and only through the server" "$SERVER_OUTER"

doctor_says "Datagrams arrive on UDP port $NAT_PORT" "the doctor sees that datagrams arrive"
doctor_says "1 of 1 device is connected now." "and that the device is connected"
doctor_says "ok       Devices' traffic is passed on to the internet" \
    "and that its traffic is passed on"
doctor_says "at $SERVER_OUTER:$NAT_PORT, a private address" \
    "and that the address devices are told is a private one"
doctor >/dev/null || fail "the doctor found a problem with a server that works:
$(doctor)"
pass "the doctor finds no problem with a server that works"

# Something else on the machine takes the server's translation away.
server nft delete table ip quantunnel_nat_qtun0
if printed="$(doctor)"; then
    fail "the doctor did not notice the missing translation:
$printed"
fi
echo "$printed" | grep -qF "problem  The server's address translation is gone" ||
    fail "the doctor did not name the missing translation:
$printed"
pass "the doctor notices when the server's translation has been removed"

stop_client TERM
kill -TERM "$SERVER_PID"
wait_for_exit "$SERVER_PID"
wait "$SERVER_PID" || fail "the server that was set up did not stop cleanly"
SERVER_PID=
! server nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "a stopped server left its translation behind"
[ "$(forwarding)" = 0 ] || fail "a stopped server left forwarding on"
pass "a stopped server removes the translation and turns forwarding off again"

# --- IPv6 to the internet through a full tunnel -----------------------------

# The stand-in internet gets an IPv6 address, and again no route to anything
# but its own network. The server's machine reaches all of IPv6 through it,
# which is what a machine with IPv6 from its provider looks like.
SERVER_UPLINK6=2a00:99::1
INTERNET6=2a00:99::2
NAT6_PORT=51822

server ip -6 addr add "$SERVER_UPLINK6/64" dev qtun-up-s nodad
nsenter --net="/run/netns/$INTERNET_NS" ip -6 addr add "$INTERNET6/64" dev qtun-up-i nodad
server ip -6 route add default via "$INTERNET6" dev qtun-up-s

forwarding6() { server cat /proc/sys/net/ipv6/conf/all/forwarding; }
listens_to_routers() { server cat /proc/sys/net/ipv6/conf/qtun-up-s/accept_ra; }
server sh -c 'echo 0 >/proc/sys/net/ipv6/conf/all/forwarding'
server sh -c 'echo 1 >/proc/sys/net/ipv6/conf/qtun-up-s/accept_ra'
[ "$(forwarding6)" = 0 ] || fail "IPv6 forwarding could not be turned off for the test"

# The first server was set up on a machine without IPv6, and got none.
if grep -q address6 "$WORK/setup/e2e.toml"; then
    fail "a server on a machine without IPv6 was given an IPv6 address"
fi
grep -q '^version = 1$' "$WORK/traveller.invite" ||
    fail "an invite without IPv6 is not one an older program reads"
pass "a machine without IPv6 gets a server and invites without it"

# This one is set up where the machine has IPv6, and is told nothing more.
printed="$(server "$BINARY" server setup e2e6 --dir "$WORK/setup6" \
    --endpoint "$SERVER_OUTER" --port "$NAT6_PORT")" ||
    fail "quantunnel server setup failed on a machine with IPv6"
network6="$(echo "$printed" | sed -n 's/^IPv6 *devices get addresses from \(fd[0-9a-f:]*\)\/64$/\1/p')"
[ -n "$network6" ] || fail "server setup did not give the tunnel a private IPv6 network:
$printed"
grep -q "^address6 *= *\"${network6}1/64\"$" "$WORK/setup6/e2e6.toml" ||
    fail "the server's file does not have its IPv6 address:
$(cat "$WORK/setup6/e2e6.toml")"
pass "a machine with IPv6 gets a server with a private IPv6 network of its own"

if printed="$("$BINARY" server setup e2e4 --dir "$WORK/setup4" --endpoint "$SERVER_OUTER" \
    --no-ipv6 --address6 fd00:1::1/64 2>&1)"; then
    fail "--no-ipv6 and --address6 were accepted together"
fi
server "$BINARY" server setup e2e4 --dir "$WORK/setup4" --endpoint "$SERVER_OUTER" \
    --no-ipv6 >/dev/null || fail "server setup --no-ipv6 failed"
if grep -q address6 "$WORK/setup4/e2e4.toml"; then
    fail "--no-ipv6 still gave the server an IPv6 address"
fi
pass "and none when it is told not to"

"$BINARY" invite "$WORK/setup6/e2e6.toml" traveller --full-tunnel --kill-switch \
    --output "$WORK/traveller6.invite" >/dev/null || fail "inviting to the server with IPv6 failed"
grep -q '^version = 2$' "$WORK/traveller6.invite" ||
    fail "an invite with IPv6 does not say it is the newer kind"
"$BINARY" join "$WORK/traveller6.invite" --dir "$WORK/traveller6" >/dev/null
grep -q "^address6 *= *\"${network6}2/64\"$" "$WORK/traveller6/e2e6.toml" ||
    fail "the device was not given an IPv6 address:
$(cat "$WORK/traveller6/e2e6.toml")"
grep -qF 'allowed_ips = ["0.0.0.0/0", "::/0"]' "$WORK/traveller6/e2e6.toml" ||
    fail "the device's full tunnel does not take all of IPv6"
grep -qF "\"${network6}2/128\"" "$WORK/setup6/e2e6.toml" ||
    fail "the server does not know the device's IPv6 address"
pass "an invite to it gives the device an IPv6 address and a full tunnel for both"

printed="$("$BINARY" check "$WORK/traveller6/e2e6.toml")" ||
    fail "the device's configuration with IPv6 was refused"
[[ "$printed" == *"IPv6 through the tunnel"* ]] ||
    fail "check did not say IPv6 goes through the tunnel:
$printed"
pass "a full tunnel whose server sends from all of IPv6 is said to carry IPv6"

sed -i "/^listen /a status_socket = \"$WORK/setup6/e2e6.sock\"" "$WORK/setup6/e2e6.toml"
doctor() { server "$BINARY" server doctor "$WORK/setup6/e2e6.toml" 2>&1; }
CLIENT_CONFIG="$WORK/traveller6/e2e6.toml"

nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/setup6/e2e6.toml" \
    >"$WORK/nat6-server.log" 2>&1 &
SERVER_PID=$!

start_client
wait_for_tunnel "a device connects to the server with IPv6"

[ "$(forwarding6)" = 1 ] || fail "the server did not turn IPv6 forwarding on"
server nft list table ip6 quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "the server did not install its IPv6 translation"
server nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "the server with IPv6 did not install its IPv4 translation"
pass "the server turns IPv6 forwarding on and installs a translation for IPv6 too"

[ "$(listens_to_routers)" = 2 ] ||
    fail "the server's uplink would stop listening to its router: accept_ra is $(listens_to_routers)"
pass "the server's uplink keeps listening to its router while it forwards"

routes6="$(client ip -6 route show dev qtun0)"
[[ "$routes6" == *"::/1"* && "$routes6" == *"8000::/1"* ]] ||
    fail "the device has no IPv6 routes through the tunnel:
$routes6"
pass "the device routes all of IPv6 through the tunnel"

reaches "the device reaches the internet over IPv6 through the server" "$INTERNET6"
reaches "and over IPv4 as before" "$INTERNET"
blocked "and IPv6 only through the server" "$SERVER_OUTER6"

doctor_says "ok       Devices' IPv6 traffic is passed on too." \
    "the doctor sees that IPv6 is passed on"
doctor >/dev/null || fail "the doctor found a problem with a server that passes IPv6 on:
$(doctor)"
server nft delete table ip6 quantunnel_nat_qtun0
if printed="$(doctor)"; then
    fail "the doctor did not notice the missing IPv6 translation:
$printed"
fi
[[ "$printed" == *"problem  The server's IPv6 address translation is gone"* ]] ||
    fail "the doctor did not name the missing IPv6 translation:
$printed"
pass "the doctor notices when the server's IPv6 translation has been removed"

stop_client TERM
routes6="$(client ip -6 route show)"
[[ "$routes6" != *"::/1"* ]] || fail "a stopped device left its IPv6 routes behind:
$routes6"
pass "a stopped device takes its IPv6 routes away"

kill -TERM "$SERVER_PID"
wait_for_exit "$SERVER_PID"
wait "$SERVER_PID" || fail "the server with IPv6 did not stop cleanly"
SERVER_PID=
! server nft list table ip6 quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "a stopped server left its IPv6 translation behind"
! server nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "a stopped server with IPv6 left its IPv4 translation behind"
[ "$(forwarding6)" = 0 ] || fail "a stopped server left IPv6 forwarding on"
[ "$(forwarding)" = 0 ] || fail "a stopped server with IPv6 left IPv4 forwarding on"
[ "$(listens_to_routers)" = 1 ] ||
    fail "a stopped server did not put accept_ra back: it is $(listens_to_routers)"
pass "a stopped server puts IPv6 forwarding and its uplink back as they were"

# --- a server's devices, managed through the daemon -------------------------

# The daemon on the server's machine looks after the servers in its
# directory: who may use its socket adds and removes devices, without
# privileges and without telling the running server anything.
nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/setup6/e2e6.toml" \
    >"$WORK/managed-server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
    [ -S "$WORK/setup6/e2e6.sock" ] && break
    sleep 0.25
done

MANAGE_SOCK="$WORK/manage-run/control.sock"
manage() { "$BINARY" net --socket "$MANAGE_SOCK" "$@"; }
nsenter --net="/run/netns/$SERVER_NS" \
    "$BINARY" daemon --dir "$WORK/setup6" --socket "$MANAGE_SOCK" \
    --state "$WORK/manage-state/daemon.json" >"$WORK/manage-daemon.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 40); do
    [ -S "$MANAGE_SOCK" ] && break
    sleep 0.05
done
[ -S "$MANAGE_SOCK" ] || fail "the daemon on the server's machine did not open its socket"

printed="$(manage servers)" || fail "quantunnel net servers failed"
[[ "$printed" == *"e2e6 "*"running, UDP port $NAT6_PORT, reached at $SERVER_OUTER:$NAT6_PORT, passes traffic on"* ]] ||
    fail "the daemon did not describe the running server:
$printed"
[[ "$printed" == *"traveller "*"not connected"* ]] ||
    fail "the daemon did not list the server's device:
$printed"
pass "the daemon lists the machine's server with its devices"
[[ "$(manage list)" == *"no networks yet"* ]] ||
    fail "the server was listed among the networks this machine joined"
pass "and does not take it for a network the machine joined"

printed="$(manage invite e2e6 visitor --full-tunnel --output "$WORK/visitor.invite")" ||
    fail "quantunnel net invite failed"
[[ "$printed" == *"added      visitor to e2e6"* ]] || fail "net invite printed:
$printed"
[ "$(stat -c %a "$WORK/visitor.invite")" = 600 ] || fail "the invite from the daemon is not private"
pass "a device is added through the daemon, and its invite written privately"

"$BINARY" join "$WORK/visitor.invite" --dir "$WORK/visitor" >/dev/null ||
    fail "the invite from the daemon could not be joined with"
CLIENT_CONFIG="$WORK/visitor/e2e6.toml"
start_client
wait_for_tunnel "the device connects to the running server, which nobody reloaded"
reaches "and reaches the internet through it" "$INTERNET"

printed="$(manage servers)"
[[ "$printed" == *"visitor "*"connected from $CLIENT_OUTER:"* ]] ||
    fail "the daemon does not see the device as connected:
$printed"
pass "the daemon says the device is connected, and from where"
manage servers --json | grep -q '"connected": true' ||
    fail "the daemon's answer as JSON does not say the device is connected"
pass "and says so as JSON"

if printed="$(manage invite e2e6 visitor --output "$WORK/again.invite" 2>&1)"; then
    fail "the same device was added twice"
fi
[ ! -e "$WORK/again.invite" ] || fail "a refused invite left a file behind"
pass "a second device of the same name is refused"

manage revoke e2e6 visitor >/dev/null || fail "quantunnel net revoke failed"
cut_off=
for _ in $(seq 1 40); do
    if ! client ping -c 1 -W 1 "$SERVER_INNER" >/dev/null 2>&1; then
        cut_off=yes
        break
    fi
    sleep 0.25
done
[ -n "$cut_off" ] || fail "a device removed through the daemon still reaches the server"
[[ "$(manage servers)" != *"visitor"* ]] || fail "the removed device is still listed"
pass "a device removed through the daemon is cut off by the running server"

stop_client TERM

# A device added for a limited time. Nobody tells the running server when
# the time is up: it stops serving the device by itself.
printed="$(manage invite e2e6 guest --expires 20s --output "$WORK/guest.invite")" ||
    fail "quantunnel net invite --expires failed"
[[ "$printed" == *"expires    20"*"the server stops serving it then"* ]] ||
    fail "net invite did not say when the device's time is up:
$printed"
"$BINARY" join "$WORK/guest.invite" --dir "$WORK/guest" >/dev/null ||
    fail "the invite of a device with a limit could not be joined with"
CLIENT_CONFIG="$WORK/guest/e2e6.toml"
start_client
wait_for_tunnel "a device added for twenty seconds connects"

printed="$(manage servers)"
[[ "$printed" == *"guest "*"connected from $CLIENT_OUTER:"*", until 20"* ]] ||
    fail "the daemon does not say until when the device may connect:
$printed"
pass "the daemon says until when it may connect"

ended=
for _ in $(seq 1 140); do
    if grep -q 'peer "guest" is no longer served: its time was up at 20' "$WORK/managed-server.log"; then
        ended=yes
        break
    fi
    sleep 0.25
done
[ -n "$ended" ] || fail "the server kept serving a device whose time was up"
if client ping -c 1 -W 1 "$SERVER_INNER" >/dev/null 2>&1; then
    fail "a device whose time is up still reaches the server"
fi
pass "the running server stops serving it when its time is up"

printed="$(manage servers)"
[[ "$printed" == *"guest "*"its time is up"* ]] ||
    fail "the daemon does not list the device as one whose time is up:
$printed"
[[ "$printed" != *"guest "*"connected from"* ]] ||
    fail "a device whose time is up is listed as connected:
$printed"
pass "the daemon lists it as a device whose time is up"

manage revoke e2e6 guest >/dev/null || fail "a device whose time is up could not be removed"
[[ "$(manage servers)" != *"guest"* ]] || fail "the removed device is still listed"
pass "and it can be removed like any other"

stop_client TERM
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" || fail "the daemon on the server's machine did not stop cleanly"
DAEMON_PID=
server ip link show qtun0 >/dev/null 2>&1 ||
    fail "stopping the daemon took the server it only looks after down with it"
pass "stopping the daemon leaves the server running"
kill -TERM "$SERVER_PID"
wait_for_exit "$SERVER_PID"
wait "$SERVER_PID" || fail "the managed server did not stop cleanly"
SERVER_PID=

# --- several networks at once ------------------------------------------------

# Two servers with networks of their own, and one device that is on both
# at the same time through the daemon. A third network would take all of
# the device's traffic, and has to wait until the others are disconnected.
ALPHA_PORT=51831
BETA_PORT=51832
ALPHA_INNER=10.220.1.1
BETA_INNER=10.220.2.1
for one in "alpha qta $ALPHA_INNER $ALPHA_PORT" "beta qtb $BETA_INNER $BETA_PORT"; do
    read -r name interface inner port <<<"$one"
    "$BINARY" keygen "$WORK/$name-server.key" "$WORK/$name-server.pub" >/dev/null
    cat >"$WORK/$name-server.toml" <<EOF
[interface]
role        = "server"
name        = "$interface"
address     = "$inner/24"
private_key = "$name-server.key"
listen      = "$SERVER_OUTER:$port"
status_socket = "$WORK/$name-server.sock"
EOF
    "$BINARY" invite "$WORK/$name-server.toml" "$name-pad" --network "$name" \
        --output "$WORK/$name.invite" >/dev/null || fail "could not invite a device to $name"
done
"$BINARY" invite "$WORK/alpha-server.toml" everything --network gamma --full-tunnel \
    --output "$WORK/gamma.invite" >/dev/null || fail "could not invite the full-tunnel device"

nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/alpha-server.toml" \
    >"$WORK/alpha-server.log" 2>&1 &
SERVER_PID=$!
nsenter --net="/run/netns/$SERVER_NS" "$BINARY" up "$WORK/beta-server.toml" \
    >"$WORK/beta-server.log" 2>&1 &
SECOND_SERVER_PID=$!
for _ in $(seq 1 40); do
    [ -S "$WORK/alpha-server.sock" ] && [ -S "$WORK/beta-server.sock" ] && break
    sleep 0.25
done
[ -S "$WORK/beta-server.sock" ] || fail "the two servers did not start"

DAEMON_SOCK="$WORK/several-run/control.sock"
start_several() {
    nsenter --net="/run/netns/$CLIENT_NS" \
        "$BINARY" daemon --dir "$WORK/several-networks" --socket "$DAEMON_SOCK" \
        --state "$WORK/several-state/daemon.json" \
        >>"$WORK/several-daemon.log" 2>&1 &
    DAEMON_PID=$!
    for _ in $(seq 1 40); do
        [ -S "$DAEMON_SOCK" ] && return
        sleep 0.05
    done
    fail "the daemon for several networks did not open its socket"
}

start_several
for name in alpha beta gamma; do
    net join "$WORK/$name.invite" >/dev/null || fail "could not join $name"
done

net_says "^connected to alpha$" "the first of two networks connects" connect alpha
net_says "^connected to beta$" "a second network connects beside it" connect beta
reaches "the first network's server answers" "$ALPHA_INNER"
reaches "and so does the second's, at the same time" "$BETA_INNER"
client ip link show qtun0 >/dev/null 2>&1 || fail "the first network has no interface"
client ip link show qtun1 >/dev/null 2>&1 ||
    fail "the second network did not get an interface of its own"
pass "each network has an interface of its own"

printed="$(net list)"
[[ "$printed" =~ alpha\ +connected\  ]] && [[ "$printed" =~ beta\ +connected\  ]] ||
    fail "the daemon does not list both networks as connected:
$printed"
pass "the daemon lists both as connected"
net_says "^peer       server .*, established at $SERVER_OUTER:$BETA_PORT$" \
    "net status describes the network it is asked about" status beta
net_says "^peer       server .*, established at $SERVER_OUTER:$ALPHA_PORT$" \
    "and the other one" status alpha

if printed="$(net connect gamma 2>&1)"; then
    fail "a network that takes all traffic was connected beside others"
fi
[[ "$printed" == *"gamma takes all of this device's traffic and alpha is connected; disconnect it before connecting gamma"* ]] ||
    fail "unexpected refusal: $printed"
reaches "a refused network disturbs nothing" "$BETA_INNER"

net_says "^disconnected from alpha$" "one network is disconnected by name" disconnect alpha
blocked "its server is out of reach" "$ALPHA_INNER"
reaches "and the other network carries on" "$BETA_INNER"

# A restart is what a reboot does: what was connected comes back.
net connect alpha >/dev/null || fail "alpha did not connect again"
kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
blocked "stopping the daemon disconnects every network" "$BETA_INNER"
start_several
net_becomes "^alpha  *connected " "a restarted daemon connects the first network again"
net_becomes "^beta  *connected " "and the second"
reaches "the first carries traffic after the restart" "$ALPHA_INNER"
reaches "and so does the second" "$BETA_INNER"

net_says "^disconnected from alpha and beta$" "net disconnect without a name stops them all" disconnect
blocked "nothing flows to the first network" "$ALPHA_INNER"
blocked "nor to the second" "$BETA_INNER"
if client ip link show qtun0 >/dev/null 2>&1 || client ip link show qtun1 >/dev/null 2>&1; then
    fail "an interface outlived its network"
fi
pass "no interface is left behind"

net_says "^connected to gamma$" "alone, the network that takes all traffic connects" connect gamma
if printed="$(net connect beta 2>&1)"; then
    fail "a second network was connected beside one that takes all traffic"
fi
[[ "$printed" == *"gamma is connected and takes all of this device's traffic; disconnect it before connecting beta"* ]] ||
    fail "unexpected refusal: $printed"
pass "and keeps the others out, saying why"
net_says "^disconnected from gamma$" "it disconnects like any other" disconnect gamma

kill -TERM "$DAEMON_PID"
wait_for_exit "$DAEMON_PID"
wait "$DAEMON_PID" || fail "the daemon for several networks did not stop cleanly"
DAEMON_PID=
kill -TERM "$SERVER_PID" "$SECOND_SERVER_PID"
wait_for_exit "$SERVER_PID"
wait_for_exit "$SECOND_SERVER_PID"
SERVER_PID=
SECOND_SERVER_PID=

echo "all $CHECKS checks passed"
