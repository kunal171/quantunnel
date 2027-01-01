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
DAEMON_UNIT=quantunnel-daemon.service
SETUP_NAME=checksetup
SETUP_UNIT="quantunnel@$SETUP_NAME.service"
INSTALLED_DAEMON_UNIT=/etc/systemd/system/quantunnel-daemon.service
DAEMON_SOCKET=/run/quantunnel-daemon/control.sock
SCRATCH="$(mktemp -d)"
CREATED_GROUP=
CREATED_USER=
CHECKS=0

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -d /run/systemd/system ] || { echo "systemd is not running here" >&2; exit 1; }

for path in "$INSTALLED_BINARY" "$INSTALLED_UNIT" "$INSTALLED_DAEMON_UNIT" "$CONFIG_DIR" \
    /run/quantunnel /run/quantunnel-daemon /var/lib/quantunnel; do
    [ ! -e "$path" ] || { echo "$path already exists; not touching it" >&2; exit 1; }
done

cleanup() {
    systemctl disable --now "$SETUP_UNIT" 2>/dev/null || true
    systemctl stop "$DAEMON_UNIT" 2>/dev/null || true
    systemctl stop "$UNIT" 2>/dev/null || true
    rm -f "$INSTALLED_BINARY" "$INSTALLED_UNIT" "$INSTALLED_DAEMON_UNIT"
    rm -rf "$CONFIG_DIR" /run/quantunnel /run/quantunnel-daemon /var/lib/quantunnel "$SCRATCH"
    if [ -n "$CREATED_USER" ]; then
        userdel qtmember 2>/dev/null || true
        userdel qtcheck 2>/dev/null || true
    fi
    [ -z "$CREATED_GROUP" ] || groupdel quantunnel 2>/dev/null || true
    systemctl daemon-reload
    systemctl reset-failed "$UNIT" "$DAEMON_UNIT" "$SETUP_UNIT" 2>/dev/null || true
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
install -m 0644 "$ROOT/packaging/systemd/quantunnel-daemon.service" "$INSTALLED_DAEMON_UNIT"
chmod 0755 "$SCRATCH"
if ! getent group quantunnel >/dev/null; then
    groupadd --system quantunnel
    CREATED_GROUP=yes
fi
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

# --- the daemon --------------------------------------------------------------

# The daemon's unit, while the server above is still running: a device is
# invited, and the daemon joins and connects it from behind its sandbox.
problems="$(systemd-analyze verify "$DAEMON_UNIT" 2>&1 | grep -F "quantunnel-daemon" || true)"
[ -z "$problems" ] || fail "systemd-analyze verify: $problems"
pass "systemd accepts the daemon's unit file"

systemctl start "$DAEMON_UNIT" || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
    fail "the daemon did not start"
}
[ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || fail "the daemon is not active"
pass "the daemon starts and reports ready under its sandbox"

# Anyone may connect to the socket; the daemon decides whom to answer.
[ "$(stat -c '%a' "$DAEMON_SOCKET")" = 666 ] ||
    fail "the control socket has mode $(stat -c '%a' "$DAEMON_SOCKET")"
[ "$(stat -c '%a' /run/quantunnel-daemon)" = 711 ] || fail "daemon directory is listable"
pass "the control socket is open to connections without listing the directory"

# Who a process is decides, not which groups it happens to run with: the
# member is in the group file and runs without the group, and the stranger
# runs with the group and is not in the file.
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin qtmember
CREATED_USER=yes
usermod -aG quantunnel qtmember
as_member() { setpriv --reuid=qtmember --regid=qtmember --clear-groups "$@"; }
as_stranger() { setpriv --reuid=65534 --regid=quantunnel --clear-groups "$@"; }

if as_stranger quantunnel net list >/dev/null 2>"$SCRATCH/stranger"; then
    fail "a user outside the group could use the daemon"
fi
grep -q "only members of the quantunnel group" "$SCRATCH/stranger" ||
    fail "unexpected refusal: $(cat "$SCRATCH/stranger")"
if as_stranger quantunnel net join "$SCRATCH/absent.invite" >/dev/null 2>&1 ||
    as_stranger quantunnel net disconnect >/dev/null 2>&1; then
    fail "a user outside the group could make a request"
fi
pass "a user outside the group is refused and told who may"

# Membership is looked up for each request: a user added to the group is
# let in at once, with no new login, and one removed is shut out at once.
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin qtcheck
as_new() { setpriv --reuid=qtcheck --regid=qtcheck --clear-groups "$@"; }
if as_new quantunnel net list >/dev/null 2>&1; then
    fail "a new user could use the daemon before being added to the group"
fi
usermod -aG quantunnel qtcheck
as_new quantunnel net list >/dev/null || fail "a user just added to the group was refused"
gpasswd -d qtcheck quantunnel >/dev/null
if as_new quantunnel net list >/dev/null 2>&1; then
    fail "a user removed from the group could still use the daemon"
fi
pass "joining and leaving the group take effect at once"

quantunnel invite "$CONFIG_DIR/$NAME.toml" device --network checkclient \
    --output "$SCRATCH/device.invite" >/dev/null
systemctl reload "$UNIT" || fail "systemctl reload failed after the invite"
chmod 0644 "$SCRATCH/device.invite"

joined="$(as_member quantunnel net join "$SCRATCH/device.invite")" ||
    fail "a member of the group could not join a network"
[[ "$joined" == *"joined checkclient"* ]] || fail "unexpected answer: $joined"
[ -f "$CONFIG_DIR/checkclient.toml" ] || fail "the daemon wrote no configuration"
pass "an unprivileged member of the group joins a network through the daemon"

connected="$(as_member quantunnel net connect checkclient)" ||
    {
        journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
        fail "the daemon could not connect"
    }
[[ "$connected" == "connected to checkclient" ]] || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
    fail "unexpected answer: $connected"
}
ip link show qtun0 >/dev/null 2>&1 || fail "the daemon's tunnel interface is missing"
pass "the daemon connects from behind its sandbox"

# "disconnected" must not pass for "connected".
is_connected() {
    [[ "$(as_member quantunnel net list 2>/dev/null)" =~ ^checkclient\ +connected\  ]]
}

is_connected || fail "unexpected list: $(as_member quantunnel net list)"
pass "the member sees the network as connected"

# The daemon also manages the devices of the servers this machine runs. The
# server above is another service, with a status socket outside the daemon's
# own directory, and the daemon reads it from behind its sandbox.
seen=
for _ in $(seq 1 40); do
    servers="$(as_member quantunnel net servers)" || fail "the member could not list the servers"
    if [[ "$servers" =~ $NAME\ +running ]] && [[ "$servers" =~ device\ +10\.213\.77\.[0-9]+\ +connected ]]; then
        seen=yes
        break
    fi
    sleep 0.25
done
[ -n "$seen" ] || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
    fail "unexpected servers: $servers"
}
pass "the member sees the running server and the device connected to it"

if as_stranger quantunnel net servers >/dev/null 2>&1 ||
    as_stranger quantunnel net revoke "$NAME" device >/dev/null 2>&1; then
    fail "a user outside the group could manage a server"
fi
pass "a user outside the group cannot manage a server"

install -d -o qtmember -g qtmember -m 0700 "$SCRATCH/member"
as_member quantunnel net invite "$NAME" guest --output "$SCRATCH/member/guest.invite" >/dev/null || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
    fail "the member could not add a device to the server"
}
[ "$(stat -c '%a %U' "$SCRATCH/member/guest.invite")" = "600 qtmember" ] ||
    fail "the invite is $(stat -c '%a %U' "$SCRATCH/member/guest.invite")"
grep -q '^name *= *"guest"' "$CONFIG_DIR/$NAME.toml" || fail "the device is not in the server's file"

# Nobody reloads the server: it sees that its file changed.
taken=
for _ in $(seq 1 40); do
    if [[ "$(quantunnel status "$CONFIG_DIR/$NAME.toml")" == *"peer       guest "* ]]; then
        taken=yes
        break
    fi
    sleep 0.25
done
[ -n "$taken" ] || fail "the running server did not take on the device the daemon added"
pass "the member adds a device to a running server through the daemon"

as_member quantunnel net revoke "$NAME" guest >/dev/null ||
    fail "the member could not remove the device"
gone=
for _ in $(seq 1 40); do
    if [[ "$(quantunnel status "$CONFIG_DIR/$NAME.toml")" != *"peer       guest "* ]]; then
        gone=yes
        break
    fi
    sleep 0.25
done
[ -n "$gone" ] || fail "the running server kept the device the daemon removed"
is_connected || fail "removing one device disturbed another"
pass "the member removes it again, and the server drops it"

# A tunnel that ends by itself is started again by the daemon, from behind
# its sandbox, without anybody asking.
ip link delete qtun0 || fail "could not delete the tunnel's interface"
again=
for _ in $(seq 1 60); do
    if journalctl -u "$DAEMON_UNIT" --no-pager -n 200 | grep -q "connecting checkclient again" &&
        is_connected; then
        again=yes
        break
    fi
    sleep 0.25
done
[ -n "$again" ] || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 40 >&2 || true
    fail "the daemon did not start again a tunnel whose interface was deleted"
}
ip link show qtun0 >/dev/null 2>&1 || fail "the tunnel that was started again has no interface"
pass "the daemon starts again a tunnel that ended by itself"

# A restart is what a reboot does to the daemon: the connection comes back.
systemctl restart "$DAEMON_UNIT" || fail "the daemon did not restart"
restored=
for _ in $(seq 1 40); do
    if is_connected; then
        restored=yes
        break
    fi
    sleep 0.25
done
[ -n "$restored" ] || {
    journalctl -u "$DAEMON_UNIT" --no-pager -n 30 >&2 || true
    fail "the connection did not come back after a restart"
}
[ -f /var/lib/quantunnel/daemon.json ] || fail "nothing was remembered in the state directory"
pass "a restarted daemon connects again what was connected"

as_member quantunnel net disconnect >/dev/null || fail "the disconnect failed"
ip link show qtun0 >/dev/null 2>&1 && fail "the interface outlived the disconnect"
as_member quantunnel net leave checkclient >/dev/null || fail "leaving failed"
[ ! -e "$CONFIG_DIR/checkclient.key" ] || fail "leaving kept the key"
pass "the member disconnects and leaves"

[ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || fail "the daemon is no longer active"
systemctl stop "$DAEMON_UNIT"
[ "$(systemctl is-active "$DAEMON_UNIT" || true)" = inactive ] ||
    fail "the daemon is $(systemctl is-active "$DAEMON_UNIT" || true) after stop"
[ ! -e "$DAEMON_SOCKET" ] || fail "the control socket outlived the daemon"
pass "the daemon stops cleanly"

# --- stop --------------------------------------------------------------------

systemctl stop "$UNIT"
[ "$(systemctl is-active "$UNIT" || true)" = inactive ] ||
    fail "the unit is $(systemctl is-active "$UNIT" || true) after stop"
pass "the unit stops cleanly"

ip link show qtuncheck >/dev/null 2>&1 && fail "the tunnel interface outlived the service"
[ ! -e "$SOCKET" ] || fail "the status socket outlived the service"
pass "nothing is left behind"

# --- a server set up in one command ------------------------------------------

# What a person runs on a new machine: one command, and a running service
# that passes traffic on, from behind the unit's sandbox.
forwarding_before="$(cat /proc/sys/net/ipv4/ip_forward)"
echo 0 >/proc/sys/net/ipv4/ip_forward

printed="$(quantunnel server setup "$SETUP_NAME" --endpoint 127.0.0.1 --port 51878 \
    --address 10.214.77.1/24)" || fail "quantunnel server setup failed"
[[ "$printed" == *"The server is running as quantunnel@$SETUP_NAME"* ]] ||
    fail "server setup did not start the service: $printed"
[ "$(systemctl is-active "$SETUP_UNIT")" = active ] || {
    journalctl -u "$SETUP_UNIT" --no-pager -n 30 >&2 || true
    fail "the server that was set up is not running"
}
[ "$(systemctl is-enabled "$SETUP_UNIT")" = enabled ] ||
    fail "the server that was set up does not start with the machine"
pass "server setup leaves a running, enabled service"

[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || {
    journalctl -u "$SETUP_UNIT" --no-pager -n 30 >&2 || true
    fail "the sandboxed server did not turn forwarding on"
}
nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "the sandboxed server did not install its translation"
pass "the server passes traffic on from behind its sandbox"

quantunnel status "$CONFIG_DIR/$SETUP_NAME.toml" | grep -q "^role       server$" ||
    fail "the server that was set up does not answer status requests"
pass "its status socket is where the sandbox lets it be"

# By name alone, as the person who set it up would ask.
examined="$(quantunnel server doctor "$SETUP_NAME" 2>&1)" || true
[[ "$examined" == *"ok       The server is running as quantunnel@$SETUP_NAME and starts with the machine."* ]] ||
    fail "the doctor does not see the running service: $examined"
[[ "$examined" == *"Nothing has arrived on UDP port 51878"* ]] ||
    fail "the doctor could not ask the sandboxed server: $examined"
[[ "$examined" == *"ok       Devices' traffic is passed on to the internet"* ]] ||
    fail "the doctor does not see the server's forwarding and translation: $examined"
pass "the doctor sees the service, asks it, and finds its translation"

# A device is added by the network's name alone, and the running server
# learns of it without anyone reloading it.
invited="$(quantunnel invite "$SETUP_NAME" phone --output "$SCRATCH/phone.invite")" ||
    fail "inviting by name failed"
[[ "$invited" == *"knows the device now"* ]] || fail "invite did not reload the server: $invited"
known=
for _ in $(seq 1 20); do
    if quantunnel status "$CONFIG_DIR/$SETUP_NAME.toml" | grep -q "^peer       phone "; then
        known=yes
        break
    fi
    sleep 0.25
done
[ -n "$known" ] || fail "the running server does not know the invited device"
pass "invite by name reloads the running server"

revoked="$(quantunnel revoke "$SETUP_NAME" phone)" || fail "revoking by name failed"
[[ "$revoked" == *"has cut it off"* ]] || fail "revoke did not reload the server: $revoked"
pass "revoke by name reloads it too"

systemctl disable --now "$SETUP_UNIT" 2>/dev/null
[ "$(systemctl is-active "$SETUP_UNIT" || true)" = inactive ] ||
    fail "the server that was set up is $(systemctl is-active "$SETUP_UNIT" || true) after stop"
! nft list table ip quantunnel_nat_qtun0 >/dev/null 2>&1 ||
    fail "the stopped server left its translation behind"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "the stopped server left forwarding on"

if examined="$(quantunnel server doctor "$SETUP_NAME" 2>&1)"; then
    fail "the doctor found nothing wrong with a stopped service: $examined"
fi
[[ "$examined" == *"problem  The server is not running."* ]] ||
    fail "the doctor did not say the service is stopped: $examined"
[[ "$examined" == *"sudo systemctl enable --now quantunnel@$SETUP_NAME"* ]] ||
    fail "the doctor did not say how to start the service: $examined"
pass "the doctor says a stopped service is the problem, and how to start it"
echo "$forwarding_before" >/proc/sys/net/ipv4/ip_forward
pass "stopping it removes the translation and turns forwarding off again"

trap - ERR
echo "all $CHECKS checks passed"
