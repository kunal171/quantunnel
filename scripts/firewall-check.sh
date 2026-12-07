#!/usr/bin/env bash
# Has `quantunnel server open-firewall` open real firewalls, in containers:
# saved iptables rules as Oracle Cloud's Ubuntu images have them, ufw, and
# firewalld. Each is asked afterwards, with its own tool, whether it is open.
#
#   scripts/firewall-check.sh <path-to-a-statically-linked-quantunnel> [case...]
#
# The cases are iptables, ufw and firewalld; all three without any named.
# The containers are privileged, because a firewall's rules are the
# kernel's. They are the containers' own: nothing on the host is changed.
#
# Needs: docker.

set -Eeuo pipefail

BINARY="$(realpath "$1")"
shift
CASES=("$@")
[ "${#CASES[@]}" -gt 0 ] || CASES=(iptables ufw firewalld)

CHECKS=0

# What every case starts with: a server that is set up and not started, and
# the helpers.
common='
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
# has <text> <in>: whether the second contains the first.
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac; }

setup_server() {
    printed="$(quantunnel server setup office --endpoint 203.0.113.10 --no-start)" ||
        fail "server setup failed"
    has "is in the way. Open it:" "$printed" || fail "setup did not see the firewall: $printed"
    has "or have that done:  sudo quantunnel server open-firewall office" "$printed" ||
        fail "setup did not offer to open the firewall: $printed"
    echo "ok   setup sees the firewall, prints the commands and offers to run them"

    examined="$(quantunnel server doctor office 2>&1)" || true
    has "sudo quantunnel server open-firewall office" "$examined" ||
        fail "the doctor did not offer to open the firewall: $examined"
    echo "ok   the doctor names the command that opens it"
}

# Opens, and checks what was printed for a firewall that was closed.
open_closed() {
    printed="$(quantunnel server open-firewall office 2>&1)" || fail "opening failed: $printed"
    has "was opened for the server:" "$printed" || fail "opening printed: $printed"
    has "provider" "$printed" || fail "opening did not mention the provider: $printed"
}

open_again() {
    printed="$(quantunnel server open-firewall office 2>&1)" || fail "a second run failed: $printed"
    has "already lets the server through. Nothing was changed." "$printed" ||
        fail "a second run printed: $printed"
}
'

iptables_case='
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq iptables iptables-persistent >/dev/null 2>&1 ||
    fail "could not install iptables-persistent"

# What Oracle Cloud ships in its Ubuntu images: everything but SSH rejected,
# coming in and passing through.
cat > /etc/iptables/rules.v4 <<RULES
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
COMMIT
RULES
iptables-restore < /etc/iptables/rules.v4 || fail "could not load the rules"

setup_server
open_closed
for command in "sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT" \
    "sudo iptables -I FORWARD -i qtun0 -j ACCEPT" "sudo iptables -I FORWARD -o qtun0 -j ACCEPT" \
    "sudo netfilter-persistent save"; do
    has "$command" "$printed" || fail "opening did not say it ran \"$command\": $printed"
done
iptables -C INPUT -p udp --dport 51820 -j ACCEPT >/dev/null || fail "the port is not open"
iptables -C FORWARD -i qtun0 -j ACCEPT >/dev/null || fail "traffic from the tunnel does not pass"
iptables -C FORWARD -o qtun0 -j ACCEPT >/dev/null || fail "traffic to the tunnel does not pass"
echo "ok   the port is let in and the tunnel'"'"'s traffic passes"

# A rule after the one that rejects everything would never be reached.
[ "$(iptables -S INPUT | grep -n -- "--dport 51820" | cut -d: -f1)" -lt \
    "$(iptables -S INPUT | grep -n -- "-j REJECT" | cut -d: -f1)" ] ||
    fail "the rule is behind the one that rejects everything"
echo "ok   the new rules come before the one that rejects everything"

grep -q -- "--dport 51820 -j ACCEPT" /etc/iptables/rules.v4 || fail "the port was not saved"
grep -q -- "-A FORWARD -i qtun0 -j ACCEPT" /etc/iptables/rules.v4 || fail "passing on was not saved"
echo "ok   the rules are saved for the next start"

open_again
[ "$(iptables -S | grep -c -- "--dport 51820")" = 1 ] || fail "a second run added the rule again"
echo "ok   a second run changes nothing"

# One of three rules lost: only that one is put back.
iptables -D FORWARD -o qtun0 -j ACCEPT
quantunnel server open-firewall office >/dev/null 2>&1 || fail "repairing failed"
iptables -C FORWARD -o qtun0 -j ACCEPT >/dev/null || fail "the missing rule was not put back"
[ "$(iptables -S FORWARD | grep -c -- "-i qtun0")" = 1 ] || fail "a rule that was there was added again"
echo "ok   a missing rule is put back without doubling the others"

printed="$(quantunnel server setup second --endpoint 203.0.113.10 --port 51821 \
    --address 10.99.0.1/24 --no-start --open-firewall)" || fail "setup with --open-firewall failed"
has "was opened for the server:" "$printed" || fail "setup did not open the firewall: $printed"
has "sudo iptables -I INPUT -p udp --dport 51821 -j ACCEPT" "$printed" ||
    fail "setup did not say what it ran: $printed"
! has "is in the way" "$printed" || fail "setup still asks for the firewall to be opened: $printed"
iptables -C INPUT -p udp --dport 51821 -j ACCEPT >/dev/null || fail "setup did not open the port"
echo "ok   server setup --open-firewall opens it and says what it ran"
'

ufw_case='
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq ufw >/dev/null 2>&1 || fail "could not install ufw"
ufw --force enable >/dev/null 2>&1 || fail "could not enable ufw"
has "Status: active" "$(ufw status)" || fail "ufw is not active"

setup_server
open_closed
status="$(ufw status)"
echo "$status" | grep -Eq "^51820/udp +ALLOW +Anywhere" || fail "the port is not open: $status"
echo "$status" | grep -Eq "ALLOW FWD +Anywhere on qtun0" || fail "traffic from the tunnel does not pass: $status"
echo "$status" | grep -Eq "^Anywhere on qtun0 +ALLOW FWD" || fail "traffic to the tunnel does not pass: $status"
echo "ok   the port is let in and the tunnel'"'"'s traffic passes"

open_again
echo "ok   a second run changes nothing"
'

firewalld_case='
dnf install -y -q firewalld dbus-daemon >/dev/null 2>&1 || fail "could not install firewalld"
mkdir -p /run/dbus
dbus-daemon --system --fork || fail "could not start the system bus"
firewalld --nofork --nopid >/dev/null 2>&1 &
for _ in $(seq 1 100); do
    [ "$(firewall-cmd --state 2>/dev/null)" = running ] && break
    sleep 0.2
done
[ "$(firewall-cmd --state 2>/dev/null)" = running ] || fail "firewalld did not start"

setup_server
open_closed
firewall-cmd --query-port=51820/udp >/dev/null || fail "the port is not open"
firewall-cmd --zone=trusted --query-interface=qtun0 >/dev/null || fail "the tunnel is not trusted"
echo "ok   the port is let in and the tunnel'"'"'s traffic passes"

firewall-cmd --permanent --query-port=51820/udp >/dev/null || fail "the port was not saved"
firewall-cmd --permanent --zone=trusted --query-interface=qtun0 >/dev/null ||
    fail "the tunnel was not saved as trusted"
echo "ok   the rules are saved for the next start"

open_again
echo "ok   a second run changes nothing"
'

# run <name> <image> <what runs inside>
run() {
    local name="$1" image="$2" inside="$3" printed
    echo "--- $name, on $image"
    printed="$(docker run --rm --privileged -v "$BINARY:/usr/local/bin/quantunnel:ro" "$image" \
        sh -c "$common$inside")" || {
        echo "$printed"
        echo "FAIL: opening the firewall does not work with $name" >&2
        exit 1
    }
    echo "$printed"
    CHECKS=$((CHECKS + $(echo "$printed" | grep -c '^ok ')))
}

for case in "${CASES[@]}"; do
    case "$case" in
        iptables) run "saved iptables rules" ubuntu:22.04 "$iptables_case" ;;
        ufw) run ufw ubuntu:22.04 "$ufw_case" ;;
        firewalld) run firewalld almalinux:9 "$firewalld_case" ;;
        *)
            echo "unknown case: $case" >&2
            exit 2
            ;;
    esac
done

echo
echo "all $CHECKS checks passed"
