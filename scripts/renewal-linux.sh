#!/usr/bin/env bash
# Two virtual links, real Linux routes and firewall, production rekey timers.
set -euo pipefail
binary=$(realpath "${1:-target/debug/quantunnel}")
mode=${2:-normal}
case "$mode" in normal|loss) ;; *) echo "expected normal or loss" >&2; exit 2;; esac
flags=(--net --mount)
if [[ $(id -u) != 0 ]]; then flags+=(--user --map-root-user); fi
exec unshare "${flags[@]}" bash -euo pipefail -s -- "$binary" "$mode" <<'LAB'
bin=$1
mode=$2
mount -t tmpfs tmpfs /run
work=$(mktemp -d)
cd "$work" || exit 1
cleanup() {
    for pid in ${client:-} ${server:-}; do kill "$pid" 2>/dev/null || true; done
    wait || true
    if [[ -f client.log ]]; then tail -n 8 client.log; fi
    rm -rf "$work"
}
trap cleanup EXIT
ip netns add remote
remote() { nsenter --net=/run/netns/remote "$@"; }
ip link set lo up
remote ip link set lo up
remote ip addr add 192.0.2.1/32 dev lo
for i in 1 2; do
    ip link add uplink$i type veth peer name peer$i netns remote
    remote ip addr add 198.18.$i.1/24 dev peer$i
    remote ip link set peer$i up
    ip addr add 198.18.$i.2/24 dev uplink$i
    ip link set uplink$i up
    ip route add default via 198.18.$i.1 dev uplink$i metric "$i"
done
# Only ClientHello (type 3 at UDP payload offset 1) may arrive on peer2.
action=accept
if [[ $mode == loss ]]; then action=drop; fi
remote nft -f - <<EOF
table inet measure {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "peer2" udp dport 51820 @th,72,8 3 counter $action
        iifname "peer2" udp dport 51820 counter drop
    }
}
EOF
for name in server client; do "$bin" keygen "$name.key" "$name.pub" >/dev/null; done
cat >server.toml <<EOF
[interface]
role = "server"
address = "10.210.0.1/24"
listen = "192.0.2.1:51820"
private_key = "server.key"
status_socket = "$work/server.sock"
[[peer]]
name = "client"
public_key = "client.pub"
allowed_ips = ["10.210.0.2/32"]
EOF
cat >client.toml <<EOF
[interface]
role = "client"
address = "10.210.0.2/24"
mtu = 1200
private_key = "client.key"
status_socket = "$work/client.sock"
[peer]
public_key = "server.pub"
endpoint = "192.0.2.1:51820"
allowed_ips = ["0.0.0.0/0"]
[client]
full_tunnel = true
kill_switch = true
[client.renewal]
primary = { interface = "uplink1", up = 1252, down = 1252 }
auxiliary = { interface = "uplink2", up = 1452, down = 1452 }
EOF
nsenter --net=/run/netns/remote "$bin" up server.toml >server.log 2>&1 &
server=$!
"$bin" up client.toml >client.log 2>&1 &
client=$!
for _ in {1..50}; do
    if "$bin" status --json client.toml 2>/dev/null | grep -q '"state": "established"'; then break; fi
    sleep 0.2
done
"$bin" status client.toml
ping -q -c1 -W2 10.210.0.1
nft list table inet quantunnel_killswitch
# Other source ports must not inherit the tunnel's UDP exception.
python3 - <<'PY'
import socket
for name in [b'uplink1', b'uplink2']:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name)
        try: s.sendto(b'blocked', ('192.0.2.1', 51820))
        except PermissionError: continue
        raise RuntimeError('unexpected UDP exception')
PY
for _ in {1..170}; do
    "$bin" status --json client.toml >report.json
    if grep -q '"rekeys": 1' report.json; then break; fi
    ping -q -c1 -W1 10.210.0.1 >/dev/null
    sleep 1
done
"$bin" status client.toml
"$bin" status --json server.toml >peer.json
remote nft -j list chain inet measure input >counts.json
python3 - "$mode" <<'PY'
import json,sys
stats=json.load(open('report.json'))['renewal']
peer=json.load(open('peer.json'))['peers'][0]
rules=json.load(open('counts.json'))['nftables']
hello,unexpected=[e['counter']['packets'] for item in rules if 'rule' in item for e in item['rule']['expr'] if 'counter' in e]
print('secondary hellos',hello,'unexpected secondary packets',unexpected)
assert hello > 0 and unexpected == 0
assert stats['hello']=='uplink2' and stats['auth']=='uplink1'
assert stats['rekeys']==1 and stats['auxiliary_sent']==1236*hello
assert stats['fallbacks']==int(sys.argv[1]=='loss')
assert stats['auxiliary_received']==(0 if sys.argv[1]=='loss' else 1140)
assert peer['endpoint'].startswith('198.18.1.2:') and peer['state']=='established'
PY
ping -q -c1 -W2 10.210.0.1
echo "Linux selective renewal passed ($mode)"
LAB
