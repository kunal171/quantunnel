#!/usr/bin/env bash

# Builds a client, a gateway, and a LAN host for routing and NAT experiments.
#
# Topology:
#   qtunr-client (10.200.3.1) <== veth ==> (10.200.3.2) qtunr-server
#   qtunr-server (10.200.4.1) <== veth ==> (10.200.4.2) qtunr-lan

set -euo pipefail

readonly CLIENT_NS="qtunr-client"
readonly SERVER_NS="qtunr-server"
readonly LAN_NS="qtunr-lan"

readonly CLIENT_IF="qtunr-c"
readonly SERVER_IF="qtunr-s"
readonly SERVER_LAN_IF="qtunr-sl"
readonly LAN_IF="qtunr-l"

readonly CLIENT_ADDR="10.200.3.1/24"
readonly SERVER_ADDR="10.200.3.2/24"
readonly SERVER_LAN_ADDR="10.200.4.1/24"
readonly LAN_ADDR="10.200.4.2/24"

readonly LAN_SUBNET="10.200.4.0/24"
readonly TUNNEL_SUBNET="10.210.0.0/24"

usage() {
    echo "Usage: sudo $0 {up|route|nat|status|down}"
}

# Every topology-changing operation requires network-administration rights.
require_root() {
    if [[ ${EUID} -ne 0 ]]; then
        echo "This script needs network-administration privileges; run it with sudo." >&2
        exit 1
    fi
}

# Tests namespace ownership without relying on a substring match.
namespace_exists() {
    ip netns list | awk '{print $1}' | grep -Fxq "$1"
}

# Host-side lookup catches veth devices left by a partial setup.
link_exists() {
    ip link show "$1" >/dev/null 2>&1
}

# Moves one end of a fresh veth pair into each namespace and brings both up.
connect() {
    local left_ns=$1 left_if=$2 left_addr=$3 right_ns=$4 right_if=$5 right_addr=$6

    ip link add "${left_if}" type veth peer name "${right_if}"
    ip link set "${left_if}" netns "${left_ns}"
    ip link set "${right_if}" netns "${right_ns}"
    ip -n "${left_ns}" addr add "${left_addr}" dev "${left_if}"
    ip -n "${right_ns}" addr add "${right_addr}" dev "${right_if}"
    ip -n "${left_ns}" link set "${left_if}" up
    ip -n "${right_ns}" link set "${right_if}" up
}

up() {
    # Refuse to overwrite a partial or active lab. Use `down` explicitly first.
    if namespace_exists "${CLIENT_NS}" || namespace_exists "${SERVER_NS}" \
        || namespace_exists "${LAN_NS}" \
        || link_exists "${CLIENT_IF}" || link_exists "${SERVER_IF}" \
        || link_exists "${SERVER_LAN_IF}" || link_exists "${LAN_IF}"; then
        echo "Routed lab resources already exist; inspect with '$0 status'." >&2
        exit 1
    fi

    for ns in "${CLIENT_NS}" "${SERVER_NS}" "${LAN_NS}"; do
        ip netns add "${ns}"
        ip -n "${ns}" link set lo up
    done

    connect "${CLIENT_NS}" "${CLIENT_IF}" "${CLIENT_ADDR}" \
        "${SERVER_NS}" "${SERVER_IF}" "${SERVER_ADDR}"
    connect "${SERVER_NS}" "${SERVER_LAN_IF}" "${SERVER_LAN_ADDR}" \
        "${LAN_NS}" "${LAN_IF}" "${LAN_ADDR}"

    echo "Routed namespace lab is ready."
}

# Routes the client's LAN traffic through the tunnel and back.
# Run it after quantunnel up is running in both qtunr-client and qtunr-server.
route() {
    # The client route attaches to qtun0, which exists only while quantunnel up runs.
    if ! ip -n "${CLIENT_NS}" link show qtun0 >/dev/null 2>&1; then
        echo "qtun0 does not exist in ${CLIENT_NS}; start quantunnel up there first." >&2
        exit 1
    fi

    ip -n "${CLIENT_NS}" route add "${LAN_SUBNET}" dev qtun0
    # sysctl is not an `ip` command, so it needs `ip netns exec` instead of `ip -n`.
    ip netns exec "${SERVER_NS}" sysctl -qw net.ipv4.ip_forward=1
    ip -n "${LAN_NS}" route add "${TUNNEL_SUBNET}" via "${SERVER_LAN_ADDR%/*}"

    echo "Routing configured. Test: sudo ip netns exec ${CLIENT_NS} ping -c 3 10.200.4.2"
}

# Replaces the LAN host's return route with NAT on the gateway, so the LAN
# host can reply without knowing the tunnel network exists. Run it after `route`.
nat() {
    # Remove the explicit return route so replies can come back only through NAT.
    if [[ -n "$(ip -n "${LAN_NS}" route show "${TUNNEL_SUBNET}")" ]]; then
        ip -n "${LAN_NS}" route del "${TUNNEL_SUBNET}"
    fi

    # Masquerade tunnel traffic leaving through the gateway's LAN interface.
    ip netns exec "${SERVER_NS}" nft -f - <<EOF
table ip quantunnel_nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr ${TUNNEL_SUBNET} oifname "${SERVER_LAN_IF}" masquerade
    }
}
EOF

    echo "NAT configured. ${LAN_NS} now sees tunnel traffic from ${SERVER_LAN_ADDR%/*}."
}

status() {
    # Show addresses, routes, and ARP/neighbor state for every routed hop.
    echo "Namespaces:"
    ip netns list | awk '{print $1}' | grep -E '^qtunr-(client|server|lan)$' || true

    for ns in "${CLIENT_NS}" "${SERVER_NS}" "${LAN_NS}"; do
        if namespace_exists "${ns}"; then
            echo
            echo "${ns}:"
            ip -n "${ns}" -brief address
            ip -n "${ns}" route
            ip -n "${ns}" neigh
        fi
    done
}

down() {
    # Deleting the namespaces also removes every veth endpoint they own.
    for ns in "${CLIENT_NS}" "${SERVER_NS}" "${LAN_NS}"; do
        if namespace_exists "${ns}"; then
            ip netns delete "${ns}"
        fi
    done
    echo "Routed namespace lab was removed."
}

require_root

case "${1:-}" in
    up) up ;;
    route) route ;;
    nat) nat ;;
    status) status ;;
    down) down ;;
    *)
        usage
        exit 2
        ;;
esac
