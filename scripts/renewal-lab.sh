#!/usr/bin/env bash
# Loopback only. Apply a UDP payload ceiling inside a disposable network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --locked -p quantunnel-tunnel --lib --no-run
flags=(--net)
if [[ $(id -u) != 0 ]]; then flags+=(--user --map-root-user); fi
unshare "${flags[@]}" bash -eu <<'LAB'
ip link set lo up
nft add table ip lab
nft 'add chain ip lab input { type filter hook input priority 0; policy accept; }'
nft 'add rule ip lab input ip saddr 127.0.0.2 udp length > 1260 counter drop'
cargo test --offline --locked -p quantunnel-tunnel --lib renewal_udp_lab -- --ignored --nocapture
nft list chain ip lab input
LAB
