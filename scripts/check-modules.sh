#!/usr/bin/env bash
# Workspace builds unify features. Exercise the public layers one at a time.
set -euo pipefail
cd "$(dirname "$0")/.."

check_layer() {
    local package=$1 forbidden=$2
    shift 2
    local args=(--locked --no-default-features -p "$package" "$@")
    cargo check --lib "${args[@]}"
    local tree
    tree=$(cargo tree "${args[@]}" --edges normal --prefix none)
    if grep -E "^($forbidden) " <<<"$tree"; then
        echo "Unexpected dependency in $package $*" >&2
        exit 1
    fi
}

linux='quantunnel-platform-linux|quantunnel-daemon|tun|toml|serde_json|rustix|tempfile'
cli='clap|quantunnel-cli'
runtime='tokio|quantunnel-runtime'
check_layer quantunnel-wire "$linux|$cli|$runtime|quantunnel-crypto|ml-kem|x25519-dalek"
check_layer quantunnel-handshake "$linux|$cli|$runtime|quantunnel-tunnel"
check_layer quantunnel-tunnel "$linux|$cli|$runtime"
check_layer quantunnel "$linux|$cli|$runtime"
check_layer quantunnel "$linux|$cli" --features runtime
check_layer quantunnel "$cli" --features linux

cargo run --locked --no-default-features --example in_memory
cargo test --locked --no-default-features --features runtime --test tunnel_loopback
