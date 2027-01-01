#!/usr/bin/env bash
# Regenerate the two boundary grids without modifying the working tree.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cargo test --release --locked -p quantunnel-tunnel --lib mobility_sweep -- --ignored --nocapture >"$out/mobility.log"
cargo test --release --locked -p quantunnel-tunnel --lib renewal_grid -- --ignored --nocapture >"$out/renewal.log"
{
    echo 'outage_ms,delayed,policy,phase_ms,delivery_ms,client_bytes'
    sed -n 's/^phase,//p' "$out/mobility.log"
} >"$out/mobility-trials.csv"
for study in mobility renewal; do
    grep -E '^(outage_ms,|up,down,|[0-9]+,)' "$out/$study.log" >"$out/$study-results.csv"
    diff -u "docs/$study-results.csv" "$out/$study-results.csv"
done
diff -u docs/mobility-trials.csv "$out/mobility-trials.csv"
echo "Both grids and all mobility phase observations match."
