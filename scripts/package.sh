#!/usr/bin/env bash
# Assembles a release directory: what a release archive unpacks to.
#
#   scripts/package.sh <directory-with-the-built-binaries> <output-directory>
#
# The release workflow archives the result; CI installs from it, so the
# installer is tested against exactly what is published.

set -Eeuo pipefail

BUILT="$(realpath "$1")"
OUTPUT="$2"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

[ -x "$BUILT/quantunnel" ] || { echo "$BUILT/quantunnel is missing" >&2; exit 1; }
[ ! -e "$OUTPUT" ] || { echo "$OUTPUT already exists" >&2; exit 1; }

mkdir -p "$OUTPUT"
install -m 0755 "$BUILT/quantunnel" "$OUTPUT/quantunnel"

# Without the application the archive is still a complete server install.
if [ -x "$BUILT/quantunnel-app" ]; then
    install -m 0755 "$BUILT/quantunnel-app" "$OUTPUT/quantunnel-app"
    cp -r "$ROOT/packaging/desktop" "$OUTPUT/desktop"
fi

install -m 0755 "$ROOT/packaging/install.sh" "$OUTPUT/install.sh"
cp "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$OUTPUT/"
cp -r "$ROOT/examples/config" "$OUTPUT/examples"
cp -r "$ROOT/packaging/systemd" "$OUTPUT/systemd"
cp -r "$ROOT/packaging/sysusers.d" "$OUTPUT/sysusers.d"
