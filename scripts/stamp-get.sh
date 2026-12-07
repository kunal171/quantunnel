#!/usr/bin/env bash
# Writes the one-line installer as a release publishes it: packaging/get.sh
# with the release's version filled in, so that the copy a person downloads
# installs the release it came from.
#
#   scripts/stamp-get.sh <version> <output-file>

set -Eeuo pipefail

VERSION="$1"
OUTPUT="$2"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "'$VERSION' is not a version" >&2; exit 1; }
[ "$(grep -c '^VERSION=""$' "$ROOT/packaging/get.sh")" = 1 ] ||
    { echo "packaging/get.sh has no empty VERSION line to fill in" >&2; exit 1; }

sed "s/^VERSION=\"\"\$/VERSION=\"$VERSION\"/" "$ROOT/packaging/get.sh" > "$OUTPUT"
grep -qx "VERSION=\"$VERSION\"" "$OUTPUT"
chmod 0755 "$OUTPUT"
