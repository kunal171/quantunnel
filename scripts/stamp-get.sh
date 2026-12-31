#!/usr/bin/env bash
# Writes the installer as a release publishes it: packaging/get.sh
# with the release's version filled in, so that the copy a person downloads
# installs the release it came from.
#
#   scripts/stamp-get.sh <version> <output-file> <package-directory>

set -Eeuo pipefail

VERSION="$1"
OUTPUT="$2"
PACKAGES="$3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "'$VERSION' is not a version" >&2; exit 1; }
[ "$(grep -c '^VERSION=""$' "$ROOT/packaging/get.sh")" = 1 ] ||
    { echo "packaging/get.sh has no empty VERSION line to fill in" >&2; exit 1; }

# Only generated filenames and SHA-256 digests may enter the shell script.
manifest="$(mktemp)"
trap 'rm -f "$manifest"' EXIT
(
    cd "$PACKAGES"
    shopt -s nullglob
    for file in quantunnel_*.deb quantunnel-*.rpm quantunnel-*.tar.gz; do
        [[ "$file" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid release filename" >&2; exit 1; }
        sha256sum "$file"
    done
) > "$manifest"
test -s "$manifest"
sed -e "s/^VERSION=\"\"\$/VERSION=\"$VERSION\"/" \
    -e "/^# RELEASE_DIGESTS$/r $manifest" -e '/^# RELEASE_DIGESTS$/d' \
    "$ROOT/packaging/get.sh" > "$OUTPUT"
grep -Fxq "VERSION=\"$VERSION\"" "$OUTPUT"
grep -Fxq "$(head -n 1 "$manifest")" "$OUTPUT"
chmod 0755 "$OUTPUT"
