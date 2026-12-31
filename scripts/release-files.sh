#!/usr/bin/env bash
# Emit only verified relative paths, one per line, for upload or publication.
set -euo pipefail
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1

packages() {
    local machine=$1 deb
    case "$machine" in
        x86_64) deb=amd64 ;;
        aarch64) deb=arm64 ;;
        *) exit 1 ;;
    esac
    printf '%s\n' "quantunnel-$version-$machine-unknown-linux-gnu.tar.gz" \
        "quantunnel-$version-$machine-unknown-linux-musl.tar.gz" \
        "quantunnel_${version}_$deb.deb" \
        "quantunnel-$version-1.$machine.rpm" \
        "quantunnel-app-$version-1.$machine.rpm"
}

verify() {
    local file=$1
    for path in "$file" "$file.sha256"; do
        [[ -f $path && -s $path && ! -L $path ]] || { echo "Invalid file: $path" >&2; exit 1; }
    done
    # Compare the entire line, including the filename, without following a
    # path supplied by the checksum file.
    sha256sum "$file" | cmp - "$file.sha256" >&2
}

if [[ $2 == publish ]]; then
    mkdir release
    for arch in x86_64 aarch64; do
        (
            cd "artifacts/packages-$arch-unknown-linux-gnu"
            packages "$arch" | while read -r name; do
                verify "$name"
                cp "$name" "$name.sha256" ../../release/
                printf 'release/%s\n' "$name" "$name.sha256"
            done
        )
    done
    # Only the ten verified packages can enter the installer's digest list.
    scripts/stamp-get.sh "$version" release/get.sh release
    (cd release && sha256sum get.sh > get.sh.sha256 && verify get.sh)
    printf '%s\n' release/get.sh release/get.sh.sha256
else
    packages "$2" | while read -r name; do
        verify "$name"
        printf '%s\n' "$name" "$name.sha256"
    done
fi
