#!/usr/bin/env bash
# Exercise the release workflow's file selection without publishing anything.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
ln -s "$root/scripts" scripts
ln -s "$root/packaging" packaging
for pair in x86_64:amd64 aarch64:arm64; do
    arch=${pair%:*}
    dir=artifacts/packages-$arch-unknown-linux-gnu
    mkdir -p "$dir"
    (
        cd "$dir"
        for file in quantunnel-1.2.3-"$arch"-unknown-linux-{gnu,musl}.tar.gz \
            "quantunnel_1.2.3_${pair#*:}.deb" quantunnel{,-app}-1.2.3-1."$arch".rpm \
            quantunnel-unexpected.rpm; do
            echo "$file" >"$file"
            sha256sum "$file" >"$file.sha256"
        done
        "$root/scripts/release-files.sh" 1.2.3 "$arch" > "$work/$arch"
        test "$(wc -l < "$work/$arch")" -eq 10
    )
done
scripts/release-files.sh 1.2.3 publish > files
test "$(sort -u files | wc -l)" -eq 22
while read -r path; do
    test -s "$path"
done < files
test ! -e release/quantunnel-unexpected.rpm
if grep -q unexpected release/get.sh; then exit 1; fi
(cd release && sha256sum -c --quiet ./*.sha256)

# A correct digest for the wrong filename must not pass validation.
mv release original
file="$dir/quantunnel_1.2.3_arm64.deb"
sed -i 's/arm64/amd64/' "$file.sha256"
if scripts/release-files.sh 1.2.3 publish >/dev/null 2>&1; then
    echo "accepted a misnamed checksum" >&2
    exit 1
fi
test ! -e release/get.sh
echo "Release file checks passed"
