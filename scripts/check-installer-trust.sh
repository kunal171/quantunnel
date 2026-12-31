#!/usr/bin/env bash
# Test the release trust boundary without network access or root privileges.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TEST_DIR="$work"
mkdir "$work/bin" "$work/release"
file="quantunnel-1.2.3-$(uname -m)-unknown-linux-musl.tar.gz"
printf 'published' >"$work/release/$file"
scripts/stamp-get.sh 1.2.3 "$work/get.sh" "$work/release"
printf '#!/bin/sh\necho 0\n' >"$work/bin/id"
cat > "$work/bin/curl" <<'CURL'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
printf 'downloaded' >"$2"
CURL
cat > "$work/bin/gh" <<'GH'
#!/bin/sh
printf '%s\n' "$*" >"$TEST_DIR/verification"
exit 1
GH
cat > "$work/bin/tar" <<'TAR'
#!/bin/sh
touch "$TEST_DIR/unpack"
exit 1
TAR
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"

reject() {
    local expected="$1"
    shift
    if sh "$work/get.sh" --command-only "$@" >"$work/log" 2>&1; then
        echo "unexpected installation success" >&2
        exit 1
    fi
    grep -Fq "$expected" "$work/log" || { cat "$work/log"; exit 1; }
    test ! -e "$work/unpack"
}

# A good package reaches the mocked extraction step even without a sidecar.
sh "$work/get.sh" --command-only --from "$work/release" >/dev/null 2>&1 || true
test -e "$work/unpack"
rm "$work/unpack"
# A matching digest for a different file must never authenticate the target.
cp "$work/release/$file" "$work/release/other"
printf 'replaced' >"$work/release/$file"
(
    cd "$work/release"
    sha256sum other >"$file.sha256"
)
reject 'does not match its checksum' --from "$work/release"
sha256sum "$work/release/other" >>"$work/release/$file.sha256"
reject 'does not match its checksum' --from "$work/release"
# Even a pinned entry with the right digest for a different name is invalid.
cp "$work/get.sh" "$work/original.sh"
sed -i "s/  $file\$/  other/" "$work/get.sh"
reject 'no release digest' --from "$work/release"
mv "$work/original.sh" "$work/get.sh"
(cd "$work/release" && sha256sum "$file" >"$file.sha256")
reject 'does not match its checksum' --from "$work/release"
reject 'does not match its checksum'
test ! -e "$work/verification"
sed -i "/  $file\$/d" "$work/get.sh"
reject 'no release digest' --from "$work/release"
reject 'offline installation requires' --from "$work/release" --version 2.0.0
reject 'could not verify the release attestation' --version 2.0.0
grep -Fq 'attestation verify ' "$work/verification"
grep -Fq -- '--repo kunal171/quantunnel --signer-workflow kunal171/quantunnel/.github/workflows/release.yml --source-ref refs/tags/v2.0.0' "$work/verification"
echo 'Installer trust checks passed'

# Exercise the real package selection helpers with native and foreign libc
# versions on the same host. Do not run the installer's entry point.
# The sourced helpers read these variables and invoke the mock commands.
# shellcheck disable=SC2034,SC2329
(
    # shellcheck disable=SC1090
    source <(sed '/^main "\$@"$/d' packaging/get.sh)
    debian=amd64
    machine=x86_64
    dpkg-query() {
        case "$3" in
            libc6:amd64) echo "$native" ;;
            libc6) printf '%s%s' "$native" 2.40 ;;
            *) return 1 ;;
        esac
    }
    dpkg() {
        if [ "$1" = --print-architecture ]; then echo amd64; else command dpkg "$@"; fi
    }
    rpm() {
        case "$4" in
            glibc.x86_64) echo "$native" ;;
            glibc) printf '%s%s' "$native" 2.28 ;;
            *) return 1 ;;
        esac
    }
    native=2.28
    if libc_is_new_enough || rpm_libc_is_new_enough; then exit 1; fi
    native=2.35
    libc_is_new_enough
    rpm_libc_is_new_enough
    native=$'2.40\n2.28'
    if rpm_libc_is_new_enough; then exit 1; fi
)
echo "Native libc checks passed"
