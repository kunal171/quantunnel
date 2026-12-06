#!/usr/bin/env bash
# Runs scripts/e2e.sh inside a container of another distribution, to check
# real tunnels against that system's own tools: its nftables, its iproute.
#
#   scripts/e2e-in.sh <image> <path-to-a-statically-linked-quantunnel>
#
# The command has to be the statically linked one: the container's C
# library is not this machine's. The kernel is this machine's either way.
# The container is privileged, because the test creates network namespaces
# and interfaces; nothing on the host is changed.
#
# Needs: docker. Knows images that install packages with dnf or microdnf.

set -Eeuo pipefail

IMAGE="$1"
BINARY="$(realpath "$2")"
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"

docker run --rm --privileged \
    -v "$SCRIPTS:/src/scripts:ro" \
    -v "$BINARY:/usr/local/bin/quantunnel:ro" \
    "$IMAGE" sh -c '
        set -eu
        install="dnf install -y -q"
        command -v dnf >/dev/null 2>&1 || install="microdnf install -y"
        $install nftables iproute iputils util-linux procps-ng >/dev/null 2>&1 || {
            echo "could not install the tools the test needs" >&2
            exit 1
        }
        echo "$(. /etc/os-release && echo "$PRETTY_NAME"), $(nft --version)"
        exec /src/scripts/e2e.sh /usr/local/bin/quantunnel
    '
