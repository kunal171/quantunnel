#!/usr/bin/env bash
# Use the same verified mdBook binary for pull requests and GitHub Pages.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive=mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz
digest=3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7
(
    cd "$work"
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o "$archive" \
        "https://github.com/rust-lang/mdBook/releases/download/v0.5.4/$archive"
    printf '%s  %s\n' "$digest" "$archive" | sha256sum --check -
    tar -xzf "$archive" mdbook
)
"$work/mdbook" build book
