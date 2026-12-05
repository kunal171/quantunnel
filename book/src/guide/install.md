# Install

## Requirements

- Linux
- `iproute2` (the `ip` command)
- root or `CAP_NET_ADMIN`, to create the tunnel interface
- `systemd-resolved`, only for the `dns` option
- `nftables` (the `nft` command), only for the kill switch and the IPv6 block

## A released binary

Each [release](https://github.com/kunal171/quantunnel/releases) has a Linux x86-64 binary and
its SHA-256 checksum.

```bash
tar xzf quantunnel-*-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 quantunnel-*/quantunnel /usr/local/bin/
quantunnel --version
```

The archive also holds `systemd/quantunnel@.service`, for [running the tunnel as a
service](systemd.md).

## From source

You need a stable Rust toolchain.

```bash
git clone https://github.com/kunal171/quantunnel
cd quantunnel
cargo build --release
sudo install -m 0755 target/release/quantunnel /usr/local/bin/
```

The unit file is in `packaging/systemd/`.

## As a dependency

See the [SDK overview](../sdk/overview.md).
