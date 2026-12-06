# Quick start

This sets up a server and connects one device to it. Both need `quantunnel`
[installed](install.md).

## 1. Set up the server

Create the server's identity and a configuration with no devices yet:

```bash
sudo mkdir -p /etc/quantunnel && cd /etc/quantunnel
sudo quantunnel keygen server.key server.pub
```

`/etc/quantunnel/office.toml`:

```toml
[interface]
role        = "server"
address     = "10.210.0.1/24"
private_key = "server.key"
listen      = "0.0.0.0:51820"
```

Start it:

```bash
sudo quantunnel up /etc/quantunnel/office.toml
```

Open UDP port 51820 in the host's firewall. To keep it running across reboots, see
[Running as a service](systemd.md).

## 2. Invite a device

On the server, with the address devices will use to reach it:

```bash
sudo quantunnel invite /etc/quantunnel/office.toml laptop --endpoint 203.0.113.10:51820
sudo systemctl reload quantunnel@office      # or: sudo kill -HUP "$(pidof quantunnel)"
```

This writes `laptop.invite`. The device's address and keys have been chosen for you, and the
server now knows the device.

Send `laptop.invite` to the device over a channel you trust. **It contains the device's private
key**, so treat it like a password.

## 3. Join from the device

```bash
sudo quantunnel join laptop.invite
sudo quantunnel up /etc/quantunnel/office.toml
ping 10.210.0.1
```

Delete `laptop.invite` on both machines once the device is connected.

On a desktop, skip the terminal: install [the application](app.md), choose `laptop.invite` in
its window, and click **Connect**. It uses [the daemon](daemon.md), which also gives you
`quantunnel net connect` without `sudo`.

## Next

- Send *all* of a device's traffic through the tunnel: add `--full-tunnel` to the invite. See
  [Inviting devices](invites.md) and [Full tunnel, DNS, and the kill switch](full-tunnel.md).
- Let devices reach the internet through the server: [Running a server](server.md).
- Prefer to write the files yourself, or need a key the server has never seen? See
  [Doing it by hand](invites.md#doing-it-by-hand).
