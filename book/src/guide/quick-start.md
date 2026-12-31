# Quick start

This sets up a server and connects one device to it. First
[verify and install Quantunnel](install.md#verify-a-release-before-installing) on both machines.

## 1. Set up the server

On the machine that will be the server, one command creates its keys and configuration and
starts it as a service:

```bash
sudo quantunnel server setup office --endpoint 203.0.113.10 --open-firewall
```

`--endpoint` is the public address devices will use to reach this machine. On a rented machine
it is the address the provider shows in its console; the machine itself usually has only a
private one, and the command says so if you leave the option out. `--open-firewall` opens the
machine's own firewall for the server, if it has one; without it the command prints what to
run.

```text
network    office
config     /etc/quantunnel/office.toml
identity   4b94556b…
listens    UDP port 51820 on every address
reached at 203.0.113.10:51820
traffic    devices reach each other and, through this machine, the internet

The server is running as quantunnel@office and starts with the machine.
```

It then says what it opened in the machine's firewall, and lists what is left for you: a
reminder to allow UDP port 51820 in the provider's console, which no command on the machine
can do. See [Running a server](server.md) for what the command does and for
rented machines.

## 2. Invite a device

On the server:

```bash
sudo quantunnel invite office laptop --full-tunnel --dns 9.9.9.9 --kill-switch
```

This writes `laptop.invite`. The device's address and keys have been chosen for you, and the
running server knows the device at once. The three options make it an ordinary VPN: all of the
device's traffic goes through the server. Leave them out to reach only the network's own
addresses.

Send `laptop.invite` to the device over a channel you trust. **It contains the device's private
key**, so treat it like a password.

## 3. Join from the device

Install [the package](install.md), open **Quantunnel**, choose `laptop.invite` in its window,
and click **Connect**. See [the application](app.md).

Grant access once with **Allow me to use Quantunnel…** or have an administrator run
`sudo usermod -aG quantunnel alice` for the intended account. Only authorize trusted
users because they can change routing for the entire device.

Once authorized, you can also connect from a terminal:

```bash
quantunnel net join laptop.invite
quantunnel net connect office
ping 10.210.0.1
```

Both use [the daemon](daemon.md), which keeps the connection across reboots. Delete
`laptop.invite` on both machines once the device is connected.

If the device stays at "connecting", run `sudo quantunnel server doctor office` on the server:
it says [what is in the way](server.md#when-a-device-cannot-connect).

## Next

- What the invite options do: [Inviting devices](invites.md) and
  [Full tunnel, DNS, and the kill switch](full-tunnel.md).
- Firewalls, rented machines, and what the server does to pass traffic on:
  [Running a server](server.md).
- Prefer to write the files yourself, or need a key the server has never seen? See
  [Doing it by hand](invites.md#doing-it-by-hand).
