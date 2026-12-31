# Asking a running tunnel

A running tunnel can answer the question "what are you doing?" over a Unix socket. Name the
socket in the configuration:

```toml
[interface]
role          = "client"
address       = "10.210.0.2/24"
private_key   = "laptop.key"
status_socket = "/run/quantunnel/office.sock"
```

and ask with the same configuration file:

```bash
sudo quantunnel status /etc/quantunnel/office.toml
```

```text
role       client
interface  qtun0, UDP 0.0.0.0:43210
identity   9bff07d4…
uptime     2h 14m 3s (version 0.5.0)
peer       server 097ba05a…, established at 203.0.113.10:51820
           sent 8421 packets (12.3 MB), received 71002 packets (98.1 MB), 67 rekeys, handshake 42s ago, heard 1s ago
```

On a server, every peer gets its lines, with the address it was last heard from. Before them
are the number of handshakes waiting for a client to continue, and how many datagrams have
arrived from anyone since the server started. Zero there, on a server that devices have tried
to reach, means a firewall is dropping them on the way; see
[When a device cannot connect](server.md#when-a-device-cannot-connect).

```text
role       server
interface  qtun0, UDP 0.0.0.0:51820
identity   097ba05a…
uptime     3d 1h 0m 12s (version 0.5.0)
handshakes 0 pending
arrived    79431 datagrams since it started
peer       laptop 9bff07d4…, established at 198.51.100.7:40123
           sent 71002 packets (98.1 MB), received 8421 packets (12.3 MB), 67 rekeys, handshake 42s ago, heard 1s ago
peer       phone  4c1e9a30…, handshaking
           sent 0 packets (0 B), received 0 packets (0 B), 0 rekeys, no handshake yet
```

A peer is `handshaking` until its first session, `established` while it has one, and
`reconnecting` after its sessions were dropped. A server peer that has never connected has no
address.

The second line of each peer is what has been carried for it since the tunnel started, across
rekeys and reconnects: inner packets and bytes each way, the number of rekeys, and how long ago
the last handshake completed and the last authenticated frame arrived. Frames that failed to
authenticate are counted too and shown as `N frames rejected` when there are any. `heard` moves
with every authenticated frame, keepalives included, so an idle but healthy peer was heard within
the last keepalive interval.

## JSON

`--json` prints the same report as a JSON document:

```bash
quantunnel status --json /etc/quantunnel/office.toml
```

```json
{
  "version": "0.4.0",
  "role": "server",
  "interface": "qtun0",
  "identity": "097ba05a…",
  "listen": "0.0.0.0:51820",
  "uptime_seconds": 262812,
  "peers": [
    {
      "name": "laptop", "identity": "9bff07d4…", "state": "established", "endpoint": "198.51.100.7:40123",
      "traffic": {
        "packets_sent": 71002, "bytes_sent": 98100000, "packets_received": 8421, "bytes_received": 12300000,
        "frames_rejected": 0, "rekeys": 67, "seconds_since_handshake": 42, "seconds_since_received": 1
      }
    },
    {
      "name": "phone", "identity": "4c1e9a30…", "state": "handshaking",
      "traffic": { "packets_sent": 0, "bytes_sent": 0, "packets_received": 0, "bytes_received": 0, "frames_rejected": 0, "rekeys": 0 }
    }
  ],
  "server": { "pending_handshakes": 0, "under_load": false, "datagrams_received": 79431 }
}
```

`endpoint` is left out while unknown, the two `seconds_since_…` fields are left out before the
first handshake and the first frame, and `server` is only present for a server. Byte counts are
of inner IP packets, what the applications sent, not of the encrypted datagrams.

## The protocol

The socket speaks the simplest protocol that works: connect, read one JSON document, and the
tunnel closes the connection. Nothing you send is read, so nothing a client sends can affect the
tunnel. Any language can use it, and so can `nc`:

```bash
nc -U /run/quantunnel/office.sock
```

## Who can ask

The socket file is owned by the user who runs the tunnel, root under `systemd`, and is created
with mode `0600`, so only that user gets an answer. The report names identities and addresses,
nothing secret, so you may widen that with `chmod` on the socket after the tunnel starts.

## Under systemd

The unit template creates `/run/quantunnel` for exactly this, so a service's configuration can
say `status_socket = "/run/quantunnel/office.sock"`. The rest of the filesystem is read-only to
the service. See [Running as a service](systemd.md).

## Housekeeping

Use a trusted directory owned by root or the process user. Both status and daemon control
sockets refuse group- or world-writable directories unless the sticky bit protects the entries.
A missing status directory is created with mode `0700`. Publishing the socket needs access
to `/proc/self/fd` and a filesystem supporting hard links.

On shutdown Quantunnel removes the socket only if its device and inode still match.
On startup it can replace its own stale stream socket after a refused connection.
A live listener, a different owner's socket, a symlink or an ordinary file blocks startup.
