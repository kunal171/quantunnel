# Phase 29: a package, and the last manual steps

After phase 28 a person could install Quantunnel and click Connect, with three things still in
the way:

1. Installing meant unpacking an archive and running a script in a terminal.
2. After installing they had to log out and in before anything worked.
3. After a reboot they were silently disconnected.

This phase removes all three.

## A Debian package

`scripts/build-deb.sh` turns the release directory into `quantunnel_<version>_amd64.deb` with
nothing but `dpkg-deb`. It installs under `/usr`, rewrites the units' `ExecStart` to match,
creates the group, enables and starts the daemon, and adds the person who installed it to the
group: the user behind `sudo`, or behind the desktop's password window (`PKEXEC_UID`).

- **Dependencies are measured, not guessed.** The `libc6` version in `Depends` is the newest
  symbol version the two programs ask for, read with `objdump`, so the package refuses to
  install where it could not run.
- **Removing keeps the keys; purging deletes them.** That is what the two words mean to `apt`,
  and a person who removes a VPN client to reinstall it should not lose their networks.
- **An upgrade restarts the daemon**, and the daemon reconnects by itself (below).
- **The package and the installer do not overlap**: `/usr` and `/usr/local`.

The installer from phase 28 stays, for distributions that are not Debian's.

## Admission by user, not by file mode

In phase 27 the socket was `0660` and owned by the `quantunnel` group, so the kernel decided
who could connect. That is simple and it is why step 2 existed: a process's groups are fixed
when its session starts, so being added to a group does nothing until the next login.

Now, with `--group`, the socket is open to connections and the daemon decides per connection:

1. The kernel says which user is at the other end (`SO_PEERCRED`). The client cannot lie
   about it.
2. Root and the daemon's own user are admitted.
3. Anyone else is admitted if `/etc/passwd` and `/etc/group`, read at that moment, say they
   are a member: by primary group, or by being listed.
4. A user who is not admitted gets `{"result":"forbidden"}`. Their request is taken off the
   socket, so the answer reaches them, and is never parsed.

### What this changes

- Being added to the group, and being removed from it, take effect at the next request.
- The *user* decides, not the groups a process runs with. A process running with the group
  as a non-member is refused, which the old scheme allowed. The CI check runs its member
  without the group and its stranger with it, to hold this in place.
- The daemon now speaks to processes it does not trust, which it did not before. What they can
  reach is small: `accept`, a credential check, a read with a two-second limit and a 64 KiB
  cap whose contents are dropped, and a fixed answer. Requests are still handled one at a
  time, so a stranger can delay others by at most two seconds per connection, and cannot
  change anything.

### What it does not do

- Users and groups from a directory service (LDAP, SSSD) are not in the two files. Such a user
  is refused, never admitted by mistake. Resolving them properly means calling the C library's
  `getgrouplist`, which this crate would need `unsafe` or a new dependency for.
- A file that cannot be read admits nobody but root and the daemon's own user.

`ControlSocket::bind_checked` exposes the mechanism with a rule of the embedding program's own.

## "Allow me to use Quantunnel…"

A package installed through a software centre has no `sudo` user to add. The application now
handles that itself: when the daemon answers `forbidden`, the window explains why and offers a
button that runs `pkexec usermod -aG quantunnel <user>`. `pkexec` shows the desktop's own
password window; the application never sees the password. Because admission is looked up per
request, the window carries on by itself a second later.

The user name comes from the environment and is passed to a command, so it is checked against
the shape of a user name first and passed as one argument, never through a shell. The command
is also shown, to copy, for desktops without `pkexec`.

## A connection lasts until it is disconnected

The daemon records the connected network in `/var/lib/quantunnel/daemon.json`, and connects it
again when it starts, before it reports ready and before anyone logs in.

The rule is about whose decision it was:

| What happened | Remembered? |
|---|---|
| The person connected | Yes, from then on |
| The person disconnected | No |
| The daemon stopped: reboot, upgrade, `systemctl stop` | Yes |
| The tunnel failed | Yes; tried again at the next start |
| The network was left | No |

So `Request::Disconnect` forgets and `Manager::shutdown` does not. With a kill switch this is
the behaviour people expect of a VPN: after a reboot the traffic is blocked until the tunnel
is back, not flowing freely until someone opens a window.

Restoring starts the tunnel and returns; it does not wait for the handshake, so an unreachable
server never delays the daemon's readiness. The record is written to a temporary file and
renamed. A record that cannot be read, or that names something that is not a network, is
ignored. Failing to write it costs only the reconnection and never fails a request.

`--no-restore` gives the old behaviour.

## Tests

- 8 new daemon tests: membership by primary group and by listing, with look-alike names;
  refusal before a request is read; the socket's owner always admitted; restore across three
  "restarts"; restore of a tunnel that died; restore that fails and works the next time;
  rubbish in the record; a left network forgotten.
- 3 new application tests and one rewritten: the Allow button, the password window dismissed, user names that
  are not user names, and `forbidden` treated as "out of reach".
- End to end: the daemon is stopped while connected and started again, the tunnel and its
  kill switch come back and carry traffic; after `disconnect` and another restart, nothing.
- Under real `systemd` in CI: a member who runs without the group is admitted and a stranger
  who runs with it is refused; a user added to the group is admitted at the next request and
  refused again once removed; a restarted unit reconnects, which also proves the state
  directory is writable inside the sandbox.
- The package in CI: built, installed with `apt`, service active and enabled from `/usr/bin`,
  usable without privileges by the installing user at once, reinstalled, removed (networks
  kept), purged (networks gone).

## Limits

- The package needs the C library of the system it was built on or newer: Ubuntu 24.04,
  Debian 13. There is no package repository, so no automatic updates.
- No `.rpm`. Fedora and others use the installer.
- A tunnel that fails while the daemon keeps running is not restarted until the daemon is.
- The Allow button needs `pkexec`, which desktops have and minimal systems may not.
- Still one network at a time, Linux only, and never yet run between two real machines.
