# Phase 30: staying connected

After phase 29 a connection came back after a reboot. It did not come back after anything
else: a tunnel that stopped while the daemon kept running stayed stopped, shown as `failed`,
until a person noticed and clicked. For someone who installed a VPN to be on their network,
"connected" has to mean "connected until I say otherwise".

## The daemon starts a stopped tunnel again

A network that was connected is wanted until a `Request::Disconnect`. When its tunnel ends
without being asked to, `Manager` plans another attempt instead of recording a failure:

- The pause is 1 s after the first failure and doubles with each one after it, up to 60 s.
  There is no last attempt.
- A tunnel that held for 60 s starts the pauses over. One that starts and ends again within
  seconds does not, so a tunnel that flaps cannot make the daemon spin.
- A connection restored at start that cannot start is tried again in the same way, instead of
  waiting for the next reboot.
- A network whose files are gone is given up and forgotten.

The network is `reconnecting` meanwhile, with the reason in `error`. `failed` is left with one
meaning: a connection someone asked for could not start, and nothing is trying.

While it is being reconnected a network is still the one in use. Connecting another network
or leaving this one is refused, as for a running tunnel. `connect` on it makes the next
attempt now, and an attempt that fails is an error while the attempts go on. `disconnect` ends
them and answers as it does for a running tunnel.

### How the manager gets to act

`Manager` has no task of its own; that is what lets a program drive it directly and tests run
it without a socket. Two methods give it the chance to act between requests:

- `attention()` completes when the tunnel has ended or the next attempt is due, and waits
  for ever when nothing is connected. It can be dropped at any point.
- `tend()` notices the ended tunnel, or makes the attempt.

`ControlSocket::serve` selects between the next connection and `attention()`, so the daemon
needs no timer of its own and wakes only when there is something to do.

A task's result can be taken only once, and `attention` may see a tunnel end before anything
else looks at it. It keeps the result in the tunnel's record, and `reap` uses that instead of
awaiting the task a second time.

## A deleted interface ends the tunnel

The end-to-end test for the above deleted the tunnel's interface and waited for the daemon to
notice. It never did. The tunnel went on running, answered on its status socket, and reported
itself connected, while carrying nothing.

Reading from a TUN descriptor whose interface has been deleted does not fail. The kernel
reports the descriptor as in error without reporting it as readable, and a reader that waits
for "readable" is never woken. `TunDevice::recv` now checks every two seconds that the
interface it created still exists, by its kernel index, so another interface taking the same
name does not pass for it, and fails with "the interface … was removed" when it does not.

The tunnel then ends with an error. Under the daemon it is started again; under
`quantunnel@.service`, `Restart=on-failure` does the same.

This looks like a gap in the `tun` crate's asynchronous device rather than in this project:
waiting with an interest in errors as well as in readability would let the read fail by
itself. It has not been reported upstream yet; the check here does not depend on it.

## The kill switch between attempts, and after them

A tunnel with a kill switch leaves it in place when it ends with an error. That was already
so, and it is what keeps the device closed while the daemon tries again. The next tunnel
replaces it.

It also meant that a person who disconnected a network that had failed stayed closed off
until they ran `quantunnel kill-switch off` in a terminal. `Manager::with_release` gives the
manager a function that undoes what a failed tunnel left, and the manager calls it when a
network that is not running stops being wanted:

- on `disconnect`, if the network was being reconnected or the tunnel did not stop cleanly;
- when a connection that was asked for could not start;
- when a network being reconnected has been removed.

Stopping the daemon is not one of them. `Manager::linux` passes `remove_kill_switch`.

## The application

Nothing new to click. **Reconnecting to office…** now also covers a stopped tunnel, and the
line under it says "The connection stopped and is being started again: …", with "Traffic is
blocked until it is back" for a network with a kill switch. **Cancel** disconnects.

## Tests

- 8 new daemon tests on paused time: a tunnel that ends is started again after exactly the
  first pause; pauses of 2, 4, 8, 10, 10, 10 s with a first pause of 2 s and a longest of
  10 s; a tunnel that held starts them over and one that did not does not; disconnecting ends
  the attempts and forgets the network; a network being reconnected refuses another
  connection and a leave, and `connect` on it tries at once; a removed network is given up;
  stopping the manager keeps the wish; the release function is called in the three cases and
  in no other; a served manager reconnects with no request arriving.
- 3 existing daemon tests changed from `failed` to `reconnecting`.
- 1 application test extended with the new wording.
- End to end, 14 new checks: the interface is deleted, the daemon notices, starts the tunnel
  again, it connects and carries traffic with its kill switch; with the interface's name
  taken by something else the network is `reconnecting`, the kill switch holds and nothing
  leaves; `disconnect` then ends the attempts, removes the kill switch and opens the device;
  the network connects again once the name is free.
- Under real `systemd` in CI: the interface is deleted and the sandboxed daemon starts the
  tunnel again. The check for "connected" there matched "disconnected" as well; it now
  matches the state exactly.

## Limits

- Detecting a deleted interface takes up to two seconds.
- A tunnel that can never start, for example because its key file was deleted, is tried once
  a minute for ever. The reason is shown; nothing gives up on the person's behalf.
- A user-space check stands in for what the read should report by itself.
- Still one network at a time, Linux only, and never yet run between two real machines.
