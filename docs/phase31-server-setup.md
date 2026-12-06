# Phase 31: a server in one command

After phase 30 the device side was a package and a button. The server side was still a page of
the guide: generate keys, write a configuration, start a service, turn on forwarding, write
`nftables` rules that are gone after a reboot, and remember to pass `--endpoint` and reload the
server on every invite. Nobody is going to run a server for a product whose server takes an
afternoon.

```bash
sudo quantunnel server setup office --endpoint 203.0.113.10
sudo quantunnel invite office laptop --full-tunnel --dns 9.9.9.9 --kill-switch
```

That is now all of it.

## The server passes traffic on by itself

A full tunnel sends all of a device's traffic to the server. What the server does with it was
"ordinary Linux routing, and stays host configuration". The two commands in the guide did not
survive a reboot, and a person who forgot them had a VPN that connected and reached nothing.

`nat = true` in a new `[server]` section makes it the server's own business, in the same way
as a client's routes and kill switch are the client's:

- IPv4 forwarding is turned on when the server starts. If the server turned it on, it turns it
  off again when it stops; if something else had it on, it is left alone.
- A table of its own, `ip quantunnel_nat`, masquerades packets from the tunnel's network that
  leave by any interface other than the tunnel. It does not need to know the name of the
  public interface, and traffic between two devices is untouched.
- The same table sets the maximum segment size of TCP connections through the tunnel to what
  the route allows. A tunnel has a smaller packet size than the network around it, and
  connections otherwise depend on "packet too big" messages that are often filtered.

It is installed after the interface exists and removed when the server stops, by a value that
also removes it when the server ends with an error. Nothing is written to `/etc`.

## The server knows where it is reached

`endpoint` in `[server]` is the address devices use. `invite::create` takes the endpoint from
its options, then from the file, then from `listen` if that is a single address. A server
behind an address translation, which is every rented machine, needs to be told once.

`server setup` finds the address only when the machine has it: it asks the system which
address it would send from, without sending anything, and uses it if it is public. Otherwise it
stops and says which address it found and that the provider's console shows the right one. It
does not ask a service on the internet what the machine's address is: that would be a request
to a third party from a tool whose purpose is privacy, and it would be wrong whenever the
machine has more than one address.

## `quantunnel server setup`

The library part is `setup::create_server`: validate the name, refuse if any of the three
files exists, check that the configuration it is about to write is one that loads, create the
directory with mode `0700` if it is new, write the key pair, write the configuration, and
remove the keys again if that last step fails.

The command adds what belongs to one machine:

- `systemctl enable --now quantunnel@<name>`, if the unit is installed and the files are in
  `/etc/quantunnel`. Otherwise it prints the command that starts the server by hand.
- A look at the machine's firewall. For `ufw`, `firewalld`, and rules saved in
  `/etc/iptables/rules.v4` it prints the commands that open the port and, with `nat`, let
  traffic pass through the tunnel interface. It does not run them: a firewall someone else
  configured is theirs to change.
- A reminder about the provider's firewall, which no command on the machine can see.
- The invite command to run next.

`invite` and `revoke` accept the network's name for `/etc/quantunnel/<name>.toml`, and reload
`quantunnel@<name>` when that unit is active. The old two-step, where a device that had been
invited could not connect until someone remembered `systemctl reload`, is gone for servers that
run as a service.

## Tests

- 5 tests of `setup`: a new server loads, has the right modes, and invites and revokes with no
  endpoint given; an existing network is never overwritten, even by a leftover key; six kinds
  of setup that could not start are refused with nothing written; a server without a status
  socket or translation; which addresses count as public.
- 2 tests of the configuration: the `[server]` section and its errors; a client refuses it.
- 2 tests of the firewall module: the translation's ruleset exactly, and forwarding turned on
  only when it was off.
- 1 test of the firewall commands for each of the three firewalls.
- 2 command-line tests: `server setup` end to end with `check`, `invite`, and `join`; and what
  it refuses.
- End to end, 7 new checks with a third namespace standing in for the internet, which has no
  route back to the tunnel or to the device: a device connected to a server made by
  `server setup` reaches it, so the server's translation is what made the reply possible; the
  device reaches it only through the server; stopping the server removes the table and turns
  forwarding off.
- Under real `systemd` in CI, 6 new checks: `server setup` leaves a running, enabled service;
  the sandboxed server turns forwarding on and installs its table; its status socket answers;
  `invite` and `revoke` by name reload it; stopping it removes the table and restores
  forwarding.

## Limits

- IPv4 only, as the tunnel is.
- `server setup` prints firewall commands; it does not run them. The `firewalld` commands
  are the least tested of the three.
- The provider's firewall is a manual step and always will be from the machine's side.
- The release packages are x86-64 only, so the server has to be too.
- One server process per interface name: a second network on the same machine needs
  `name = "qtun1"` written by hand.
- Still never run between two real machines. This phase is what makes that test short.
