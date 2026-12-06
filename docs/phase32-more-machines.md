# Phase 32: packages for more machines

The packages were built on GitHub's newest Ubuntu runner, for one processor family. That
decided, by accident, who could install them: a program runs on the C library it was built
against and on newer ones, so the `.deb` asked for Ubuntu 24.04 or Debian 13, and only on
Intel and AMD processors. A server is usually a rented machine, and two common choices were
shut out: Arm instances, which are the larger free ones at more than one provider, and
Ubuntu 22.04, which is still what many images are.

## What changed

- **Built on the oldest system supported.** The release workflow builds on Ubuntu 22.04. The
  package's `Depends` line is measured from the programs, as before, and now reads
  `libc6 (>= 2.35)`: Ubuntu 22.04, Debian 12 (2.36), and everything after them.
- **Built once per processor family.** A matrix builds on an x86-64 runner and on an Arm
  runner, natively. No cross-compiler and no emulation: the tests run on the processor the
  package is for. Each build uploads its archive, its `.deb`, and their checksums; a second job
  collects them, verifies the checksums, checks that all four files are there, and publishes
  one release.
- **Tested where it is built.** CI has two more jobs, Ubuntu 22.04 on x86-64 and on Arm, which
  run the unit tests, the end-to-end script, the `systemd` check, the installer check and the
  package check. The package check installs the `.deb` with `apt` on that system, so a package
  that asked for a newer C library than its own build system would fail there.

Nothing in the programs changed. The first run on both systems passed as it was: 415 library
tests, 111 end-to-end checks, 30 `systemd` checks, and the installer and package checks.

## What that run established

- `nftables` 1.0.2, as in Ubuntu 22.04, accepts every ruleset the tunnel installs, including
  the server's translation table with its segment-size rules.
- `systemd` 249 accepts both units and their sandbox settings.
- Nothing in the tunnel, the daemon, or the application depends on the processor.

## Limits

- Debian 11 and Ubuntu 20.04 are too old (C library 2.31).
- No 32-bit Arm, so not a Raspberry Pi running a 32-bit system.
- No `.rpm`; Fedora and its relatives use the archive and its installer.
- The application has been run on Arm only by its headless tests.
- Still never run between two real machines.
