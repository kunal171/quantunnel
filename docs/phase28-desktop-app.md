# Phase 28: the desktop application

The goal set for the project is a product that a non-technical person installs and clicks.
Phase 26 made joining one file, phase 27 took root out of connecting. This phase is the part
the person sees: a window, and an installer that sets up everything behind it.

```text
 quantunnel-app (no privileges)                      quantunnel daemon (root, sandboxed)
 ┌──────────┐  actions   ┌────────┐  one JSON line   ┌─────────┐
 │  window  │ ─────────▶ │ worker │ ───────────────▶ │ manager │──▶ the tunnel
 │  + model │ ◀───────── │ thread │ ◀─────────────── │         │
 └──────────┘  updates   └────────┘                  └─────────┘
```

The application contains no tunnel code and no cryptography beyond parsing an invite to check
it. Everything it does is one of the six requests of phase 27.

## Decisions

### A crate of its own

`app/` is a second package in a workspace, `quantunnel-app`. The library and the command do
not depend on it, so `cargo build`, the SDK, and a server install never compile a window
toolkit. The root package stays the workspace's default, so every existing command still means
what it did.

### egui, drawn with OpenGL

The toolkit had to build without system development packages, so that CI and a contributor's
first `cargo build --workspace` both just work, and it had to be something that can follow the
project to other platforms.

- GTK is the native choice on Linux, needs its development headers to build, and is Linux
  only in practice.
- A web view (Tauri) brings a second language, a second build system, and a browser engine as
  a runtime dependency, for six buttons.
- egui is plain Rust, builds with nothing installed, and runs on Windows and macOS unchanged.
  It does not look native, which matters less for a window this small than building
  everywhere does.

It draws with OpenGL (`glow`) and not `wgpu`: older machines and virtual machines without
Vulkan are exactly where a VPN client gets installed.

### The file window comes from the desktop

The invite is chosen in the system's own "open file" window, through the desktop portal
(`rfd`), which is also plain Rust. It runs on its own thread because it blocks until the
person is done. Dropping the file on the window and pasting its contents work too, and need
nothing from the system.

### Model, worker, window

The window is split so that almost none of it needs a window to test.

- **`model`** holds what is known and decides everything: the headline, each network's button
  and whether it can be pressed, what a refusal looks like. It has no drawing and no I/O
  beyond reading an invite file.
- **`worker`** is one thread that makes every request. The daemon's protocol is a blocking
  round trip and a disconnect can take seconds; the window must never wait for one. It polls
  once a second, four times a second while something is connecting, and immediately after
  every action, so a click shows its effect at once.
- **`ui`** draws a model and returns the actions that were clicked. It decides nothing.

One request at a time: while one is under way every button is disabled. That is the daemon's
own rule, shown instead of discovered.

### What the application never does

- It never sends text to the daemon that is not an invite: pasted and dropped text is parsed
  first, and a wrong file is explained locally.
- It never shows stale state: when the daemon stops answering, the list is cleared and the
  window says what is wrong and which command fixes it. When the daemon comes back, so does
  the list, without a restart.
- It never disconnects by being closed. The daemon owns the tunnel; a window that took the
  connection with it would make the kill switch meaningless.
- It never prints or logs an invite: `Action`'s `Debug` hides it, as `Request`'s does.

### An installer, not instructions

Seven manual steps separated a release archive from a working window: two binaries, two
units, a group, membership of it, and the service. `install.sh` does them, and adds whoever
ran `sudo` to the group, because that person is who wants to use it. It is a POSIX shell
script with no dependencies, it can be run again to upgrade, and `--uninstall` removes what it
installed and leaves `/etc/quantunnel` alone.

`scripts/package.sh` assembles the release directory. The release workflow archives its
output and CI installs from its output, so the installer is tested against what is published.

## Tests

- 14 model tests: every headline, every button, the detail line with and without a kill
  switch, refusals, losing the daemon mid-request, invites that are not invites.
- 3 worker tests with a scripted daemon: polling, actions, waking the window.
- 10 window tests that click: the test harness lays the real window out without a display,
  finds controls by their labels, and clicks them. They check what was asked for, and that
  disabled buttons ask for nothing. One of them found a real fault: a pasted invite made the
  text box so tall that the Join button left the window.
- 1 test of model and worker against a real `Manager` on a real control socket, from "no
  daemon" through join, connect, cancel, and remove, to "the daemon went away".
- `scripts/install-check.sh`, in CI under real `systemd`: install, the service is active and
  enabled, the installing user reaches it without privileges, install again, uninstall.
- The screenshots in the book are rendered from the same code by an opt-in test
  (`--features screenshots`), so they cannot drift from the application.

## Limits

- Linux x86-64 only. Nothing in `app/` is Linux-specific except the daemon it talks to.
- No tray icon and no start at login; the window is opened when it is wanted.
- No notifications when a connection drops while the window is closed.
- The archive and installer are not a distribution package: no `.deb`, no automatic updates.
- After installing, the person must log out and in once, for the group to take effect.
- English only.
- The application does not look native on any desktop.

## Next

A `.deb` package, connecting at login, and the first test between two real machines over the
internet.
