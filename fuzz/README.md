# Fuzz testing

Install Rust nightly and cargo-fuzz using the [Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz.html).
From the repository root, copy a target's committed seeds into a writable corpus:

```sh
mkdir -p fuzz/corpus/invite
cp fuzz/seeds/invite/* fuzz/corpus/invite/
cargo +nightly fuzz run invite -- -max_len=8192 -max_total_time=30
```

- `wire` checks datagram framing, handshake message decoding, and inner IP header parsing.
- `invite` checks that legacy invites and public enrollments survive a text round trip.
- `handshake` varies delivery order, packet loss, and timers between two in-process tunnels.

GitHub Actions runs short sessions for relevant pull requests and longer sessions every week.
The targets run entirely in process. The seed identities are synthetic.
