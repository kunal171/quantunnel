//! Lifetime counts of what one tunnel endpoint has carried for a peer.

use std::time::Instant;

/// What a tunnel endpoint has carried for one peer since it was created.
///
/// The counts are totals: a rekey or a reconnect does not reset them. Bytes
/// are those of inner IP packets, what the applications sent, not of the
/// encrypted datagrams around them. A client reads its own with
/// `ClientTunnel::traffic`; a server reports each peer's in `PeerStatus`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Inner packets protected and handed to the caller to send.
    pub packets_sent: u64,
    /// The total length of those packets.
    pub bytes_sent: u64,
    /// Inner packets that authenticated, came from an allowed address, and
    /// were handed to the caller to deliver.
    pub packets_received: u64,
    /// The total length of those packets.
    pub bytes_received: u64,
    /// Traffic frames addressed to a live session that did not open: a bad
    /// tag, a replay, or a counter too far behind.
    pub frames_rejected: u64,
    /// Sessions that replaced a live one without interrupting traffic.
    pub rekeys: u64,
    /// When the most recent session was installed.
    pub last_handshake: Option<Instant>,
    /// When the newest authenticated frame of any kind arrived.
    pub last_received: Option<Instant>,
}
