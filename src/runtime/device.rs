//! The network device a tunnel reads inner packets from and writes them to.

use std::future::Future;
use std::io;

/// A source and sink of whole inner IP packets.
///
/// On Linux this is a TUN interface, but the event loop only needs these two
/// operations, so an embedding program can supply anything that produces and
/// consumes IP packets: a userspace network stack, a test harness, or a
/// device from another platform.
///
/// `recv` must be cancel-safe: the event loop drops the future whenever a
/// datagram or a timer wins the race, and no packet may be lost when it does.
pub trait PacketDevice {
    /// Waits for the next outbound inner packet and copies it into `buffer`,
    /// returning its length.
    fn recv(&mut self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Hands one authenticated inbound inner packet to the device.
    fn send(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}
