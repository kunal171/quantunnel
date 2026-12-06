//! Creates the Linux TUN interface that carries inner packets.

use std::io;
use std::net::Ipv4Addr;

use std::time::Duration;

use tokio::time::{Interval, MissedTickBehavior, interval};
use tun::{AbstractDevice, AsyncDevice, Configuration, Layer};

use crate::runtime::device::PacketDevice;

/// How often the interface is checked to be still there.
///
/// Reading from an interface that has been deleted does not fail: the
/// kernel marks the descriptor as in error without marking it readable, so
/// a read simply never completes and the tunnel would look alive for ever.
const PRESENCE_CHECK: Duration = Duration::from_secs(2);

/// An asynchronous layer-3 TUN interface.
pub struct TunDevice {
    device: AsyncDevice,
    name: String,
    /// The kernel's number for the interface. Another interface that takes
    /// the name later has another number.
    index: i32,
    checks: Interval,
}

impl TunDevice {
    /// Creates the interface, assigns its address, and brings it up.
    ///
    /// Must be called from inside a `tokio` runtime, and needs
    /// `CAP_NET_ADMIN`.
    pub fn create(
        name: &str,
        address: Ipv4Addr,
        netmask: Ipv4Addr,
        mtu: u16,
    ) -> Result<Self, tun::Error> {
        let mut configuration = Configuration::default();

        configuration
            .tun_name(name)
            .address(address)
            .netmask(netmask)
            .mtu(mtu)
            .layer(Layer::L3)
            .up();

        let device = tun::create_as_async(&configuration)?;
        let index = device.tun_index()?;
        let mut checks = interval(PRESENCE_CHECK);

        checks.set_missed_tick_behavior(MissedTickBehavior::Delay);

        Ok(Self {
            device,
            name: name.to_owned(),
            index,
            checks,
        })
    }

    /// Whether the interface this device created still exists.
    fn is_present(&self) -> bool {
        self.device
            .tun_index()
            .is_ok_and(|index| index == self.index)
    }
}

impl PacketDevice for TunDevice {
    /// Fails once the interface has been deleted, so that the tunnel ends
    /// instead of waiting for packets that can no longer come.
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            tokio::select! {
                read = self.device.recv(buffer) => return read,
                _ = self.checks.tick() => {
                    if !self.is_present() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("the interface {} was removed", self.name),
                        ));
                    }
                }
            }
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.device.send(packet).await.map(|_| ())
    }
}
