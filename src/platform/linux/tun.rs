//! Creates the Linux TUN interface that carries inner packets.

use std::io;
use std::net::Ipv4Addr;

use tun::{AsyncDevice, Configuration, Layer};

use crate::runtime::device::PacketDevice;

/// An asynchronous layer-3 TUN interface.
pub struct TunDevice {
    device: AsyncDevice,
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

        Ok(Self {
            device: tun::create_as_async(&configuration)?,
        })
    }
}

impl PacketDevice for TunDevice {
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.device.recv(buffer).await
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.device.send(packet).await.map(|_| ())
    }
}
