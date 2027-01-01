//! Creates the Linux TUN interface that carries inner packets.

use std::io;
use std::net::Ipv4Addr;
use std::process::Command;

use std::time::Duration;

use tokio::time::{Interval, MissedTickBehavior, interval};
use tun::{AbstractDevice, AsyncDevice, Configuration, Layer};

use quantunnel_runtime::device::PacketDevice;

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

/// Gives the interface `name` an IPv6 address beside its IPv4 one, with the
/// route to that address's network.
///
/// Duplicate address detection is skipped: nothing else is on a tunnel's
/// link to have the address, and waiting for it would hold up the first
/// packets. Needs `CAP_NET_ADMIN` and the `ip` command.
pub fn add_ipv6_address(name: &str, address: crate::net::cidr::Ipv6Interface) -> io::Result<()> {
    let output = Command::new("ip")
        .args([
            "-6",
            "address",
            "add",
            &address.to_string(),
            "dev",
            name,
            "nodad",
        ])
        .output()?;

    if output.status.success() {
        return Ok(());
    }

    let said = String::from_utf8_lossy(&output.stderr);
    let said = said.trim();

    Err(io::Error::other(if said.contains("Permission denied") {
        // What the kernel answers when IPv6 is turned off for the system.
        format!("{said} (is IPv6 disabled on this system? see net.ipv6.conf.all.disable_ipv6)")
    } else {
        said.to_owned()
    }))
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
