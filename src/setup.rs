//! Creates a server from nothing: its identity and its configuration file.
//!
//! Setting a server up by hand is a key pair, a configuration file with the
//! right five lines, and knowing which address devices will use to reach
//! it. `create_server` does the first two from a `ServerSetup`, and
//! `reachable_address` answers the third when the machine itself knows.
//!
//! Nothing here starts anything or needs privileges beyond writing to the
//! directory. `quantunnel server setup` adds the parts that belong to one
//! machine: enabling the service and looking at its firewall.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::crypto::identity::{IdentityId, PrivateIdentity};
use crate::invite::{InviteError, io_error, refused, validate_name};
use crate::net::cidr::{Ipv4Interface, Ipv6Interface};
use crate::net::server_address::ServerAddress;
use crate::runtime::key_files::write_identity;

/// The UDP port a server listens on unless told otherwise.
pub const DEFAULT_PORT: u16 = 51820;

/// The server's address in the tunnel unless told otherwise. Its network
/// is the one devices get their addresses from.
pub const DEFAULT_ADDRESS: &str = "10.210.0.1/24";

/// What a new server should be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSetup {
    /// Where the configuration and keys go, such as `/etc/quantunnel`.
    pub directory: PathBuf,
    /// The network's name, which names the files and is what devices see.
    pub name: String,
    /// The server's address inside the tunnel, with its network's prefix.
    pub address: Ipv4Interface,
    /// The server's IPv6 address inside the tunnel, if the tunnel is to
    /// carry IPv6. Devices get theirs from its network.
    /// [`private_ipv6_address`] makes one up.
    pub address6: Option<Ipv6Interface>,
    /// The UDP port to listen on, on every address of the machine.
    pub port: u16,
    /// Where devices reach the server from outside: an address, or a host
    /// name that stands for one.
    pub endpoint: ServerAddress,
    /// Pass devices' traffic on to the internet under the server's address.
    pub nat: bool,
    /// Where the running server answers status requests, if anywhere.
    pub status_socket: Option<PathBuf>,
}

/// The files of a server that [`create_server`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFiles {
    /// The configuration file, `<name>.toml`.
    pub config: PathBuf,
    /// The server's private key, `<name>.key`, readable by its owner only.
    pub private_key: PathBuf,
    /// The server's public key, `<name>.pub`.
    pub public_key: PathBuf,
    /// The server's identity, which devices pin.
    pub identity: IdentityId,
}

impl ServerSetup {
    /// The text of the configuration file this describes.
    pub fn config_text(&self) -> String {
        let name = &self.name;
        let mut text = format!(
            "# Written by `quantunnel server setup`. Devices are added below by\n\
             # `quantunnel invite {name} <device>` and removed by `quantunnel revoke`.\n\
             \n\
             [interface]\n\
             role        = \"server\"\n\
             address     = \"{}\"\n",
            self.address
        );

        if let Some(address6) = self.address6 {
            text.push_str(&format!("address6    = \"{address6}\"\n"));
        }

        text.push_str(&format!(
            "private_key = \"{name}.key\"\n\
             listen      = \"0.0.0.0:{}\"\n",
            self.port
        ));

        if let Some(status_socket) = &self.status_socket {
            text.push_str(&format!(
                "status_socket = \"{}\"\n",
                status_socket.display()
            ));
        }

        text.push_str(&format!(
            "\n\
             [server]\n\
             # Where devices reach this server; invites carry it.\n\
             endpoint = \"{}\"\n\
             # Pass devices' traffic on to the internet under this host's address.\n\
             nat      = {}\n",
            self.endpoint, self.nat
        ));

        text
    }
}

/// Creates a server's key pair and configuration file in
/// `setup.directory`, which is created if it does not exist.
///
/// Refuses to touch a network that already exists there. If a step fails,
/// what was written is removed again.
pub fn create_server(setup: &ServerSetup) -> Result<ServerFiles, InviteError> {
    validate_name("network name", &setup.name)?;

    if setup.port == 0 {
        return Err(refused("port 0 is not a port a device can be given"));
    }

    let directory = &setup.directory;
    let config = directory.join(format!("{}.toml", setup.name));
    let private_key = directory.join(format!("{}.key", setup.name));
    let public_key = directory.join(format!("{}.pub", setup.name));

    for path in [&config, &private_key, &public_key] {
        if path.exists() {
            return Err(refused(format!(
                "{} already exists; choose another name, or remove the network that is there",
                path.display()
            )));
        }
    }

    // Checked before anything is written: the text must be a server that
    // could start. The key does not exist yet and is not read for this.
    let text = setup.config_text();

    Config::from_toml(&text, directory)?;

    if !directory.exists() {
        fs::create_dir_all(directory).map_err(io_error(directory))?;
        // Private keys live here.
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(io_error(directory))?;
    }

    let identity = PrivateIdentity::generate().map_err(InviteError::Random)?;

    write_identity(&identity, &private_key, &public_key)?;

    if let Err(error) = write_new(&config, &text) {
        let _ = fs::remove_file(&private_key);
        let _ = fs::remove_file(&public_key);

        return Err(error);
    }

    Ok(ServerFiles {
        config,
        private_key,
        public_key,
        identity: identity.public().id(),
    })
}

/// Writes a file that must not exist yet, readable by everyone: a server's
/// configuration holds no secret.
fn write_new(path: &Path, text: &str) -> Result<(), InviteError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(io_error(path))
}

/// Whether devices elsewhere on the internet could send to `address`.
///
/// Private, shared (carrier-grade translation), loopback, link-local and
/// reserved addresses are not: a machine that has only those is behind a
/// translation, and its public address is known to whoever runs it.
pub fn is_public(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    let shared = first == 100 && (64..128).contains(&second);
    let reserved = first >= 240;
    let benchmarking = first == 198 && (second == 18 || second == 19);

    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
        || shared
        || reserved
        || benchmarking
        || first == 0)
}

/// The address this machine uses to reach the internet, if it has one.
///
/// Nothing is sent: the system is only asked which address it would send
/// from. On a rented machine this is usually a private address, with the
/// public one translated to it by the provider; check with [`is_public`].
pub fn outgoing_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;

    // Connecting a datagram socket only chooses a route.
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;

    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) if !address.is_unspecified() => Some(address),
        _ => None,
    }
}

/// The address devices can reach this machine at, when the machine itself
/// has it: its outgoing address, if that is a public one.
pub fn reachable_address() -> Option<Ipv4Addr> {
    outgoing_address().filter(|address| is_public(*address))
}

/// Whether `address` is one the IPv6 internet routes to: a global unicast
/// address, and not one set aside for documentation.
pub fn is_public6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();

    // 2000::/3 is everything handed out so far; 2001:db8::/32 is for
    // examples.
    first & 0xe000 == 0x2000 && !(first == 0x2001 && second == 0x0db8)
}

/// The IPv6 address this machine uses to reach the internet, if it has
/// one. Nothing is sent, as with [`outgoing_address`].
pub fn outgoing_address6() -> Option<Ipv6Addr> {
    let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;

    // An address of Google's public resolver: any global one would do.
    socket
        .connect((Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 9))
        .ok()?;

    match socket.local_addr().ok()?.ip() {
        IpAddr::V6(address) if !address.is_unspecified() => Some(address),
        _ => None,
    }
}

/// Whether this machine reaches the IPv6 internet under an address of its
/// own, which is when a server on it can pass devices' IPv6 on.
pub fn has_public_ipv6() -> bool {
    outgoing_address6().is_some_and(is_public6)
}

/// Makes up a server's IPv6 address for a new tunnel: host 1 of a `/64`
/// from the range set aside for private networks, with the 40 bits that
/// tell one site from another chosen at random, as that range asks. Two
/// networks made this way do not share addresses.
pub fn private_ipv6_address() -> Result<Ipv6Interface, InviteError> {
    let mut site = [0_u8; 5];

    getrandom::fill(&mut site).map_err(InviteError::Random)?;

    Ok(private_ipv6_address_for(site))
}

fn private_ipv6_address_for(site: [u8; 5]) -> Ipv6Interface {
    let [a, b, c, d, e] = site;
    let address = Ipv6Addr::new(
        0xfd00 | u16::from(a),
        u16::from_be_bytes([b, c]),
        u16::from_be_bytes([d, e]),
        0,
        0,
        0,
        0,
        1,
    );

    format!("{address}/64")
        .parse()
        .expect("a private address with a /64 prefix is valid")
}

/// A firewall on the server's own machine that setup knows how to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostFirewall {
    /// `ufw`, as on Ubuntu when it has been enabled.
    Ufw,
    /// `firewalld`, as on Fedora and its relatives.
    Firewalld,
    /// `iptables` rules loaded at boot from `/etc/iptables/rules.v4`, as on
    /// Oracle Cloud's Ubuntu images, which reject everything but SSH.
    SavedIptables,
}

impl HostFirewall {
    /// What the firewall is called.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
            Self::SavedIptables => "iptables rules in /etc/iptables/rules.v4",
        }
    }

    /// The commands that let devices reach a server on UDP `port`, and,
    /// with `nat`, let their traffic pass between `interface` and the
    /// internet, as a person types them. A server does not change a
    /// firewall it did not install unless it is asked to; these are what it
    /// prints, and [`steps`](Self::steps) is what it runs when asked.
    pub fn commands(self, port: u16, interface: &str, nat: bool) -> Vec<String> {
        self.steps(port, interface, true, nat)
            .iter()
            .map(|step| format!("sudo {}", step.join(" ")))
            .collect()
    }

    /// The same as programs and their arguments, for whoever runs them:
    /// `open_port` lets UDP `port` in, `open_forward` lets traffic pass
    /// between `interface` and other networks. Whatever makes the change
    /// last across a restart comes last. Asking for neither gives nothing.
    pub fn steps(
        self,
        port: u16,
        interface: &str,
        open_port: bool,
        open_forward: bool,
    ) -> Vec<Vec<String>> {
        let step = |words: &[&str]| words.iter().map(|&word| word.to_owned()).collect();
        let mut steps: Vec<Vec<String>> = Vec::new();

        if !open_port && !open_forward {
            return steps;
        }

        match self {
            Self::Ufw => {
                if open_port {
                    steps.push(step(&["ufw", "allow", &format!("{port}/udp")]));
                }

                if open_forward {
                    steps.push(step(&["ufw", "route", "allow", "in", "on", interface]));
                    steps.push(step(&["ufw", "route", "allow", "out", "on", interface]));
                }
            }
            Self::Firewalld => {
                if open_port {
                    steps.push(step(&[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--add-port={port}/udp"),
                    ]));
                }

                if open_forward {
                    steps.push(step(&[
                        "firewall-cmd",
                        "--permanent",
                        "--zone=trusted",
                        &format!("--add-interface={interface}"),
                    ]));
                }

                steps.push(step(&["firewall-cmd", "--reload"]));
            }
            Self::SavedIptables => {
                if open_port {
                    steps.push(step(&[
                        "iptables",
                        "-I",
                        "INPUT",
                        "-p",
                        "udp",
                        "--dport",
                        &port.to_string(),
                        "-j",
                        "ACCEPT",
                    ]));
                }

                if open_forward {
                    steps.push(step(&[
                        "iptables", "-I", "FORWARD", "-i", interface, "-j", "ACCEPT",
                    ]));
                    steps.push(step(&[
                        "iptables", "-I", "FORWARD", "-o", interface, "-j", "ACCEPT",
                    ]));
                }

                steps.push(step(&["netfilter-persistent", "save"]));
            }
        }

        steps
    }
}

#[cfg(test)]
mod tests;
