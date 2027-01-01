//! The kill switch and the IPv6 block, as `nftables` tables.
//!
//! A full tunnel only moves IPv4 routes. Two things can still send traffic
//! around it: IPv6, which has its own routes, and the moment the tunnel
//! process is gone and its routes with it. Each has a table here.
//!
//! - The **IPv6 block** rejects IPv6 leaving the host while a full tunnel is
//!   up. It is removed whenever the tunnel stops.
//! - The **kill switch** rejects everything that is not the tunnel itself:
//!   only loopback, the tunnel interface, the encrypted datagrams to the
//!   server, and DHCP may leave. It is removed only by a clean shutdown, so
//!   a crashed or killed client leaves the host closed instead of open.
//!
//! A server that passes its peers' traffic on has a third table:
//!
//! - The **translation** rewrites the source of packets from the tunnel's
//!   network as they leave by any other interface, so that replies find
//!   their way back to the server, and fits the size of TCP segments to the
//!   tunnel. It goes with IPv4 forwarding, which this module also turns on.
//!   A tunnel with an IPv6 network gets the same for IPv6, in a table of
//!   the `ip6` family, with IPv6 forwarding.
//!
//! Each ruleset is one `nft` script that replaces any table of the same name
//! in a single transaction, so a table left by an earlier process is never
//! an error and there is no moment with half the rules.
//!
//! Building a ruleset is pure and can be used without this module's
//! executor, for example to print it or hand it to another tool.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{error::Error, fmt};

use crate::net::cidr::{Ipv4Cidr, Ipv6Cidr};

/// Name of the kill switch table, in the `inet` family.
pub const KILL_SWITCH_TABLE: &str = "quantunnel_killswitch";

/// Name of the IPv6 block table, in the `inet` family.
pub const IPV6_BLOCK_TABLE: &str = "quantunnel_ipv6";

/// Name of a server's translation table, in the `ip` family, and in the
/// `ip6` family when the tunnel has an IPv6 network.
pub const NAT_TABLE: &str = "quantunnel_nat";

/// Where the kernel keeps each interface's IPv6 settings.
const IPV6_SETTINGS: &str = "/proc/sys/net/ipv6/conf";

/// Where the kernel says whether it passes IPv4 packets between interfaces.
const IPV4_FORWARDING: &str = "/proc/sys/net/ipv4/ip_forward";

/// Private and link-local IPv4 ranges that `allow_lan` leaves reachable.
pub const LAN_NETWORKS: [&str; 4] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// Why a firewall table could not be built, installed, or removed.
#[derive(Debug)]
pub enum FirewallError {
    /// `nft` could not be started; it may not be installed.
    Io(io::Error),
    /// `nft` rejected the request.
    CommandFailed(String),
    /// The interface name cannot be written safely into a ruleset.
    InvalidInterface(String),
}

impl fmt::Display for FirewallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "could not run nft: {error}"),
            Self::CommandFailed(message) => write!(formatter, "nft failed: {message}"),
            Self::InvalidInterface(name) => {
                write!(formatter, "{name:?} is not a usable interface name")
            }
        }
    }
}

impl Error for FirewallError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::CommandFailed(_) | Self::InvalidInterface(_) => None,
        }
    }
}

impl From<io::Error> for FirewallError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What the kill switch lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitch {
    tunnel_interface: String,
    server: SocketAddr,
    allow_lan: bool,
    renewal: Option<[(String, u16); 2]>,
}

impl KillSwitch {
    /// Describes a kill switch for a tunnel on `tunnel_interface` whose
    /// encrypted datagrams go to `server`.
    ///
    /// With `allow_lan`, destinations in [`LAN_NETWORKS`] stay reachable
    /// outside the tunnel, so printers and file shares keep working. That
    /// also lets the local network see that traffic.
    pub fn new(
        tunnel_interface: &str,
        server: SocketAddr,
        allow_lan: bool,
    ) -> Result<Self, FirewallError> {
        let acceptable = |character: char| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        };

        // The name is written between quotes in the ruleset.
        if tunnel_interface.is_empty() || !tunnel_interface.chars().all(acceptable) {
            return Err(FirewallError::InvalidInterface(tunnel_interface.to_owned()));
        }

        Ok(Self {
            tunnel_interface: tunnel_interface.to_owned(),
            server,
            allow_lan,
            renewal: None,
        })
    }

    /// Limit the VPN exception to two named interfaces, each paired with
    /// its connected socket's local UDP port. No additional destinations open.
    pub fn with_renewal_paths(
        mut self,
        primary: (&str, u16),
        auxiliary: (&str, u16),
    ) -> Result<Self, FirewallError> {
        for (name, _) in [primary, auxiliary] {
            if name.is_empty()
                || name.len() > 15
                || matches!(name, "lo" | "." | "..")
                || name == self.tunnel_interface
                || primary.0 == auxiliary.0
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return Err(FirewallError::InvalidInterface(name.to_owned()));
            }
        }
        self.renewal = Some([primary, auxiliary].map(|(name, port)| (name.to_owned(), port)));
        Ok(self)
    }

    /// Returns the `nft` script that installs this kill switch, replacing
    /// one that is already there.
    pub fn ruleset(&self) -> String {
        let interface = &self.tunnel_interface;
        let port = self.server.port();
        let lan = LAN_NETWORKS.join(", ");
        let mut output = vec![
            "oifname \"lo\" accept".to_owned(),
            format!("oifname \"{interface}\" accept"),
        ];

        let family = if self.server.is_ipv4() { "ip" } else { "ip6" };
        let peer = format!("{family} daddr {} udp dport {port}", self.server.ip());
        if let Some(paths) = &self.renewal {
            for (name, local) in paths {
                output.push(format!(
                    "oifname \"{name}\" {peer} udp sport {local} accept"
                ));
            }
            // A private server address must not inherit a broader LAN exception.
            output.push(format!("{peer} drop"));
        } else {
            output.push(format!("{peer} accept"));
        }
        match self.server {
            SocketAddr::V4(_) => {
                output.push("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept".to_owned());
            }
            SocketAddr::V6(_) => {
                // Without neighbour discovery the server's address could
                // not be resolved on the local link.
                output.push(
                    "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } \
                     accept"
                        .to_owned(),
                );
                output.push("ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept".to_owned());
            }
        }

        // Losing the DHCP lease would take the physical link down, and the
        // tunnel with it.
        let mut forward = vec![
            format!("oifname \"{interface}\" accept"),
            format!("iifname \"{interface}\" accept"),
        ];

        if self.allow_lan {
            output.push(format!("ip daddr {{ {lan} }} accept"));
            forward.push(format!("ip daddr {{ {lan} }} accept"));
        }

        // Rejecting makes programs fail at once instead of waiting for a
        // timeout. The drop policy remains for anything a reject cannot
        // answer.
        output.push("reject with icmpx type admin-prohibited".to_owned());
        forward.push("reject with icmpx type admin-prohibited".to_owned());

        table_script(
            KILL_SWITCH_TABLE,
            &[("output", "drop", output), ("forward", "drop", forward)],
        )
    }
}

/// Returns the `nft` script that rejects IPv6 leaving the host by any
/// interface other than loopback and, if one is named, the tunnel's own.
///
/// `tunnel_interface` is for a tunnel that has an IPv6 address: IPv6 for the
/// tunnel's network goes through it, and everything else is still rejected.
/// The name must be one a configuration accepts: letters, digits, `_`, `-`
/// and `.`.
pub fn ipv6_block_ruleset(tunnel_interface: Option<&str>) -> String {
    let reject = "meta nfproto ipv6 reject with icmpv6 type admin-prohibited".to_owned();
    let mut output = vec!["oifname \"lo\" accept".to_owned()];
    let mut forward = Vec::new();

    if let Some(interface) = tunnel_interface {
        output.push(format!("oifname \"{interface}\" accept"));
        forward.push(format!("oifname \"{interface}\" accept"));
    }

    output.push(reject.clone());
    forward.push(reject);

    table_script(
        IPV6_BLOCK_TABLE,
        &[("output", "accept", output), ("forward", "accept", forward)],
    )
}

/// Builds a script that atomically replaces `table` with the given chains,
/// each a hook name, a policy, and its rules.
fn table_script(table: &str, chains: &[(&str, &str, Vec<String>)]) -> String {
    // Declaring the table first makes the delete succeed whether or not an
    // earlier process left one behind.
    let mut script = removal_script(table);

    script.push_str(&format!("table inet {table} {{\n"));

    for (hook, policy, rules) in chains {
        script.push_str(&format!("    chain {hook} {{\n"));
        script.push_str(&format!(
            "        type filter hook {hook} priority filter; policy {policy};\n"
        ));

        for rule in rules {
            script.push_str(&format!("        {rule}\n"));
        }

        script.push_str("    }\n");
    }

    script.push_str("}\n");
    script
}

/// Builds a script that removes `table` and succeeds if it is not there.
fn removal_script(table: &str) -> String {
    format!("table inet {table}\ndelete table inet {table}\n")
}

/// Runs one script through `nft -f -`.
fn run_nft(script: &str) -> Result<(), FirewallError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }

    let output = child.wait_with_output()?;

    if !output.status.success() {
        return Err(FirewallError::CommandFailed(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }

    Ok(())
}

/// Reports whether `table` exists.
fn table_exists(table: &str) -> Result<bool, FirewallError> {
    let output = Command::new("nft")
        .args(["list", "table", "inet", table])
        .output()?;

    if output.status.success() {
        return Ok(true);
    }

    let message = String::from_utf8_lossy(&output.stderr);

    if message.contains("No such file or directory") {
        Ok(false)
    } else {
        Err(FirewallError::CommandFailed(message.trim().to_owned()))
    }
}

/// The kill switch while it is installed.
///
/// Dropping this value does **not** remove the kill switch. Only
/// [`remove`](Self::remove) does, so a panic or an early return leaves the
/// host closed. [`remove_kill_switch`] clears one left behind.
#[derive(Debug)]
pub struct InstalledKillSwitch {
    active: bool,
}

impl InstalledKillSwitch {
    /// Installs `kill_switch`, replacing one left by an earlier process.
    pub fn install(kill_switch: &KillSwitch) -> Result<Self, FirewallError> {
        Self::install_with(kill_switch, run_nft)
    }

    fn install_with<F>(kill_switch: &KillSwitch, mut execute: F) -> Result<Self, FirewallError>
    where
        F: FnMut(&str) -> Result<(), FirewallError>,
    {
        execute(&kill_switch.ruleset())?;

        Ok(Self { active: true })
    }

    /// Removes the kill switch. Does nothing the second time.
    pub fn remove(&mut self) -> Result<(), FirewallError> {
        self.remove_with(run_nft)
    }

    fn remove_with<F>(&mut self, mut execute: F) -> Result<(), FirewallError>
    where
        F: FnMut(&str) -> Result<(), FirewallError>,
    {
        if self.active {
            execute(&removal_script(KILL_SWITCH_TABLE))?;
            self.active = false;
        }

        Ok(())
    }
}

/// What a server needs to pass its peers' traffic on to other networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nat {
    tunnel_interface: String,
    network: Ipv4Cidr,
    network6: Option<Ipv6Cidr>,
}

impl Nat {
    /// Translation for packets from `network`, the tunnel's own, that leave
    /// by an interface other than `tunnel_interface`.
    pub fn new(tunnel_interface: &str, network: Ipv4Cidr) -> Result<Self, FirewallError> {
        let acceptable = |character: char| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        };

        // The name is written between quotes in the ruleset.
        if tunnel_interface.is_empty() || !tunnel_interface.chars().all(acceptable) {
            return Err(FirewallError::InvalidInterface(tunnel_interface.to_owned()));
        }

        Ok(Self {
            tunnel_interface: tunnel_interface.to_owned(),
            network,
            network6: None,
        })
    }

    /// Adds translation for packets from `network`, the tunnel's IPv6
    /// network. Addresses in a private IPv6 range reach the internet only
    /// this way.
    #[must_use]
    pub const fn with_ipv6(mut self, network: Ipv6Cidr) -> Self {
        self.network6 = Some(network);
        self
    }

    /// The tunnel's IPv6 network, if its packets are translated too.
    pub const fn ipv6_network(&self) -> Option<Ipv6Cidr> {
        self.network6
    }

    fn table_name(&self) -> String {
        format!("{NAT_TABLE}_{}", self.tunnel_interface)
    }

    /// The `nft` script that installs the table, replacing one left by an
    /// earlier process.
    ///
    /// Packets between two peers stay inside the tunnel interface and are
    /// not translated. TCP connections through the tunnel are told the size
    /// that fits it when they open, so they do not depend on the far end
    /// hearing that a packet was too big.
    ///
    /// With an IPv6 network there are two tables, one for each kind of
    /// address, and the one script puts both in place together.
    pub fn ruleset(&self) -> String {
        let table = self.table_name();
        let mut script = self.table("ip", "ip", &self.network.to_string(), &table);

        if let Some(network) = self.network6 {
            script.push_str(&self.table("ip6", "ip6", &network.to_string(), &table));
        }

        script
    }

    /// One family's table: `family` names the table's family and `match_on`
    /// the header its source address is read from.
    fn table(&self, family: &str, match_on: &str, network: &str, table: &str) -> String {
        let interface = &self.tunnel_interface;

        format!(
            "table {family} {table}\n\
             delete table {family} {table}\n\
             table {family} {table} {{\n\
             \x20   chain postrouting {{\n\
             \x20       type nat hook postrouting priority srcnat; policy accept;\n\
             \x20       {match_on} saddr {network} oifname != \"{interface}\" masquerade\n\
             \x20   }}\n\
             \x20   chain forward {{\n\
             \x20       type filter hook forward priority mangle; policy accept;\n\
             \x20       iifname \"{interface}\" tcp flags syn tcp option maxseg size set rt mtu\n\
             \x20       oifname \"{interface}\" tcp flags syn tcp option maxseg size set rt mtu\n\
             \x20   }}\n\
             }}\n"
        )
    }
}

/// The script that removes one family's translation table and succeeds if
/// it is not there.
fn nat_removal_script(family: &str, table: &str) -> String {
    format!("table {family} {table}\ndelete table {family} {table}\n")
}

/// Turns IPv4 forwarding on, and says whether it was off.
fn enable_forwarding(path: &Path) -> io::Result<bool> {
    if std::fs::read_to_string(path)?.trim() == "1" {
        return Ok(false);
    }

    std::fs::write(path, "1\n")?;

    Ok(true)
}

/// What turning IPv6 forwarding on changed, so that it can be put back.
#[derive(Debug, Default, PartialEq, Eq)]
struct Ipv6Forwarding {
    /// Forwarding was off before.
    enabled: bool,
    /// The `accept_ra` settings that were raised from 1 to 2.
    raised: Vec<PathBuf>,
}

/// Turns IPv6 forwarding on for every interface, under `settings`, the
/// directory holding each interface's IPv6 settings.
///
/// A host that forwards IPv6 stops listening to router advertisements, and
/// the kernel drops the default route it learned from them, unless the
/// interface says to listen all the same. So every interface that listens
/// (`accept_ra` of 1) is first told to keep listening (2). Nothing is
/// changed when forwarding is already on: whoever turned it on has dealt
/// with that.
fn enable_ipv6_forwarding(settings: &Path) -> io::Result<Ipv6Forwarding> {
    let forwarding = settings.join("all/forwarding");

    if std::fs::read_to_string(&forwarding)?.trim() == "1" {
        return Ok(Ipv6Forwarding::default());
    }

    let mut raised = Vec::new();

    for entry in std::fs::read_dir(settings)? {
        let entry = entry?;
        let name = entry.file_name();

        // `all` and `default` are not interfaces, and loopback has no
        // router.
        if name == "all" || name == "default" || name == "lo" {
            continue;
        }

        let accept = entry.path().join("accept_ra");

        // An interface can go between being listed and being read.
        if std::fs::read_to_string(&accept).is_ok_and(|value| value.trim() == "1")
            && std::fs::write(&accept, "2\n").is_ok()
        {
            raised.push(accept);
        }
    }

    if let Err(error) = std::fs::write(&forwarding, "1\n") {
        for accept in &raised {
            let _ = std::fs::write(accept, "1\n");
        }

        return Err(error);
    }

    Ok(Ipv6Forwarding {
        enabled: true,
        raised,
    })
}

/// Undoes [`enable_ipv6_forwarding`]. Does nothing the second time.
fn restore_ipv6_forwarding(settings: &Path, changed: &mut Ipv6Forwarding) -> io::Result<()> {
    if changed.enabled {
        std::fs::write(settings.join("all/forwarding"), "0\n")?;
        changed.enabled = false;
    }

    for accept in changed.raised.drain(..) {
        // The interface may be gone by now.
        let _ = std::fs::write(accept, "1\n");
    }

    Ok(())
}

/// A server's translation while it is installed. Dropping it removes the
/// tables, and turns forwarding off again if this is what turned it on.
#[derive(Debug)]
pub struct InstalledNat {
    active: bool,
    /// The IPv6 table is installed as well.
    active6: bool,
    /// Forwarding was off before, so it is turned off again afterwards.
    /// When something else had it on, it is left alone.
    enabled_forwarding: bool,
    ipv6_forwarding: Ipv6Forwarding,
    table: String,
}

impl InstalledNat {
    /// Turns forwarding on and installs the tables: for IPv4, and for IPv6
    /// when `nat` has an IPv6 network.
    pub fn install(nat: &Nat) -> Result<Self, FirewallError> {
        let enabled_forwarding =
            enable_forwarding(Path::new(IPV4_FORWARDING)).map_err(|error| {
                FirewallError::CommandFailed(format!(
                    "could not turn on IPv4 forwarding in {IPV4_FORWARDING}: {error}"
                ))
            })?;
        // From here on a failure drops this value, which puts back
        // whatever was changed so far.
        let mut installed = Self {
            active: false,
            active6: false,
            enabled_forwarding,
            ipv6_forwarding: Ipv6Forwarding::default(),
            table: nat.table_name(),
        };

        if nat.network6.is_some() {
            installed.ipv6_forwarding =
                enable_ipv6_forwarding(Path::new(IPV6_SETTINGS)).map_err(|error| {
                    FirewallError::CommandFailed(format!(
                        "could not turn on IPv6 forwarding in {IPV6_SETTINGS}: {error}"
                    ))
                })?;
        } else {
            // A table left by an earlier server that had an IPv6 network.
            // A host without IPv6 has no such family, which is as good.
            let _ = run_nft(&nat_removal_script("ip6", &nat.table_name()));
        }

        run_nft(&nat.ruleset())?;
        installed.active = true;
        installed.active6 = nat.network6.is_some();

        Ok(installed)
    }

    /// Whether installing had to turn IPv4 forwarding on.
    pub const fn enabled_forwarding(&self) -> bool {
        self.enabled_forwarding
    }

    /// Whether installing had to turn IPv6 forwarding on.
    pub const fn enabled_ipv6_forwarding(&self) -> bool {
        self.ipv6_forwarding.enabled
    }

    /// Removes the tables and restores forwarding. Safe to call twice.
    pub fn remove(&mut self) -> Result<(), FirewallError> {
        let mut first_error = None;

        if self.active {
            if let Err(error) = run_nft(&nat_removal_script("ip", &self.table)) {
                first_error.get_or_insert(error);
            } else {
                self.active = false;
            }
        }

        if self.active6 {
            if let Err(error) = run_nft(&nat_removal_script("ip6", &self.table)) {
                first_error.get_or_insert(error);
            } else {
                self.active6 = false;
            }
        }

        if self.enabled_forwarding {
            if let Err(error) = std::fs::write(IPV4_FORWARDING, "0\n") {
                first_error.get_or_insert(FirewallError::Io(error));
            } else {
                self.enabled_forwarding = false;
            }
        }

        if let Err(error) =
            restore_ipv6_forwarding(Path::new(IPV6_SETTINGS), &mut self.ipv6_forwarding)
        {
            first_error.get_or_insert(FirewallError::Io(error));
        }

        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for InstalledNat {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Removes a kill switch left behind by a client that did not stop cleanly.
///
/// Returns whether there was one.
pub fn remove_kill_switch() -> Result<bool, FirewallError> {
    if !table_exists(KILL_SWITCH_TABLE)? {
        return Ok(false);
    }

    run_nft(&removal_script(KILL_SWITCH_TABLE))?;

    Ok(true)
}

/// The IPv6 block while it is installed. Dropping it removes the block.
#[derive(Debug)]
pub struct InstalledIpv6Block {
    active: bool,
}

impl InstalledIpv6Block {
    /// Installs the block, replacing one left by an earlier process. See
    /// [`ipv6_block_ruleset`] for `tunnel_interface`.
    pub fn install(tunnel_interface: Option<&str>) -> Result<Self, FirewallError> {
        if let Some(interface) = tunnel_interface {
            let acceptable = |character: char| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
            };

            // The name is written between quotes in the ruleset.
            if interface.is_empty() || !interface.chars().all(acceptable) {
                return Err(FirewallError::InvalidInterface(interface.to_owned()));
            }
        }

        run_nft(&ipv6_block_ruleset(tunnel_interface))?;

        Ok(Self { active: true })
    }

    /// Removes the block. Does nothing the second time.
    pub fn remove(&mut self) -> Result<(), FirewallError> {
        if self.active {
            run_nft(&removal_script(IPV6_BLOCK_TABLE))?;
            self.active = false;
        }

        Ok(())
    }
}

impl Drop for InstalledIpv6Block {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        FirewallError, InstalledKillSwitch, Ipv6Forwarding, KILL_SWITCH_TABLE, KillSwitch, Nat,
        enable_forwarding, enable_ipv6_forwarding, ipv6_block_ruleset, nat_removal_script,
        removal_script, restore_ipv6_forwarding,
    };

    fn kill_switch(allow_lan: bool) -> KillSwitch {
        KillSwitch::new("qtun0", "203.0.113.10:51820".parse().unwrap(), allow_lan).unwrap()
    }

    #[test]
    fn the_translation_is_exactly_as_documented() {
        let nat = Nat::new("qtun0", "10.210.0.0/24".parse().unwrap()).unwrap();
        let expected = "\
table ip quantunnel_nat_qtun0
delete table ip quantunnel_nat_qtun0
table ip quantunnel_nat_qtun0 {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.210.0.0/24 oifname != \"qtun0\" masquerade
    }
    chain forward {
        type filter hook forward priority mangle; policy accept;
        iifname \"qtun0\" tcp flags syn tcp option maxseg size set rt mtu
        oifname \"qtun0\" tcp flags syn tcp option maxseg size set rt mtu
    }
}
";

        assert_eq!(nat.ruleset(), expected);
        assert_eq!(nat.ipv6_network(), None);
        assert_ne!(
            nat.ruleset(),
            Nat::new("qtun1", "10.210.0.0/24".parse().unwrap())
                .unwrap()
                .ruleset()
        );
        assert_eq!(
            nat_removal_script("ip", "quantunnel_nat_qtun0"),
            "table ip quantunnel_nat_qtun0\ndelete table ip quantunnel_nat_qtun0\n"
        );
        assert!(matches!(
            Nat::new("qtun0\" accept", "10.210.0.0/24".parse().unwrap()),
            Err(FirewallError::InvalidInterface(_))
        ));
    }

    #[test]
    fn an_ipv6_network_gets_a_table_of_its_own_after_the_ipv4_one() {
        let ipv4_only = Nat::new("qtun0", "10.210.0.0/24".parse().unwrap()).unwrap();
        let nat = ipv4_only
            .clone()
            .with_ipv6("fd00:210::/64".parse().unwrap());
        let expected = "\
table ip6 quantunnel_nat_qtun0
delete table ip6 quantunnel_nat_qtun0
table ip6 quantunnel_nat_qtun0 {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip6 saddr fd00:210::/64 oifname != \"qtun0\" masquerade
    }
    chain forward {
        type filter hook forward priority mangle; policy accept;
        iifname \"qtun0\" tcp flags syn tcp option maxseg size set rt mtu
        oifname \"qtun0\" tcp flags syn tcp option maxseg size set rt mtu
    }
}
";

        assert_eq!(nat.ipv6_network(), Some("fd00:210::/64".parse().unwrap()));
        assert_eq!(nat.ruleset(), format!("{}{expected}", ipv4_only.ruleset()));
        assert_eq!(
            nat_removal_script("ip6", "quantunnel_nat_qtun0"),
            "table ip6 quantunnel_nat_qtun0\ndelete table ip6 quantunnel_nat_qtun0\n"
        );
    }

    /// A stand-in for `/proc/sys/net/ipv6/conf`, with each interface's
    /// `accept_ra` as given.
    fn ipv6_settings(name: &str, forwarding: &str, interfaces: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "quantunnel-ipv6-settings-{name}-{}",
            std::process::id()
        ));

        let _ = std::fs::remove_dir_all(&root);

        for (interface, accept_ra) in interfaces {
            std::fs::create_dir_all(root.join(interface)).unwrap();
            std::fs::write(root.join(interface).join("accept_ra"), accept_ra).unwrap();
        }

        std::fs::write(root.join("all/forwarding"), forwarding).unwrap();
        root
    }

    fn accept_ra(root: &Path, interface: &str) -> String {
        std::fs::read_to_string(root.join(interface).join("accept_ra")).unwrap()
    }

    #[test]
    fn ipv6_forwarding_keeps_interfaces_listening_to_their_routers_and_is_put_back() {
        let root = ipv6_settings(
            "off",
            "0\n",
            &[
                ("all", "1\n"),
                ("default", "1\n"),
                ("lo", "1\n"),
                ("eth0", "1\n"),
                ("wlan0", "0\n"),
                ("eth1", "2\n"),
            ],
        );
        let mut changed = enable_ipv6_forwarding(&root).unwrap();

        assert!(changed.enabled);
        assert_eq!(changed.raised, [root.join("eth0/accept_ra")]);
        assert_eq!(
            std::fs::read_to_string(root.join("all/forwarding")).unwrap(),
            "1\n"
        );
        assert_eq!(accept_ra(&root, "eth0"), "2\n");

        // Only an interface that listened is changed.
        for (interface, unchanged) in [
            ("all", "1\n"),
            ("default", "1\n"),
            ("lo", "1\n"),
            ("wlan0", "0\n"),
            ("eth1", "2\n"),
        ] {
            assert_eq!(accept_ra(&root, interface), unchanged, "{interface}");
        }

        restore_ipv6_forwarding(&root, &mut changed).unwrap();

        assert_eq!(changed, Ipv6Forwarding::default());
        assert_eq!(
            std::fs::read_to_string(root.join("all/forwarding")).unwrap(),
            "0\n"
        );
        assert_eq!(accept_ra(&root, "eth0"), "1\n");
        assert_eq!(accept_ra(&root, "eth1"), "2\n");

        // The second time changes nothing.
        std::fs::write(root.join("all/forwarding"), "1\n").unwrap();
        restore_ipv6_forwarding(&root, &mut changed).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("all/forwarding")).unwrap(),
            "1\n"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ipv6_forwarding_that_is_already_on_is_left_exactly_as_it_is() {
        let root = ipv6_settings("on", "1\n", &[("all", "1\n"), ("eth0", "1\n")]);
        let mut changed = enable_ipv6_forwarding(&root).unwrap();

        assert_eq!(changed, Ipv6Forwarding::default());
        assert_eq!(accept_ra(&root, "eth0"), "1\n");

        restore_ipv6_forwarding(&root, &mut changed).unwrap();

        assert_eq!(
            std::fs::read_to_string(root.join("all/forwarding")).unwrap(),
            "1\n"
        );

        std::fs::remove_dir_all(&root).unwrap();
        // A host without IPv6 has no such settings.
        assert!(enable_ipv6_forwarding(&root).is_err());
    }

    #[test]
    fn forwarding_is_turned_on_only_when_it_was_off() {
        let path =
            std::env::temp_dir().join(format!("quantunnel-forwarding-{}", std::process::id()));

        std::fs::write(&path, "0\n").unwrap();
        assert!(enable_forwarding(&path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        assert!(!enable_forwarding(&path).unwrap());

        std::fs::remove_file(&path).unwrap();
        assert!(enable_forwarding(&path).is_err());
    }

    #[test]
    fn renewal_exceptions_pair_each_device_with_only_its_socket() {
        let rules = kill_switch(true)
            .with_renewal_paths(("eth0", 4111), ("wwan0", 4222))
            .unwrap()
            .ruleset();
        let peer = "ip daddr 203.0.113.10 udp dport 51820";
        assert!(rules.contains(&format!("oifname \"eth0\" {peer} udp sport 4111 accept")));
        assert!(rules.contains(&format!("oifname \"wwan0\" {peer} udp sport 4222 accept")));
        assert!(!rules.contains(&format!("{peer} accept")));
        assert!(rules.find(&format!("{peer} drop")).unwrap() < rules.find("10.0.0.0/8").unwrap());
        for bad in ["lo", "qtun0", "eth0", "x\" accept", ""] {
            assert!(
                kill_switch(false)
                    .with_renewal_paths(("eth0", 4111), (bad, 4222))
                    .is_err()
            );
        }
    }

    #[test]
    fn kill_switch_ruleset_is_exactly_as_documented() {
        let expected = "\
table inet quantunnel_killswitch
delete table inet quantunnel_killswitch
table inet quantunnel_killswitch {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname \"lo\" accept
        oifname \"qtun0\" accept
        ip daddr 203.0.113.10 udp dport 51820 accept
        ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
        reject with icmpx type admin-prohibited
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        oifname \"qtun0\" accept
        iifname \"qtun0\" accept
        reject with icmpx type admin-prohibited
    }
}
";

        assert_eq!(kill_switch(false).ruleset(), expected);
    }

    #[test]
    fn allow_lan_adds_private_ranges_before_the_reject() {
        let without = kill_switch(false).ruleset();
        let with = kill_switch(true).ruleset();
        let lan = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept";

        assert!(!without.contains("10.0.0.0/8"));
        assert_eq!(with.matches(lan).count(), 2);

        for chain in with.split("chain ").skip(1) {
            assert!(chain.find(lan).unwrap() < chain.find("reject").unwrap());
        }
    }

    #[test]
    fn an_ipv6_server_is_allowed_with_neighbour_discovery() {
        let ruleset = KillSwitch::new("qtun0", "[2001:db8::10]:51820".parse().unwrap(), false)
            .unwrap()
            .ruleset();

        assert!(ruleset.contains("ip6 daddr 2001:db8::10 udp dport 51820 accept"));
        assert!(ruleset.contains("nd-neighbor-solicit"));
        assert!(!ruleset.contains("ip daddr"));
    }

    #[test]
    fn interface_names_that_could_escape_the_quotes_are_refused() {
        let server = "203.0.113.10:51820".parse().unwrap();

        for name in ["", "qtun0\"", "a b", "x;y", "a\nb"] {
            assert!(matches!(
                KillSwitch::new(name, server, false),
                Err(FirewallError::InvalidInterface(_))
            ));
        }
    }

    #[test]
    fn ipv6_block_accepts_everything_but_ipv6() {
        let ruleset = ipv6_block_ruleset(None);

        assert!(
            ruleset.starts_with("table inet quantunnel_ipv6\ndelete table inet quantunnel_ipv6\n")
        );
        assert!(!ruleset.contains("qtun0"));
        assert_eq!(ruleset.matches("policy accept;").count(), 2);
        assert_eq!(
            ruleset
                .matches("meta nfproto ipv6 reject with icmpv6 type admin-prohibited")
                .count(),
            2
        );
        assert!(!ruleset.contains("policy drop"));
    }

    #[test]
    fn a_tunnel_with_an_ipv6_address_is_let_through_the_block_before_the_rejection() {
        let ruleset = ipv6_block_ruleset(Some("qtun0"));
        let accept = "oifname \"qtun0\" accept";
        let reject = "meta nfproto ipv6 reject with icmpv6 type admin-prohibited";

        // Once leaving the host and once passing through it, each ahead of
        // the rule that rejects.
        assert_eq!(ruleset.matches(accept).count(), 2);
        assert_eq!(ruleset.matches(reject).count(), 2);

        for chain in ruleset.split("chain ").skip(1) {
            assert!(
                chain.find(accept).unwrap() < chain.find(reject).unwrap(),
                "{chain}"
            );
        }

        assert!(matches!(
            super::InstalledIpv6Block::install(Some("qtun0\" accept; drop")),
            Err(FirewallError::InvalidInterface(_))
        ));
    }

    #[test]
    fn install_runs_the_ruleset_and_remove_runs_once() {
        let mut scripts = Vec::new();
        let mut installed = InstalledKillSwitch::install_with(&kill_switch(false), |script| {
            scripts.push(script.to_owned());
            Ok(())
        })
        .unwrap();

        installed
            .remove_with(|script| {
                scripts.push(script.to_owned());
                Ok(())
            })
            .unwrap();
        installed.remove_with(|_| panic!("removed twice")).unwrap();

        assert_eq!(
            scripts,
            [
                kill_switch(false).ruleset(),
                removal_script(KILL_SWITCH_TABLE)
            ]
        );
    }

    #[test]
    fn a_failed_removal_can_be_retried() {
        let mut installed =
            InstalledKillSwitch::install_with(&kill_switch(false), |_| Ok(())).unwrap();
        let mut attempts = 0;

        assert!(
            installed
                .remove_with(|_| Err(FirewallError::CommandFailed("busy".to_owned())))
                .is_err()
        );
        installed
            .remove_with(|_| {
                attempts += 1;
                Ok(())
            })
            .unwrap();

        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_failed_install_is_reported() {
        let result = InstalledKillSwitch::install_with(&kill_switch(false), |_| {
            Err(FirewallError::CommandFailed("denied".to_owned()))
        });

        assert_eq!(result.unwrap_err().to_string(), "nft failed: denied");
    }
}
