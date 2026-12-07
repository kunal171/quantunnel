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
//!
//! Each ruleset is one `nft` script that replaces any table of the same name
//! in a single transaction, so a table left by an earlier process is never
//! an error and there is no moment with half the rules.
//!
//! Building a ruleset is pure and can be used without this module's
//! executor, for example to print it or hand it to another tool.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::{error::Error, fmt};

use crate::net::cidr::Ipv4Cidr;

/// Name of the kill switch table, in the `inet` family.
pub const KILL_SWITCH_TABLE: &str = "quantunnel_killswitch";

/// Name of the IPv6 block table, in the `inet` family.
pub const IPV6_BLOCK_TABLE: &str = "quantunnel_ipv6";

/// Name of a server's translation table, in the `ip` family.
pub const NAT_TABLE: &str = "quantunnel_nat";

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
        })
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

        match self.server {
            SocketAddr::V4(server) => {
                output.push(format!("ip daddr {} udp dport {port} accept", server.ip()));
            }
            SocketAddr::V6(server) => {
                output.push(format!("ip6 daddr {} udp dport {port} accept", server.ip()));
                // Without neighbour discovery the server's address could
                // not be resolved on the local link.
                output.push(
                    "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } \
                     accept"
                        .to_owned(),
                );
            }
        }

        // Losing the DHCP lease would take the physical link down, and the
        // tunnel with it.
        output.push("udp sport 68 udp dport 67 accept".to_owned());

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
        })
    }

    /// The `nft` script that installs the table, replacing one left by an
    /// earlier process.
    ///
    /// Packets between two peers stay inside the tunnel interface and are
    /// not translated. TCP connections through the tunnel are told the size
    /// that fits it when they open, so they do not depend on the far end
    /// hearing that a packet was too big.
    pub fn ruleset(&self) -> String {
        let interface = &self.tunnel_interface;
        let network = &self.network;

        format!(
            "table ip {NAT_TABLE}\n\
             delete table ip {NAT_TABLE}\n\
             table ip {NAT_TABLE} {{\n\
             \x20   chain postrouting {{\n\
             \x20       type nat hook postrouting priority srcnat; policy accept;\n\
             \x20       ip saddr {network} oifname != \"{interface}\" masquerade\n\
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

fn nat_removal_script() -> String {
    format!("table ip {NAT_TABLE}\ndelete table ip {NAT_TABLE}\n")
}

/// Turns IPv4 forwarding on, and says whether it was off.
fn enable_forwarding(path: &Path) -> io::Result<bool> {
    if std::fs::read_to_string(path)?.trim() == "1" {
        return Ok(false);
    }

    std::fs::write(path, "1\n")?;

    Ok(true)
}

/// A server's translation while it is installed. Dropping it removes the
/// table, and turns forwarding off again if this is what turned it on.
#[derive(Debug)]
pub struct InstalledNat {
    active: bool,
    /// Forwarding was off before, so it is turned off again afterwards.
    /// When something else had it on, it is left alone.
    enabled_forwarding: bool,
}

impl InstalledNat {
    /// Turns IPv4 forwarding on and installs the table.
    pub fn install(nat: &Nat) -> Result<Self, FirewallError> {
        let enabled_forwarding =
            enable_forwarding(Path::new(IPV4_FORWARDING)).map_err(|error| {
                FirewallError::CommandFailed(format!(
                    "could not turn on IPv4 forwarding in {IPV4_FORWARDING}: {error}"
                ))
            })?;
        let mut installed = Self {
            active: false,
            enabled_forwarding,
        };

        // Dropped on failure, which turns forwarding off again.
        run_nft(&nat.ruleset())?;
        installed.active = true;

        Ok(installed)
    }

    /// Whether installing had to turn forwarding on.
    pub const fn enabled_forwarding(&self) -> bool {
        self.enabled_forwarding
    }

    /// Removes the table and restores forwarding. Safe to call twice.
    pub fn remove(&mut self) -> Result<(), FirewallError> {
        if self.active {
            run_nft(&nat_removal_script())?;
            self.active = false;
        }

        if self.enabled_forwarding {
            std::fs::write(IPV4_FORWARDING, "0\n")?;
            self.enabled_forwarding = false;
        }

        Ok(())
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
    use super::{
        FirewallError, InstalledKillSwitch, KILL_SWITCH_TABLE, KillSwitch, Nat, enable_forwarding,
        ipv6_block_ruleset, nat_removal_script, removal_script,
    };

    fn kill_switch(allow_lan: bool) -> KillSwitch {
        KillSwitch::new("qtun0", "203.0.113.10:51820".parse().unwrap(), allow_lan).unwrap()
    }

    #[test]
    fn the_translation_is_exactly_as_documented() {
        let nat = Nat::new("qtun0", "10.210.0.0/24".parse().unwrap()).unwrap();
        let expected = "\
table ip quantunnel_nat
delete table ip quantunnel_nat
table ip quantunnel_nat {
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
        assert_eq!(
            nat_removal_script(),
            "table ip quantunnel_nat\ndelete table ip quantunnel_nat\n"
        );
        assert!(matches!(
            Nat::new("qtun0\" accept", "10.210.0.0/24".parse().unwrap()),
            Err(FirewallError::InvalidInterface(_))
        ));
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
        udp sport 68 udp dport 67 accept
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
