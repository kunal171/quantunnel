//! Looks at a server and says what is wrong with it, in words a person can
//! act on.
//!
//! When a device cannot connect, the cause is nearly always outside the
//! tunnel: the service is not running, a firewall on the machine drops the
//! port, or the provider's firewall does. Each is found in a different
//! place with a different tool. `examine` takes what those tools say, as a
//! plain `ServerFacts`, and returns `Finding`s: what was seen, how much it
//! matters, and the commands that put it right.
//!
//! Nothing here runs a command or reads a file. `quantunnel server doctor`
//! gathers the facts on one machine; a program that manages servers can
//! gather them its own way and get the same judgement.
//!
//! One thing cannot be seen from the server itself: whether its provider
//! lets the port through. What can be seen is whether anything has ever
//! arrived, and that is what the advice turns on.

use std::fmt;
use std::net::IpAddr;

use crate::net::server_address::ServerAddress;
use crate::runtime::StatusReport;
use crate::runtime::status::uptime;
use crate::setup::{HostFirewall, is_public, is_public6};

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// As it should be.
    Good,
    /// Worth knowing; nothing is wrong.
    Note,
    /// May be why something does not work, or will stop working.
    Warning,
    /// Wrong: devices cannot use the server until it is put right.
    Problem,
}

impl Level {
    /// The word a report starts the finding with.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Good => "ok",
            Self::Note => "note",
            Self::Warning => "warning",
            Self::Problem => "problem",
        }
    }
}

/// One thing that was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// How much it matters.
    pub level: Level,
    /// What was seen, as a sentence.
    pub summary: String,
    /// What to do about it: explanations, and commands to run. Commands
    /// start with `sudo ` or `quantunnel `.
    pub advice: Vec<String>,
}

impl Finding {
    fn new(level: Level, summary: impl Into<String>) -> Self {
        Self {
            level,
            summary: summary.into(),
            advice: Vec::new(),
        }
    }

    fn with(mut self, advice: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.advice.extend(advice.into_iter().map(Into::into));
        self
    }
}

impl fmt::Display for Finding {
    /// The level, the summary, and the advice indented under it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:<8} {}", self.level.label(), self.summary)?;

        for line in &self.advice {
            write!(formatter, "\n         {line}")?;
        }

        Ok(())
    }
}

/// Whether the server's process is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// The service manager runs it.
    Running {
        /// Whether it starts with the machine.
        enabled: bool,
    },
    /// The service manager knows it and it is not running.
    Stopped,
    /// The network is not one a service runs: its configuration is outside
    /// the service's directory, or the machine has no service manager.
    NotAService,
}

/// What one firewall on the machine says about the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallFacts {
    /// Which firewall.
    pub firewall: HostFirewall,
    /// Whether it lets the server's UDP port in. `None` when it could not
    /// be asked.
    pub port_open: Option<bool>,
    /// Whether it lets traffic pass between the tunnel and other networks.
    /// `None` when it could not be asked.
    pub forward_open: Option<bool>,
}

/// Where devices are told to find the server, and what the machine knows
/// about that address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointFacts {
    /// As the configuration has it.
    pub configured: ServerAddress,
    /// The address it stands for: itself, or what its name was found to
    /// be. `Err` holds why a name could not be looked up.
    pub address: Result<IpAddr, String>,
    /// Whether that address is one of this machine's own.
    pub local: bool,
}

/// Everything `examine` judges, gathered from one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFacts {
    /// The network's name.
    pub name: String,
    /// How to name the network to `quantunnel` commands: the name, or the
    /// path of its configuration when it is not in the service's directory.
    pub reference: String,
    /// The UDP port the server listens on.
    pub port: u16,
    /// The tunnel interface's name.
    pub interface: String,
    /// Whether the server is to pass devices' traffic on to other networks.
    pub nat: bool,
    /// How many devices the configuration admits.
    pub devices: usize,
    /// Where devices are told to find the server, if the configuration says.
    pub endpoint: Option<EndpointFacts>,
    /// Whether the server's process is there.
    pub service: Service,
    /// The running server's own report, if it answered.
    pub report: Option<StatusReport>,
    /// Whether the kernel passes IPv4 packets between interfaces. `None`
    /// when that could not be read.
    pub forwarding: Option<bool>,
    /// Whether the server's address translation is installed. `None` when
    /// that could not be asked, as without privileges.
    pub translation: Option<bool>,
    /// The same for IPv6, when the server's tunnel has an IPv6 address.
    pub ipv6: Option<Ipv6Facts>,
    /// The firewalls found on the machine.
    pub firewalls: Vec<FirewallFacts>,
    /// Whether the facts were gathered with an administrator's privileges.
    /// Without them firewalls cannot be asked.
    pub privileged: bool,
}

/// What a server whose tunnel has an IPv6 address needs for passing IPv6
/// on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Facts {
    /// Whether the kernel passes IPv6 packets between interfaces. `None`
    /// when that could not be read.
    pub forwarding: Option<bool>,
    /// Whether the server's IPv6 address translation is installed. `None`
    /// when that could not be asked, as without privileges.
    pub translation: Option<bool>,
    /// Whether the machine itself has IPv6 to the internet.
    pub public: bool,
}

/// What `examine` needs to know about the traffic, from the report.
struct Seen {
    /// Datagrams that have arrived since the server started.
    arrived: u64,
    /// Devices with a session now.
    connected: usize,
    /// Devices that have ever completed a handshake since the server started.
    ever_connected: usize,
    /// How long the server has been running, in words.
    uptime: String,
}

fn seen(report: &StatusReport) -> Seen {
    let since_start = report.server.map_or(0, |server| server.datagrams_received);
    // A server from before the counter says zero whatever arrived; what its
    // peers received is then the least that did.
    let by_peers: u64 = report
        .peers
        .iter()
        .map(|peer| peer.traffic.packets_received)
        .sum();

    Seen {
        arrived: since_start.max(by_peers),
        connected: report
            .peers
            .iter()
            .filter(|peer| peer.state == "established")
            .count(),
        ever_connected: report
            .peers
            .iter()
            .filter(|peer| peer.traffic.seconds_since_handshake.is_some())
            .count(),
        uptime: uptime(report.uptime_seconds),
    }
}

fn shell_quote(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/._-".contains(character))
    {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {many}")
    }
}

fn service_findings(facts: &ServerFacts, findings: &mut Vec<Finding>) {
    let unit = format!("quantunnel@{}", facts.name);

    match (&facts.service, &facts.report) {
        (Service::Running { enabled: true }, _) => findings.push(Finding::new(
            Level::Good,
            format!("The server is running as {unit} and starts with the machine."),
        )),
        (Service::Running { enabled: false }, _) => findings.push(
            Finding::new(
                Level::Warning,
                format!("The server is running as {unit}, but will not start after a reboot."),
            )
            .with([format!("sudo systemctl enable {unit}")]),
        ),
        (Service::Stopped, _) => findings.push(
            Finding::new(Level::Problem, "The server is not running.").with([
                format!("sudo systemctl enable --now {unit}"),
                "If it stops again, this shows why:".to_owned(),
                format!("sudo journalctl -u {unit} -n 30 --no-pager"),
            ]),
        ),
        (Service::NotAService, Some(_)) => findings.push(Finding::new(
            Level::Good,
            "The server is running. It is not run as a service, so it ends with whatever \
             started it.",
        )),
        (Service::NotAService, None) => findings.push(
            Finding::new(Level::Problem, "The server is not running.").with([format!(
                "sudo quantunnel up {}",
                shell_quote(&facts.reference)
            )]),
        ),
    }
}

/// The findings about who has connected and whether anything arrives.
/// Returns whether datagrams are known to arrive.
fn traffic_findings(facts: &ServerFacts, findings: &mut Vec<Finding>) -> Option<bool> {
    let running = !matches!(
        (&facts.service, &facts.report),
        (Service::Stopped, _) | (Service::NotAService, None)
    );

    if facts.devices == 0 {
        findings.push(
            Finding::new(Level::Note, "No device has been invited yet.").with([format!(
                "sudo quantunnel invite {} laptop{}",
                shell_quote(&facts.reference),
                if facts.nat {
                    " --full-tunnel --dns 9.9.9.9 --kill-switch"
                } else {
                    ""
                }
            )]),
        );
    }

    if !running {
        return None;
    }

    let Some(report) = &facts.report else {
        findings.push(Finding::new(
            Level::Warning,
            "The running server could not be asked how it is doing, so whether devices reach \
             it is not known. Its configuration has no status_socket, or the socket did not \
             answer.",
        ));

        return None;
    };
    let seen = seen(report);
    let port = facts.port;

    if seen.arrived == 0 {
        let finding = Finding::new(
            if facts.devices == 0 {
                Level::Note
            } else {
                Level::Warning
            },
            format!(
                "Nothing has arrived on UDP port {port} since the server started {} ago.",
                seen.uptime
            ),
        )
        .with([
            "If a device has tried to connect in that time, a firewall between the two is \
             dropping what it sends: see below."
                .to_owned(),
        ]);

        findings.push(finding);

        return Some(false);
    }

    findings.push(Finding::new(
        Level::Good,
        format!(
            "Datagrams arrive on UDP port {port} ({} since the server started {} ago), so the \
             way in is open.",
            seen.arrived, seen.uptime
        ),
    ));

    if facts.devices > 0 {
        if seen.ever_connected == 0 {
            findings.push(
                Finding::new(
                    Level::Warning,
                    "None of them came from a device this server admits: no device has \
                     completed a connection.",
                )
                .with([
                    "A device whose invite was made for another server, or that has been \
                     revoked, is turned away like this. Invite it again:"
                        .to_owned(),
                    format!(
                        "sudo quantunnel invite {} <device>",
                        shell_quote(&facts.reference)
                    ),
                ]),
            );
        } else {
            findings.push(Finding::new(
                Level::Good,
                format!(
                    "{} of {} connected now.",
                    seen.connected,
                    plural(facts.devices, "device is", "devices are")
                ),
            ));
        }
    }

    Some(true)
}

fn endpoint_findings(facts: &ServerFacts, arriving: Option<bool>, findings: &mut Vec<Finding>) {
    let port = facts.port;
    let Some(endpoint) = &facts.endpoint else {
        findings.push(
            Finding::new(
                Level::Note,
                "The configuration does not say where devices reach this server.",
            )
            .with([format!(
                "Each invite has to be told, with --endpoint, unless the server listens on \
                 one address only. To say it once, add to the [server] section of the \
                 configuration:  endpoint = \"<public address>:{port}\""
            )]),
        );

        return;
    };
    let configured = &endpoint.configured;
    let address = match &endpoint.address {
        Ok(address) => *address,
        Err(reason) => {
            findings.push(
                Finding::new(
                    Level::Problem,
                    format!(
                        "Devices are told to find this server at {configured}, and that name \
                         cannot be found: {reason}."
                    ),
                )
                .with([
                    "Devices look the name up the same way and will not find the server. \
                     Check the name's DNS record."
                        .to_owned(),
                ]),
            );

            return;
        }
    };
    let told = if configured.host().is_some() {
        format!("{configured}, which is {address}")
    } else {
        configured.to_string()
    };
    let public = match address {
        IpAddr::V4(address) => is_public(address),
        IpAddr::V6(address) => is_public6(address),
    };

    if configured.port() != port {
        findings.push(Finding::new(
            Level::Note,
            format!(
                "Devices are told port {}, and the server listens on {port}. That works only \
                 if something in between passes the one on to the other.",
                configured.port()
            ),
        ));
    }

    if !public {
        findings.push(
            Finding::new(
                Level::Warning,
                format!(
                    "Devices are told to find this server at {told}, a private address. Only \
                     devices on the same network can reach it."
                ),
            )
            .with([
                "For devices elsewhere, put the public address in the [server] section of \
                 the configuration, as endpoint, and invite them again."
                    .to_owned(),
            ]),
        );
    } else if endpoint.local {
        findings.push(Finding::new(
            Level::Good,
            format!(
                "Devices are told to find this server at {told}, which is this machine's own \
                 address."
            ),
        ));
    } else {
        // The usual rented machine, and a server at home behind a router.
        let mut finding = Finding::new(
            if arriving == Some(false) {
                Level::Warning
            } else {
                Level::Note
            },
            format!(
                "Devices are told to find this server at {told}. That address is not on \
                 this machine: your provider or router passes it on."
            ),
        );

        if arriving == Some(true) {
            finding = finding.with(["It does pass UDP on: datagrams arrive."]);
        } else {
            finding = finding.with([
                format!(
                    "It must be told to let UDP port {port} through to this machine. This \
                     cannot be seen from here."
                ),
                "At a cloud provider: add an ingress rule for it in the console (a security \
                 list, security group, or firewall rule)."
                    .to_owned(),
                format!("At home: forward UDP port {port} to this machine in the router."),
            ]);
        }

        findings.push(finding);
    }
}

fn firewall_findings(facts: &ServerFacts, arriving: Option<bool>, findings: &mut Vec<Finding>) {
    let port = facts.port;

    if !facts.privileged {
        findings.push(
            Finding::new(
                Level::Note,
                "This machine's firewall was not looked at: that takes an administrator.",
            )
            .with([format!(
                "sudo quantunnel server doctor {}",
                shell_quote(&facts.reference)
            )]),
        );

        return;
    }

    if facts.firewalls.is_empty() {
        findings.push(Finding::new(
            Level::Good,
            "No firewall that setup knows (ufw, firewalld, saved iptables rules) is active on \
             this machine.",
        ));

        return;
    }

    for facts_of in &facts.firewalls {
        let label = facts_of.firewall.label();
        let mut commands = facts_of
            .firewall
            .commands(port, &facts.interface, facts.nat);

        commands.push("Or have them run for you:".to_owned());
        commands.push(format!(
            "sudo quantunnel server open-firewall {}",
            shell_quote(&facts.reference)
        ));
        // What already arrives is not being dropped, whatever the rules
        // look like.
        let port_closed = facts_of.port_open == Some(false) && arriving != Some(true);
        let forward_closed = facts.nat && facts_of.forward_open == Some(false);

        if port_closed {
            findings.push(
                Finding::new(
                    if arriving == Some(false) {
                        Level::Problem
                    } else {
                        Level::Warning
                    },
                    format!(
                        "This machine's firewall ({label}) has no rule that lets UDP port \
                         {port} in."
                    ),
                )
                .with(commands.clone()),
            );
        }

        if forward_closed {
            let mut finding = Finding::new(
                Level::Warning,
                format!(
                    "This machine's firewall ({label}) has no rule that lets traffic pass \
                     between {} and other networks. Devices will connect and then reach \
                     nothing beyond this server.",
                    facts.interface
                ),
            );

            if !port_closed {
                finding = finding.with(commands.clone());
            }

            findings.push(finding);
        }

        if !port_closed && !forward_closed {
            let unknown =
                facts_of.port_open.is_none() || (facts.nat && facts_of.forward_open.is_none());

            findings.push(if unknown {
                Finding::new(
                    Level::Note,
                    format!(
                        "This machine's firewall ({label}) could not be asked about the \
                         server. If devices cannot connect, these commands open it:"
                    ),
                )
                .with(commands)
            } else {
                Finding::new(
                    Level::Good,
                    format!("This machine's firewall ({label}) lets the server's traffic through."),
                )
            });
        }
    }
}

fn passing_on_findings(facts: &ServerFacts, findings: &mut Vec<Finding>) {
    if !facts.nat {
        findings.push(Finding::new(
            Level::Note,
            "This server does not pass traffic on to the internet (nat is off). Devices reach \
             it and each other; one invited with --full-tunnel would reach nothing else.",
        ));

        return;
    }

    let running = !matches!(
        (&facts.service, &facts.report),
        (Service::Stopped, _) | (Service::NotAService, None)
    );

    // The server turns both on when it starts and off when it stops.
    if !running {
        return;
    }

    let restart = match facts.service {
        Service::NotAService => "Stop the server and start it again.".to_owned(),
        _ => format!("sudo systemctl restart quantunnel@{}", facts.name),
    };

    if facts.forwarding == Some(false) {
        findings.push(
            Finding::new(
                Level::Problem,
                "IPv4 forwarding is off, so devices' traffic stops at this machine. The server turned it on when it started; something has turned it off since.",
            )
            .with([restart.clone()]),
        );
    }
    if facts.translation == Some(false) {
        findings.push(
            Finding::new(
                Level::Problem,
                "The server's address translation is gone, so devices' traffic leaves without an address the internet can answer. Something has removed the server's nftables table since it started.",
            )
            .with([restart.clone()]),
        );
    }
    if facts.forwarding == Some(true) && facts.translation == Some(true) {
        findings.push(Finding::new(
            Level::Good,
            "Devices' traffic is passed on to the internet under this machine's address.",
        ));
    }

    let Some(ipv6) = facts.ipv6 else {
        return;
    };

    if ipv6.forwarding == Some(false) {
        findings.push(
            Finding::new(
                Level::Problem,
                "IPv6 forwarding is off, so devices' IPv6 traffic stops at this machine. The server turned it on when it started; something has turned it off since.",
            )
            .with([restart.clone()]),
        );
    }
    if ipv6.translation == Some(false) {
        findings.push(
            Finding::new(
                Level::Problem,
                "The server's IPv6 address translation is gone, so devices' IPv6 traffic leaves without an address the internet can answer. Something has removed the server's nftables table since it started.",
            )
            .with([restart]),
        );
    } else if ipv6.forwarding == Some(true) && ipv6.translation == Some(true) && ipv6.public {
        findings.push(Finding::new(
            Level::Good,
            "Devices' IPv6 traffic is passed on too.",
        ));
    } else if ipv6.forwarding == Some(true) && ipv6.translation == Some(true) {
        findings.push(Finding::new(
            Level::Note,
            "This machine has no IPv6 to the internet, so devices reach each other over IPv6 and nothing beyond. Their IPv4 traffic is not affected.",
        ));
    }
}

/// Judges a server from its facts. The findings are in the order a person
/// would check them: is it running, does anything reach it, where are
/// devices told to look, what do the firewalls say, is traffic passed on.
pub fn examine(facts: &ServerFacts) -> Vec<Finding> {
    let mut findings = Vec::new();

    service_findings(facts, &mut findings);

    let arriving = traffic_findings(facts, &mut findings);

    endpoint_findings(facts, arriving, &mut findings);
    firewall_findings(facts, arriving, &mut findings);
    passing_on_findings(facts, &mut findings);

    findings
}

/// The worst level among `findings`; `Good` when there are none.
pub fn worst(findings: &[Finding]) -> Level {
    findings
        .iter()
        .map(|finding| finding.level)
        .max()
        .unwrap_or(Level::Good)
}

/// What `ufw status` says about a UDP port and about passing traffic
/// through `interface`: whether the port is let in, and whether traffic may
/// be forwarded both from and to the interface.
pub fn read_ufw_status(status: &str, port: u16, interface: &str) -> (bool, bool) {
    let is_interface = |text: &str| text.trim() == format!("Anywhere on {interface}");
    let is_anywhere = |text: &str| text.trim() == "Anywhere";
    let mut port_open = false;
    let mut from_tunnel = false;
    let mut to_tunnel = false;

    for raw in status.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.contains("(v6)") {
            continue;
        }
        if let Some((to, from)) = line.split_once("ALLOW FWD") {
            let to = to.trim();
            let from = from.trim();
            from_tunnel |= is_interface(from) && is_anywhere(to);
            to_tunnel |= is_anywhere(from) && is_interface(to);
        } else if let Some((to, from)) = line.split_once("ALLOW") {
            let wanted = matches!(to.trim(), value if value == format!("{port}/udp") || value == port.to_string());
            port_open |= wanted && is_anywhere(from.trim_start_matches(" IN").trim());
        }
    }

    (port_open, from_tunnel && to_tunnel)
}

#[cfg(test)]
mod tests;
