//! The `quantunnel` command-line program.
//!
//! This file only parses arguments, installs a logger, and prints results.
//! Everything it does is a call into the `quantunnel-daemon` library.
#![warn(missing_docs)]

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use clap::{Parser, Subcommand};
use log::{Level, LevelFilter, Log, Metadata, Record};
use quantunnel_daemon::config::{Config, Expiry, RoleConfig};
use quantunnel_daemon::crypto::identity::PrivateIdentity;
use quantunnel_daemon::daemon::{self, NetworkInfo, NetworkState, Request, Response, ServerInfo};
use quantunnel_daemon::doctor::{
    self, EndpointFacts, FirewallFacts, Ipv6Facts, ServerFacts, Service,
};
use quantunnel_daemon::invite::{self, Enrollment, Invite, InviteOptions};
use quantunnel_daemon::net::server_address::ServerAddress;
use quantunnel_daemon::platform::linux::firewall::{NAT_TABLE, remove_kill_switch};
use quantunnel_daemon::runtime::key_files::{
    load_private_identity, load_public_identity, write_identity,
};
use quantunnel_daemon::runtime::{self, RunError, StatusReport, shutdown};
use quantunnel_daemon::setup::{self, HostFirewall, ServerSetup};

/// A post-quantum VPN tunnel.
#[derive(Parser)]
#[command(name = "quantunnel", version, about)]
struct Cli {
    /// How much to log: off, error, warn, info, debug, or trace.
    #[arg(
        long,
        global = true,
        env = "QUANTUNNEL_LOG",
        value_name = "LEVEL",
        default_value = "info"
    )]
    log_level: LevelFilter,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum ServerAction {
    /// Create a server and start it: keys, configuration, and service.
    Setup {
        /// A name for the network, which devices will see.
        #[arg(default_value = "vpn")]
        name: String,
        /// Where devices reach this machine: an address such as 203.0.113.10
        /// or a host name such as vpn.example.com, with a port if it differs
        /// from --port. Needed when the machine does not have its public
        /// address itself, as most rented ones.
        #[arg(long, value_name = "ADDRESS[:PORT]")]
        endpoint: Option<String>,
        /// The UDP port to listen on.
        #[arg(long, default_value_t = setup::DEFAULT_PORT)]
        port: u16,
        /// The server's address inside the tunnel, and its network.
        #[arg(long, value_name = "ADDRESS/PREFIX", default_value = setup::DEFAULT_ADDRESS)]
        address: String,
        /// The server's IPv6 address inside the tunnel, and its network,
        /// such as fd00:210::1/64. Without this, a private network is made
        /// up when this machine has IPv6 to the internet.
        #[arg(long, value_name = "ADDRESS/PREFIX", conflicts_with = "no_ipv6")]
        address6: Option<String>,
        /// Carry IPv4 only, even when this machine has IPv6.
        #[arg(long)]
        no_ipv6: bool,
        /// Where to write the configuration and keys.
        #[arg(long, value_name = "DIRECTORY", default_value = daemon::DEFAULT_DIRECTORY)]
        dir: PathBuf,
        /// Only connect devices to the server and to each other; do not
        /// pass their traffic on to the internet.
        #[arg(long)]
        no_nat: bool,
        /// Write the files and do not start anything.
        #[arg(long)]
        no_start: bool,
        /// Open this machine's own firewall for the server, instead of
        /// printing the commands that do.
        #[arg(long)]
        open_firewall: bool,
    },
    /// Open this machine's own firewall (ufw, firewalld, or saved iptables
    /// rules) for a server: its port, and passing its devices' traffic on.
    OpenFirewall {
        /// The network's name in /etc/quantunnel, or the server's
        /// configuration file.
        #[arg(default_value = "vpn")]
        network: PathBuf,
    },
    /// Look at a server and say what is wrong and what to run. With sudo
    /// it looks at this machine's firewall too.
    Doctor {
        /// The network's name in /etc/quantunnel, or the server's
        /// configuration file.
        #[arg(default_value = "vpn")]
        network: PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Create a new identity: a private key file and a public key file.
    Keygen {
        /// Where to write the private key; must not exist.
        private_key: PathBuf,
        /// Where to write the public key; must not exist.
        public_key: PathBuf,
    },
    /// Print the identity ID of a public key file.
    Id {
        /// A public key file written by `quantunnel keygen`.
        public_key: PathBuf,
    },
    /// Check a configuration file and its keys without starting anything.
    Check {
        /// The configuration file.
        config: PathBuf,
    },
    /// Start the tunnel a configuration file describes.
    Up {
        /// The configuration file.
        config: PathBuf,
    },
    /// Ask a running tunnel what it is doing.
    Status {
        /// The configuration file of the running tunnel; its
        /// interface.status_socket says where to ask.
        config: PathBuf,
        /// Print the report as JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// On a server: add a device and write the one file it needs to join.
    Invite {
        /// The server's configuration file, or the name of a network in
        /// /etc/quantunnel.
        config: PathBuf,
        /// A name for the device, such as laptop.
        name: String,
        /// Where devices reach the server, such as 203.0.113.10:51820 or
        /// vpn.example.com:51820. Needed when the server listens on every
        /// address and its configuration does not say.
        #[arg(long, value_name = "ADDRESS:PORT")]
        endpoint: Option<ServerAddress>,
        /// Send all of the device's traffic through the tunnel.
        #[arg(long)]
        full_tunnel: bool,
        /// A resolver for the device to use through the tunnel; repeatable.
        /// Needs --full-tunnel.
        #[arg(long, value_name = "ADDRESS")]
        dns: Vec<Ipv4Addr>,
        /// Turn the device's kill switch on. Needs --full-tunnel.
        #[arg(long)]
        kill_switch: bool,
        /// Serve the device for this long and no longer: 30m, 24h, 7d, 2w.
        #[arg(long, value_name = "TIME", value_parser = parse_lifetime)]
        expires: Option<Duration>,
        /// The name the device knows this network by; the configuration
        /// file's name by default.
        #[arg(long, value_name = "NAME")]
        network: Option<String>,
        /// Enroll a public key generated on the device.
        #[arg(long, value_name = "FILE")]
        public_key: Option<PathBuf>,
        /// Where to write the invite; <name>.invite by default.
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// On a device: turn an invite into a configuration and keys.
    Join {
        /// The invite or enrollment file written by `quantunnel invite`.
        invite: PathBuf,
        /// The private key kept on this device, for a public enrollment.
        #[arg(long, value_name = "FILE")]
        private_key: Option<PathBuf>,
        /// Where to write the configuration and keys.
        #[arg(long, value_name = "DIRECTORY", default_value = "/etc/quantunnel")]
        dir: PathBuf,
    },
    /// On a server: remove a device from the configuration.
    Revoke {
        /// The server's configuration file, or the name of a network in
        /// /etc/quantunnel.
        config: PathBuf,
        /// The device's name.
        name: String,
    },
    /// Manage a kill switch left behind by a client that did not stop cleanly.
    KillSwitch {
        #[command(subcommand)]
        action: KillSwitchAction,
    },
    /// Run the service that connects this device's networks on request.
    Daemon {
        /// Where this device's networks are.
        #[arg(long, value_name = "DIRECTORY", default_value = daemon::DEFAULT_DIRECTORY)]
        dir: PathBuf,
        /// Where to take requests.
        #[arg(long, value_name = "PATH", default_value = daemon::DEFAULT_SOCKET)]
        socket: PathBuf,
        /// A group, by name or number, whose members may use the daemon
        /// besides the user it runs as.
        #[arg(long, value_name = "GROUP")]
        group: Option<String>,
        /// Where to remember the connected network, to connect it again
        /// when the daemon next starts.
        #[arg(long, value_name = "FILE", default_value = daemon::DEFAULT_STATE)]
        state: PathBuf,
        /// Start idle every time, whatever was connected before.
        #[arg(long)]
        no_restore: bool,
    },
    /// Set up this machine as a server.
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
    /// Ask the daemon to list, join, connect, or disconnect networks.
    Net {
        /// The daemon's socket.
        #[arg(long, global = true, value_name = "PATH", default_value = daemon::DEFAULT_SOCKET)]
        socket: PathBuf,
        #[command(subcommand)]
        action: NetAction,
    },
}

#[derive(Subcommand)]
enum NetAction {
    /// List the networks this device has joined.
    List {
        /// Print the daemon's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show a connected network in full.
    Status {
        /// The network's name. Without it, the first connected network by
        /// name is shown.
        network: Option<String>,
        /// Print the daemon's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Connect to a network and wait until it carries traffic. Other
    /// networks stay connected; one that takes all of this device's
    /// traffic must be the only one.
    Connect {
        /// The network's name, as `quantunnel net list` shows it.
        network: String,
        /// Return as soon as the tunnel has started.
        #[arg(long)]
        no_wait: bool,
    },
    /// Disconnect from a network, or from every connected network.
    Disconnect {
        /// The network's name. Without it, every connected network is
        /// disconnected.
        network: Option<String>,
    },
    /// Join a network from an invite file.
    Join {
        /// The invite file written by `quantunnel invite`.
        invite: PathBuf,
    },
    /// Forget a network and delete its configuration and keys.
    Leave {
        /// The network's name.
        network: String,
    },
    /// List the servers this machine runs, with their devices and which
    /// of them are connected.
    Servers {
        /// Print the daemon's answer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a device to one of this machine's servers and write the one
    /// file it needs to join. Like `quantunnel invite`, without sudo.
    Invite {
        /// The server's name, as `quantunnel net servers` shows it.
        server: String,
        /// A name for the device, unique on the server.
        device: String,
        /// Send all of the device's traffic through the server.
        #[arg(long)]
        full_tunnel: bool,
        /// A resolver for the device to use through the tunnel; repeatable.
        #[arg(long, value_name = "ADDRESS")]
        dns: Vec<Ipv4Addr>,
        /// Turn the device's kill switch on.
        #[arg(long)]
        kill_switch: bool,
        /// Serve the device for this long and no longer: 30m, 24h, 7d, 2w.
        #[arg(long, value_name = "TIME", value_parser = parse_lifetime)]
        expires: Option<Duration>,
        /// Where to write the invite. Defaults to `<device>.invite`.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Remove a device from one of this machine's servers.
    Revoke {
        /// The server's name.
        server: String,
        /// The device's name on the server.
        device: String,
    },
}

#[derive(Subcommand)]
enum KillSwitchAction {
    /// Remove the kill switch, so traffic may leave outside the tunnel again.
    Off,
}

/// Writes one line per record to standard error.
struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }

        let label = match record.level() {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        };

        // A closed standard error must not take the tunnel down with it.
        let _ = writeln!(std::io::stderr().lock(), "{label:5} {}", record.args());
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn keygen(private_key: &Path, public_key: &Path) -> Result<(), RunError> {
    let identity = PrivateIdentity::generate()?;

    write_identity(&identity, private_key, public_key)?;

    println!(
        "private key  {} (mode 0600; keep it secret)",
        private_key.display()
    );
    println!(
        "public key   {} (give this to the other side)",
        public_key.display()
    );
    println!("identity ID  {}", identity.public().id());

    Ok(())
}

fn id(public_key: &Path) -> Result<(), RunError> {
    println!("{}", load_public_identity(public_key)?.id());

    Ok(())
}

fn check(path: &Path) -> Result<(), RunError> {
    let config = Config::load(path)?;
    let keys = runtime::load_keys(&config)?;
    let interface = &config.interface;

    println!("configuration ok: {}", path.display());
    println!("role       {}", config.role.label());
    println!(
        "interface  {} {}, UDP {}",
        interface.name, interface.address, interface.listen
    );
    println!("identity   {}", keys.identity.public().id());
    println!(
        "status     {}",
        match &interface.status_socket {
            Some(path) => format!("socket {}", path.display()),
            None => "no socket".to_owned(),
        }
    );

    // A client's server has a fixed address; a server learns its peers'
    // addresses when they connect.
    let address = match &config.role {
        RoleConfig::Client(client) => format!(" at {}", client.server.endpoint),
        RoleConfig::Server(_) => String::new(),
    };

    if let RoleConfig::Server(server) = &config.role {
        if let Some(endpoint) = &server.endpoint {
            println!("reached at {endpoint}");
        }

        println!(
            "traffic    {}",
            if server.nat {
                "passed on to other networks under this host's address"
            } else {
                "between the peers and this host only"
            }
        );
    }

    for peer in &keys.peers {
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();

        let limit = match peer.expires {
            Some(expiry) if expiry.has_passed(SystemTime::now()) => {
                format!(", not served: its time was up at {expiry}")
            }
            Some(expiry) => format!(", served until {expiry}"),
            None => String::new(),
        };

        println!(
            "peer       {} {}{address}, allowed {}{limit}",
            peer.name,
            peer.identity.id(),
            allowed.join(", ")
        );
    }

    if let RoleConfig::Client(client) = &config.role {
        let dns: Vec<String> = client.dns.iter().map(ToString::to_string).collect();

        println!(
            "routing    full tunnel {}, DNS {}",
            if client.full_tunnel { "on" } else { "off" },
            if dns.is_empty() {
                "unchanged".to_owned()
            } else {
                dns.join(", ")
            }
        );
        println!(
            "firewall   kill switch {}, IPv6 {}",
            match (client.kill_switch, client.allow_lan) {
                (false, _) => "off",
                (true, false) => "on",
                (true, true) => "on (private networks allowed)",
            },
            match (
                client.full_tunnel_ipv6(&config.interface),
                client.block_ipv6
            ) {
                (true, true) => "through the tunnel only",
                (true, false) => "through the tunnel",
                (false, true) => "blocked",
                (false, false) => "unchanged",
            }
        );
    }

    Ok(())
}

fn up(path: &Path) -> Result<(), RunError> {
    let config = Config::load(path)?;

    // One thread is enough: the tunnel is a single task.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // The file is read again when it changes, and on SIGHUP, which
            // `systemctl reload` sends.
            let reloads = shutdown::reload_requested(path)?;

            runtime::run_with_reloads(&config, shutdown::signal_received()?, reloads).await
        })
}

fn status(path: &Path, json: bool) -> Result<(), RunError> {
    let config = Config::load(path)?;
    let Some(socket) = &config.interface.status_socket else {
        return Err(format!(
            "{}: interface.status_socket is not set; add it and restart the tunnel to be able \
             to ask it",
            path.display()
        )
        .into());
    };
    let report = StatusReport::read(socket).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            format!(
                "nothing is listening on {}; is the tunnel running?",
                socket.display()
            )
        }
        _ => format!(
            "could not read the status from {}: {error}",
            socket.display()
        ),
    })?;

    if json {
        println!("{}", report.to_json_pretty());
    } else {
        print!("{report}");
    }

    Ok(())
}

fn invite(
    config: &Path,
    name: &str,
    options: &InviteOptions,
    output: Option<&Path>,
    public_key: Option<&Path>,
) -> Result<(), RunError> {
    let output = match output {
        Some(output) => output.to_owned(),
        None => PathBuf::from(format!("{name}.invite")),
    };

    // Checked first, so a device is not added for an invite that cannot be
    // written.
    if output.exists() {
        return Err(format!("{} already exists", output.display()).into());
    }

    let enrollment = invite::create_and_save(
        config,
        name,
        options,
        public_key.map(load_public_identity).transpose()?,
        &output,
    )?;
    let address = enrollment.address;
    let address6 = enrollment.address6;
    let identity = enrollment.identity.id();

    println!("added      {name} to {}", config.display());
    println!("address    {address}");

    if let Some(address6) = address6 {
        println!("IPv6       {address6}");
    }

    println!("identity   {identity}");

    if let Some(expiry) = options.expires {
        println!("expires    {expiry}; the server stops serving it then");
    }

    if public_key.is_some() {
        println!("enrollment {} (public settings and keys)", output.display());
    } else {
        println!(
            "invite     {} (contains a private key: treat it like a password)",
            output.display()
        );
    }
    println!();

    match reload_service(config) {
        Reload::Done(unit) => println!("The running server ({unit}) knows the device now."),
        Reload::Failed(unit, error) => {
            println!(
                "Reloading {unit} failed ({error}); the server takes the device on by itself \
                 within a few seconds."
            );
        }
        // A server started by hand sees that its file has changed.
        Reload::NotAService => {
            println!("A running server takes the device on by itself within a few seconds.");
        }
    }

    println!(
        "1. Send {} to the device over a channel you trust.",
        output.display()
    );
    if public_key.is_some() {
        println!(
            "2. On the device, verify the server identity and run:\n   sudo quantunnel join {} --private-key <local-private-key>",
            output.display()
        );
    } else {
        println!(
            "2. On the device: open Quantunnel and choose the file, or run\n   quantunnel net join {}",
            output.display()
        );
        println!("3. Delete the invite file on both sides.");
    }

    Ok(())
}

/// What `invite` and `revoke` take: a file, or the name of a network in the
/// usual directory. A file that exists always wins.
fn server_config(given: &Path) -> PathBuf {
    let is_name = given.components().count() == 1 && given.extension().is_none() && !given.exists();

    if is_name {
        Path::new(daemon::DEFAULT_DIRECTORY)
            .join(given)
            .with_extension("toml")
    } else {
        given.to_owned()
    }
}

/// What became of telling a running server about a change to its peers.
enum Reload {
    /// The service was running and has been reloaded.
    Done(String),
    /// The service is running and could not be reloaded.
    Failed(String, String),
    /// The configuration is not one a service runs, or the service is not
    /// running: there is nothing to tell, or no way to know whom.
    NotAService,
}

/// Reloads `quantunnel@<name>` if `config` is the file that unit runs and
/// the unit is active.
fn reload_service(config: &Path) -> Reload {
    let in_service_directory = config
        .canonicalize()
        .ok()
        .and_then(|path| path.parent().map(Path::to_owned))
        .is_some_and(|parent| parent == Path::new(daemon::DEFAULT_DIRECTORY));
    let Some(name) = config.file_stem().and_then(|stem| stem.to_str()) else {
        return Reload::NotAService;
    };

    if !in_service_directory {
        return Reload::NotAService;
    }

    let unit = format!("quantunnel@{name}");
    let systemctl = |arguments: &[&str]| {
        std::process::Command::new("systemctl")
            .args(arguments)
            .arg(&unit)
            .output()
    };

    match systemctl(&["is-active", "--quiet"]) {
        Ok(output) if output.status.success() => {}
        _ => return Reload::NotAService,
    }

    match systemctl(&["reload"]) {
        Ok(output) if output.status.success() => Reload::Done(unit),
        Ok(output) => Reload::Failed(
            unit,
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ),
        Err(error) => Reload::Failed(unit, error.to_string()),
    }
}

/// What `server setup` was asked for.
struct SetupRequest<'a> {
    name: &'a str,
    endpoint: Option<&'a str>,
    port: u16,
    address: &'a str,
    address6: Option<&'a str>,
    ipv6: bool,
    directory: &'a Path,
    nat: bool,
    start: bool,
    open_firewall: bool,
}

/// Reads `--endpoint`: an address or a host name, with or without a port.
fn parse_endpoint(text: &str, port: u16) -> Result<ServerAddress, RunError> {
    ServerAddress::parse_with_port(text, port).map_err(|error| {
        format!(
            "--endpoint: {error}. Give an address or a host name, such as 203.0.113.10, \
             vpn.example.com, or either with a port: vpn.example.com:{port}"
        )
        .into()
    })
}

/// The firewalls on this machine that would stop devices reaching it.
fn host_firewalls() -> Vec<HostFirewall> {
    let says = |program: &str, arguments: &[&str], expected: &str| {
        std::process::Command::new(program)
            .args(arguments)
            .output()
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains(expected))
    };
    let mut found = Vec::new();

    if says("ufw", &["status"], "Status: active") {
        found.push(HostFirewall::Ufw);
    }

    if says("firewall-cmd", &["--state"], "running") {
        found.push(HostFirewall::Firewalld);
    }

    if Path::new("/etc/iptables/rules.v4").exists() {
        found.push(HostFirewall::SavedIptables);
    }

    found
}

/// Enables and starts the server's unit, if this machine has it.
fn start_service(name: &str) -> Result<String, String> {
    let unit = format!("quantunnel@{name}");
    let run = |arguments: &[&str]| {
        std::process::Command::new("systemctl")
            .args(arguments)
            .output()
            .map_err(|error| format!("could not run systemctl: {error}"))
    };

    if !run(&["cat", "quantunnel@.service"])?.status.success() {
        return Err("the quantunnel@.service unit is not installed".to_owned());
    }

    let started = run(&["enable", "--now", &unit])?;

    if !started.status.success() {
        return Err(format!(
            "systemctl enable --now {unit} failed: {}",
            String::from_utf8_lossy(&started.stderr).trim()
        ));
    }

    Ok(unit)
}

fn server_setup(request: &SetupRequest<'_>) -> Result<(), RunError> {
    let endpoint = match request.endpoint {
        Some(text) => parse_endpoint(text, request.port)?,
        None => match setup::reachable_address() {
            Some(address) => SocketAddr::from((address, request.port)).into(),
            None => {
                let own = setup::outgoing_address().map_or_else(
                    || "This machine has no address to the internet".to_owned(),
                    |address| format!("This machine's own address, {address}, is a private one"),
                );

                return Err(format!(
                    "{own}, so devices cannot be told where to find it. Say the public \
                     address, which your provider shows for this machine:\n  \
                     quantunnel server setup {} --endpoint <public address>",
                    request.name
                )
                .into());
            }
        },
    };
    let address = request.address.parse().map_err(|error| {
        format!(
            "--address {:?} is not an address with a prefix such as {}: {error}",
            request.address,
            setup::DEFAULT_ADDRESS
        )
    })?;
    let address6 = match request.address6 {
        Some(text) => Some(text.parse().map_err(|error| {
            format!(
                "--address6 {text:?} is not an IPv6 address with a prefix such as \
                 fd00:210::1/64: {error}"
            )
        })?),
        // Devices could do nothing with IPv6 that this machine cannot pass
        // on, so the tunnel gets it only where the machine has it.
        None if request.ipv6 && setup::has_public_ipv6() => Some(setup::private_ipv6_address()?),
        None => None,
    };
    let in_service_directory = request.directory == Path::new(daemon::DEFAULT_DIRECTORY);
    let name = request.name;
    let server = ServerSetup {
        directory: request.directory.to_owned(),
        name: name.to_owned(),
        address,
        address6,
        port: request.port,
        endpoint,
        nat: request.nat,
        // Where the service's sandbox lets it write.
        status_socket: in_service_directory
            .then(|| PathBuf::from(format!("/run/quantunnel/{name}.sock"))),
    };
    let files = setup::create_server(&server)?;
    let config = files.config.display();

    println!("network    {name}");
    println!("config     {config}");
    println!("identity   {}", files.identity);
    println!("listens    UDP port {} on every address", server.port);
    println!("reached at {}", server.endpoint);

    if let Some(address6) = server.address6 {
        println!(
            "IPv6       devices get addresses from {}",
            address6.network()
        );
    }
    println!(
        "traffic    {}",
        if server.nat {
            "devices reach each other and, through this machine, the internet"
        } else {
            "devices reach this machine and each other"
        }
    );
    println!();

    let mut step = 1;

    if !request.start {
        println!("{step}. Start it:  sudo quantunnel up {config}");
        step += 1;
    } else if !in_service_directory {
        println!(
            "{step}. Start it:  sudo quantunnel up {config}\n   \
             (only networks in {} are run as a service)",
            daemon::DEFAULT_DIRECTORY
        );
        step += 1;
    } else {
        match start_service(name) {
            Ok(unit) => println!("The server is running as {unit} and starts with the machine.\n"),
            Err(error) => {
                println!("{step}. It was not started: {error}.");
                println!("   Start it:  sudo quantunnel up {config}");
                step += 1;
            }
        }
    }

    for firewall in host_firewalls() {
        let label = firewall.label();
        let opened = request
            .open_firewall
            .then(|| open_firewall(firewall, server.port, "qtun0", server.nat));

        match opened {
            Some(Ok(ran)) if ran.is_empty() => {
                println!("This machine's firewall ({label}) already lets the server through.\n");
            }
            Some(Ok(ran)) => {
                println!("This machine's firewall ({label}) was opened for the server:");

                for command in ran {
                    println!("   {command}");
                }

                println!();
            }
            failed => {
                if let Some(Err(error)) = failed {
                    println!("{step}. This machine's firewall ({label}) was not opened: {error}.");
                    println!("   Open it:");
                } else {
                    println!("{step}. This machine's firewall ({label}) is in the way. Open it:");
                }

                for command in firewall.commands(server.port, "qtun0", server.nat) {
                    println!("   {command}");
                }

                if !request.open_firewall {
                    println!("   or have that done:  sudo quantunnel server open-firewall {name}");
                }

                step += 1;
            }
        }
    }

    println!(
        "{step}. If this machine is rented, allow UDP port {} to it in the provider's \
         firewall too\n   (a security list, security group, or firewall rule in their console).",
        server.port
    );
    // The name is enough only where `invite` looks for it.
    let network = if in_service_directory {
        name.to_owned()
    } else {
        config.to_string()
    };

    println!(
        "{}. Add a device:  sudo quantunnel invite {network} laptop{}",
        step + 1,
        if server.nat {
            " --full-tunnel --dns 9.9.9.9 --kill-switch"
        } else {
            ""
        }
    );

    if server.nat {
        println!(
            "   --full-tunnel sends all of the device's traffic through this server; \
             --dns is the\n   resolver it then uses (any public one); --kill-switch blocks \
             traffic whenever the\n   tunnel is down. Leave all three out to reach only \
             the network."
        );
    }

    println!(
        "\nIf a device cannot connect, this says why:  sudo quantunnel server doctor {network}"
    );

    Ok(())
}

/// Whether `config` is one the `quantunnel@` service runs, and under which
/// name.
fn service_name(config: &Path) -> Option<String> {
    let canonical = config.canonicalize().ok()?;

    if canonical.parent()? != Path::new(daemon::DEFAULT_DIRECTORY) {
        return None;
    }

    Some(canonical.file_stem()?.to_str()?.to_owned())
}

/// Runs a program and says whether it succeeded; `None` when it could not
/// be run at all.
fn succeeds(program: &str, arguments: &[&str]) -> Option<bool> {
    std::process::Command::new(program)
        .args(arguments)
        .output()
        .ok()
        .map(|output| output.status.success())
}

/// Asks one of this machine's firewalls about the server's port and about
/// passing traffic through its interface.
fn firewall_facts(firewall: HostFirewall, port: u16, interface: &str) -> FirewallFacts {
    let (port_open, forward_open) = match firewall {
        HostFirewall::Ufw => std::process::Command::new("ufw")
            .arg("status")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| {
                doctor::read_ufw_status(&String::from_utf8_lossy(&output.stdout), port, interface)
            })
            .map_or((None, None), |(port, forward)| (Some(port), Some(forward))),
        HostFirewall::Firewalld => (
            succeeds("firewall-cmd", &[&format!("--query-port={port}/udp")]),
            succeeds(
                "firewall-cmd",
                &["--zone=trusted", &format!("--query-interface={interface}")],
            ),
        ),
        HostFirewall::SavedIptables => {
            let port = port.to_string();
            let has = |rule: &[&str]| succeeds("iptables", &[&["-C"], rule].concat());
            let incoming = has(&["INPUT", "-p", "udp", "--dport", &port, "-j", "ACCEPT"]);
            let from_tunnel = has(&["FORWARD", "-i", interface, "-j", "ACCEPT"]);
            let to_tunnel = has(&["FORWARD", "-o", interface, "-j", "ACCEPT"]);

            (
                incoming,
                from_tunnel.zip(to_tunnel).map(|(from, to)| from && to),
            )
        }
    };

    FirewallFacts {
        firewall,
        port_open,
        forward_open,
    }
}

/// Whether this process runs as root: whoever owns its own entry in /proc
/// is who it runs as.
fn is_privileged() -> bool {
    use std::os::unix::fs::MetadataExt;

    std::fs::metadata("/proc/self").is_ok_and(|entry| entry.uid() == 0)
}

/// Opens one of this machine's firewalls for a server: runs what
/// `HostFirewall::steps` names for whatever the firewall does not already
/// allow, and asks the firewall again afterwards. Returns the commands it
/// ran, as a person would type them; none when nothing was closed.
fn open_firewall(
    firewall: HostFirewall,
    port: u16,
    interface: &str,
    nat: bool,
) -> Result<Vec<String>, String> {
    if !is_privileged() {
        return Err("changing a firewall takes an administrator".to_owned());
    }

    let closed = |facts: FirewallFacts| {
        (
            facts.port_open != Some(true),
            nat && facts.forward_open != Some(true),
        )
    };
    let (open_port, open_forward) = closed(firewall_facts(firewall, port, interface));
    let mut ran = Vec::new();

    for step in firewall.steps(port, interface, open_port, open_forward) {
        let (program, arguments) = step.split_first().expect("a step names a program");

        // A rule that is already there is not inserted a second time.
        if let [insert, rule @ ..] = arguments
            && program == "iptables"
            && insert == "-I"
        {
            let rule: Vec<&str> = rule.iter().map(String::as_str).collect();

            if succeeds("iptables", &[&["-C"], rule.as_slice()].concat()) == Some(true) {
                continue;
            }
        }

        let typed = format!("sudo {}", step.join(" "));
        let output = std::process::Command::new(program)
            .args(arguments)
            .output()
            .map_err(|error| format!("could not run {program}: {error}"))?;

        if !output.status.success() {
            let said = String::from_utf8_lossy(&output.stderr);
            let said = said.trim();

            return Err(if said.is_empty() {
                format!("`{typed}` failed")
            } else {
                format!("`{typed}` failed: {said}")
            });
        }

        ran.push(typed);
    }

    if ran.is_empty() {
        return Ok(ran);
    }

    match closed(firewall_facts(firewall, port, interface)) {
        (false, false) => Ok(ran),
        (true, _) => Err(format!(
            "the commands ran, but {} still does not let UDP port {port} in",
            firewall.label()
        )),
        (false, true) => Err(format!(
            "the commands ran, but {} still does not let traffic pass through {interface}",
            firewall.label()
        )),
    }
}

fn server_open_firewall(given: &Path) -> Result<(), RunError> {
    let path = server_config(given);
    let config = Config::load(&path)?;
    let RoleConfig::Server(server) = &config.role else {
        return Err(format!(
            "{} is a device's configuration; only a server needs its firewall opened",
            path.display()
        )
        .into());
    };

    if !is_privileged() {
        return Err(format!(
            "changing a firewall takes an administrator:\n  sudo quantunnel server open-firewall {}",
            given.display()
        )
        .into());
    }

    let port = config.interface.listen.port();
    let interface = &config.interface.name;
    let firewalls = host_firewalls();

    if firewalls.is_empty() {
        println!(
            "No firewall that setup knows (ufw, firewalld, saved iptables rules) is active on \
             this machine. Nothing was changed."
        );
    }

    for firewall in firewalls {
        let label = firewall.label();
        let ran = open_firewall(firewall, port, interface, server.nat)
            .map_err(|error| format!("{label} was not opened: {error}"))?;

        if ran.is_empty() {
            println!("{label} already lets the server through. Nothing was changed.");
        } else {
            println!("{label} was opened for the server:");

            for command in ran {
                println!("  {command}");
            }
        }
    }

    println!(
        "\nIf this machine is rented, UDP port {port} has to be allowed in the provider's \
         firewall too\n(a security list, security group, or firewall rule in their console)."
    );

    Ok(())
}

/// Where devices are told to find the server, and what this machine knows
/// about that address.
fn endpoint_facts(configured: &ServerAddress, ipv4: bool) -> EndpointFacts {
    use std::net::ToSocketAddrs;

    let address = match configured {
        ServerAddress::Address(address) => Ok(address.ip()),
        ServerAddress::Name { host, port } => (host.as_str(), *port)
            .to_socket_addrs()
            .map_err(|error| error.to_string())
            .and_then(|found| {
                runtime::resolve::choose(found, ipv4)
                    .map(|address| address.ip())
                    .ok_or_else(|| {
                        format!("it has no {} address", if ipv4 { "IPv4" } else { "IPv6" })
                    })
            }),
    };
    // Only an address of this machine can be bound to.
    let local = address
        .as_ref()
        .is_ok_and(|address| std::net::UdpSocket::bind((*address, 0)).is_ok());

    EndpointFacts {
        configured: configured.clone(),
        address,
        local,
    }
}

fn server_doctor(given: &Path) -> Result<(), RunError> {
    let path = server_config(given);
    let config = Config::load(&path)?;
    let RoleConfig::Server(server) = &config.role else {
        return Err(format!(
            "{} is a device's configuration; this looks at servers",
            path.display()
        )
        .into());
    };
    let service = service_name(&path);
    let name = service.clone().unwrap_or_else(|| {
        path.file_stem()
            .map_or_else(String::new, |stem| stem.to_string_lossy().into_owned())
    });
    let port = config.interface.listen.port();
    let interface = &config.interface.name;
    let nat_table = format!("{NAT_TABLE}_{interface}");
    let privileged = is_privileged();
    let unit = format!("quantunnel@{name}");
    let managed = service.is_some() && Path::new("/run/systemd/system").is_dir();
    let facts = ServerFacts {
        reference: match &service {
            Some(name) => name.clone(),
            None => path.display().to_string(),
        },
        port,
        interface: interface.clone(),
        nat: server.nat,
        devices: server.peers.len(),
        endpoint: server
            .endpoint
            .as_ref()
            .map(|endpoint| endpoint_facts(endpoint, config.interface.listen.is_ipv4())),
        service: if !managed {
            Service::NotAService
        } else if succeeds("systemctl", &["is-active", "--quiet", &unit]) == Some(true) {
            Service::Running {
                enabled: succeeds("systemctl", &["is-enabled", "--quiet", &unit]) == Some(true),
            }
        } else {
            Service::Stopped
        },
        report: config
            .interface
            .status_socket
            .as_ref()
            .and_then(|socket| StatusReport::read(socket).ok()),
        forwarding: std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .ok()
            .map(|text| text.trim() == "1"),
        translation: privileged
            .then(|| succeeds("nft", &["list", "table", "ip", &nat_table]))
            .flatten(),
        ipv6: config.interface.address6.map(|_| Ipv6Facts {
            forwarding: std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                .ok()
                .map(|text| text.trim() == "1"),
            translation: privileged
                .then(|| succeeds("nft", &["list", "table", "ip6", &nat_table]))
                .flatten(),
            public: setup::has_public_ipv6(),
        }),
        firewalls: if privileged {
            host_firewalls()
                .into_iter()
                .map(|firewall| firewall_facts(firewall, port, interface))
                .collect()
        } else {
            Vec::new()
        },
        privileged,
        name,
    };
    let findings = doctor::examine(&facts);

    println!("Looking at {} ({})\n", facts.name, path.display());

    for finding in &findings {
        println!("{finding}");
    }

    let count = |level| {
        findings
            .iter()
            .filter(|finding| finding.level == level)
            .count()
    };
    let (problems, warnings) = (count(doctor::Level::Problem), count(doctor::Level::Warning));

    println!();

    match (problems, warnings) {
        (0, 0) => println!("Nothing is wrong that can be seen from this machine."),
        (0, _) => println!(
            "Nothing is certainly wrong. {warnings} of the above may be why something does \
             not work."
        ),
        _ => {
            return Err(format!(
                "{problems} of the above {} to be put right",
                if problems == 1 { "has" } else { "have" }
            )
            .into());
        }
    }

    Ok(())
}

fn join(path: &Path, directory: &Path, private_key: Option<&Path>) -> Result<(), RunError> {
    let invite = match private_key {
        Some(key) => Enrollment::load(path)?.bind(load_private_identity(key)?)?,
        None => Invite::load(path)?,
    };
    let files = invite::accept(&invite, directory)?;
    let network = &invite.network;

    println!("joined     {network} as {}", invite.name);
    println!("address    {}", invite.address);

    if let Some(address6) = invite.address6 {
        println!("IPv6       {address6}");
    }

    println!("server     {} at {}", invite.server.id(), invite.endpoint);
    println!("config     {}", files.config.display());
    println!();
    println!(
        "Start it now:        sudo quantunnel up {}",
        files.config.display()
    );

    if directory == Path::new("/etc/quantunnel") {
        println!("Or as a service:     sudo systemctl enable --now quantunnel@{network}");
    }

    if private_key.is_none() {
        println!(
            "Then delete {}; it contains this device's private key.",
            path.display()
        );
    }

    Ok(())
}

fn revoke(config: &Path, name: &str) -> Result<(), RunError> {
    invite::revoke(config, name)?;

    println!("removed    {name} from {}", config.display());

    match reload_service(config) {
        Reload::Done(unit) => println!("The running server ({unit}) has cut it off."),
        Reload::Failed(unit, error) => {
            println!(
                "Reloading {unit} failed ({error}); the server cuts it off by itself within a \
                 few seconds."
            );
        }
        Reload::NotAService => {
            println!("A running server cuts it off by itself within a few seconds.");
        }
    }

    Ok(())
}

fn kill_switch_off() -> Result<(), RunError> {
    if remove_kill_switch()? {
        println!("kill switch removed");
    } else {
        println!("no kill switch is installed");
    }

    Ok(())
}

fn run_daemon(
    directory: &Path,
    socket: &Path,
    group: Option<&str>,
    state: Option<&Path>,
) -> Result<(), RunError> {
    let options = daemon::Options {
        directory: directory.to_owned(),
        socket: socket.to_owned(),
        group: group.map(daemon::group_id).transpose()?,
        state: state.map(Path::to_owned),
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { daemon::run(&options, shutdown::signal_received()?).await })
}

/// How long `net connect` waits for the first handshake.
const CONNECT_WAIT: Duration = Duration::from_secs(10);

/// Sends one request to the daemon; a refusal is an error like any other.
fn ask(socket: &Path, request: &Request) -> Result<Response, RunError> {
    let response = daemon::request(socket, request).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => format!(
            "the quantunnel daemon is not running: nothing is listening on {}",
            socket.display()
        ),
        io::ErrorKind::PermissionDenied => format!(
            "you may not use {}; the daemon's --group option says who may",
            socket.display()
        ),
        _ => format!("no answer from the daemon on {}: {error}", socket.display()),
    })?;

    match response {
        Response::Error { message } | Response::Forbidden { message } => Err(message.into()),
        response => Ok(response),
    }
}

fn print_json(response: &Response) -> Result<(), RunError> {
    println!("{}", serde_json::to_string_pretty(response)?);

    Ok(())
}

fn print_network(network: &NetworkInfo) {
    let mut line = format!("{:<16} {:<13}", network.name, network.state.label());

    if let Some(address) = &network.address {
        line.push_str(&format!(" {address}"));
    }

    if let Some(endpoint) = &network.endpoint {
        line.push_str(&format!(" via {endpoint}"));
    }

    if network.full_tunnel {
        line.push_str(", full tunnel");
    }

    if network.kill_switch {
        line.push_str(", kill switch");
    }

    println!("{}", line.trim_end());

    if let Some(error) = &network.error {
        println!("{:<16} {error}", "");
    }
}

/// How long a device is to be served: a whole number and `s`, `m`, `h`,
/// `d` or `w`.
fn parse_lifetime(text: &str) -> Result<Duration, String> {
    let form = "write a number and a unit, such as 30m, 24h, 7d or 2w";
    let unit = text.chars().last().ok_or(form)?;
    let seconds_each: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        'w' => 604_800,
        _ => return Err(form.to_owned()),
    };
    let count: u64 = text[..text.len() - unit.len_utf8()]
        .parse()
        .map_err(|_| form.to_owned())?;

    match count.checked_mul(seconds_each) {
        Some(0) => Err("a device cannot be added for no time at all".to_owned()),
        // Ten years: longer than that is a device that stays.
        Some(seconds) if seconds <= 315_360_000 => Ok(Duration::from_secs(seconds)),
        _ => Err("that is longer than ten years; leave --expires out instead".to_owned()),
    }
}

fn print_server(server: &ServerInfo) {
    let mut line = format!(
        "{:<16} {}, UDP port {}",
        server.name,
        if server.running {
            "running"
        } else {
            "not running"
        },
        server.port
    );

    if let Some(endpoint) = &server.endpoint {
        line.push_str(&format!(", reached at {endpoint}"));
    }

    if server.nat {
        line.push_str(", passes traffic on");
    }

    println!("{line}");

    if server.devices.is_empty() {
        println!(
            "  no devices yet: quantunnel net invite {} <device>",
            server.name
        );
    }

    for device in &server.devices {
        let mut state = match (&device.endpoint, device.connected) {
            _ if device.expired => "its time is up".to_owned(),
            (Some(endpoint), true) => format!("connected from {endpoint}"),
            (None, true) => "connected".to_owned(),
            (_, false) => "not connected".to_owned(),
        };

        if let Some(expiry) = device.expires.filter(|_| !device.expired) {
            state.push_str(&format!(", until {expiry}"));
        }

        println!(
            "  {:<14} {:<32} {state}",
            device.name,
            device.addresses.join(", ")
        );
    }
}

/// Adds a device to a server through the daemon and writes its invite.
fn net_invite(
    socket: &Path,
    server: &str,
    device: &str,
    request: Request,
    output: Option<&Path>,
) -> Result<(), RunError> {
    let output = match output {
        Some(output) => output.to_owned(),
        None => PathBuf::from(format!("{device}.invite")),
    };

    // Checked first, so a device is not added for an invite that cannot be
    // written.
    if output.exists() {
        return Err(format!("{} already exists", output.display()).into());
    }

    let (added, text) = match ask(socket, &request)? {
        Response::Invited { device, invite, .. } => (device, invite),
        other => return Err(format!("the daemon answered something else: {other:?}").into()),
    };
    let saved = Invite::from_text(text.as_str())
        .map_err(RunError::from)
        .and_then(|invite| invite.save(&output).map_err(RunError::from));

    if let Err(error) = saved {
        // Without its invite the device could never connect. Tell the
        // administrator if rollback itself failed, because the server may
        // otherwise retain an unusable device.
        let rollback = ask(
            socket,
            &Request::Revoke {
                server: server.to_owned(),
                device: device.to_owned(),
            },
        );
        let message = match rollback {
            Ok(Response::Done { .. }) => error.to_string(),
            Ok(response) => format!("{error}; rollback answered {response:?}"),
            Err(rollback) => format!(
                "{error}; rollback failed: {rollback}; revoke {device:?} from {server:?} manually"
            ),
        };

        return Err(message.into());
    }

    println!("added      {device} to {server}");
    println!("address    {}", added.addresses.join(", "));

    if let Some(expiry) = added.expires {
        println!("expires    {expiry}; the server stops serving it then");
    }
    println!(
        "invite     {} (contains a private key: treat it like a password)",
        output.display()
    );
    println!();
    println!("A running server takes the device on by itself within a few seconds.");
    println!(
        "1. Send {} to the device over a channel you trust.",
        output.display()
    );
    println!(
        "2. On the device: open Quantunnel and choose the file, or run\n   quantunnel net join {}",
        output.file_name().map_or_else(
            || output.display().to_string(),
            |name| name.to_string_lossy().into_owned()
        )
    );
    println!("3. Delete the invite file on both sides.");

    Ok(())
}

fn networks(socket: &Path) -> Result<Vec<NetworkInfo>, RunError> {
    match ask(socket, &Request::Networks)? {
        Response::Networks { networks } => Ok(networks),
        other => Err(format!("the daemon answered something else: {other:?}").into()),
    }
}

fn net_connect(socket: &Path, network: &str, wait: bool) -> Result<(), RunError> {
    ask(
        socket,
        &Request::Connect {
            network: network.to_owned(),
        },
    )?;

    if !wait {
        println!("connecting to {network}");

        return Ok(());
    }

    let started = Instant::now();

    loop {
        let found = networks(socket)?
            .into_iter()
            .find(|found| found.name == network);

        match found {
            Some(found) if found.state == NetworkState::Connected => {
                println!("connected to {network}");

                return Ok(());
            }
            Some(found) if found.state == NetworkState::Failed => {
                return Err(format!(
                    "{network} failed: {}",
                    found.error.as_deref().unwrap_or("no reason was given")
                )
                .into());
            }
            _ => {}
        }

        if started.elapsed() >= CONNECT_WAIT {
            println!(
                "{network} is still connecting: its server has not answered yet. It keeps \
                 trying; `quantunnel net status {network}` shows where it is."
            );

            return Ok(());
        }

        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Disconnects one network, or all of them when none is named.
fn net_disconnect(socket: &Path, wanted: Option<&str>) -> Result<(), RunError> {
    // The answer names a network only when exactly one was disconnected,
    // so which ones were running is asked first.
    let running = match wanted {
        Some(_) => Vec::new(),
        None => networks(socket)?
            .into_iter()
            .filter(|network| {
                !matches!(
                    network.state,
                    NetworkState::Disconnected | NetworkState::Invalid
                )
            })
            .map(|network| network.name)
            .collect(),
    };

    let answer = ask(
        socket,
        &Request::Disconnect {
            network: wanted.map(str::to_owned),
        },
    )?;

    match (answer, wanted) {
        (
            Response::Done {
                network: Some(network),
            },
            _,
        ) => println!("disconnected from {network}"),
        (_, Some(wanted)) => println!("{wanted} is not connected"),
        (_, None) => match listed(&running) {
            Some(names) => println!("disconnected from {names}"),
            None => println!("not connected"),
        },
    }

    Ok(())
}

/// Names as a person would list them: "home", "home and office",
/// "home, lab and office". `None` when there are none.
fn listed(names: &[String]) -> Option<String> {
    match names {
        [] => None,
        [one] => Some(one.clone()),
        [first @ .., last] => Some(format!("{} and {last}", first.join(", "))),
    }
}

fn net(socket: &Path, action: &NetAction) -> Result<(), RunError> {
    match action {
        NetAction::List { json: true } => print_json(&ask(socket, &Request::Networks)?),
        NetAction::List { json: false } => {
            let networks = networks(socket)?;

            if networks.is_empty() {
                println!("no networks yet; join one with: quantunnel net join <invite-file>");
            }

            networks.iter().for_each(print_network);

            Ok(())
        }
        NetAction::Status {
            network,
            json: true,
        } => print_json(&ask(
            socket,
            &Request::Status {
                network: network.clone(),
            },
        )?),
        NetAction::Status {
            network: wanted,
            json: false,
        } => {
            let answer = ask(
                socket,
                &Request::Status {
                    network: wanted.clone(),
                },
            )?;

            match (answer, wanted) {
                (
                    Response::Status {
                        network: Some(network),
                        report,
                    },
                    _,
                ) => {
                    print_network(&network);

                    if let Some(report) = report {
                        print!("{report}");
                    }
                }
                (_, Some(wanted)) => println!("{wanted} is not connected"),
                (_, None) => println!("not connected"),
            }

            Ok(())
        }
        NetAction::Connect { network, no_wait } => net_connect(socket, network, !no_wait),
        NetAction::Disconnect { network } => net_disconnect(socket, network.as_deref()),
        NetAction::Join { invite } => {
            // Parsed here first, so a wrong file is reported before
            // anything is sent, and the daemon gets the canonical text.
            let text = Invite::load(invite)?.to_text();
            let response = ask(
                socket,
                &Request::Join {
                    invite: text.into(),
                },
            )?;

            if let Response::Done {
                network: Some(network),
            } = response
            {
                println!("joined {network}");
                println!("Connect with:  quantunnel net connect {network}");
                println!(
                    "Then delete {}; it contains this device's private key.",
                    invite.display()
                );
            }

            Ok(())
        }
        NetAction::Leave { network } => {
            ask(
                socket,
                &Request::Leave {
                    network: network.clone(),
                },
            )?;
            println!("left {network}; its configuration and keys are deleted");

            Ok(())
        }
        NetAction::Servers { json: true } => print_json(&ask(socket, &Request::Servers)?),
        NetAction::Servers { json: false } => {
            let servers = match ask(socket, &Request::Servers)? {
                Response::Servers { servers } => servers,
                other => {
                    return Err(format!("the daemon answered something else: {other:?}").into());
                }
            };

            if servers.is_empty() {
                println!(
                    "this machine runs no servers; make one with:  sudo quantunnel server setup"
                );
            }

            for server in &servers {
                print_server(server);
            }

            Ok(())
        }
        NetAction::Invite {
            server,
            device,
            full_tunnel,
            dns,
            kill_switch,
            expires,
            output,
        } => net_invite(
            socket,
            server,
            device,
            Request::Invite {
                server: server.clone(),
                device: device.clone(),
                full_tunnel: *full_tunnel,
                dns: dns.clone(),
                kill_switch: *kill_switch,
                expires_in: expires.map(|lifetime| lifetime.as_secs()),
            },
            output.as_deref(),
        ),
        NetAction::Revoke { server, device } => {
            ask(
                socket,
                &Request::Revoke {
                    server: server.clone(),
                    device: device.clone(),
                },
            )?;
            println!("removed    {device} from {server}");
            println!("A running server cuts it off by itself within a few seconds.");

            Ok(())
        }
    }
}

fn execute(cli: &Cli) -> Result<(), RunError> {
    log::set_logger(&LOGGER)?;
    log::set_max_level(cli.log_level);

    match &cli.command {
        Command::Keygen {
            private_key,
            public_key,
        } => keygen(private_key, public_key),
        Command::Id { public_key } => id(public_key),
        Command::Check { config } => check(config),
        Command::Up { config } => up(config),
        Command::Status { config, json } => status(config, *json),
        Command::Invite {
            config,
            name,
            endpoint,
            full_tunnel,
            dns,
            kill_switch,
            expires,
            network,
            output,
            public_key,
        } => invite(
            &server_config(config),
            name,
            &InviteOptions {
                endpoint: endpoint.clone(),
                network: network.clone(),
                full_tunnel: *full_tunnel,
                dns: dns.clone(),
                kill_switch: *kill_switch,
                expires: expires.map(|lifetime| Expiry::after(SystemTime::now(), lifetime)),
            },
            output.as_deref(),
            public_key.as_deref(),
        ),
        Command::Join {
            invite,
            dir,
            private_key,
        } => join(invite, dir, private_key.as_deref()),
        Command::Revoke { config, name } => revoke(&server_config(config), name),
        Command::Server {
            action:
                ServerAction::Setup {
                    name,
                    endpoint,
                    port,
                    address,
                    address6,
                    no_ipv6,
                    dir,
                    no_nat,
                    no_start,
                    open_firewall,
                },
        } => server_setup(&SetupRequest {
            name,
            endpoint: endpoint.as_deref(),
            port: *port,
            address,
            address6: address6.as_deref(),
            ipv6: !no_ipv6,
            directory: dir,
            nat: !no_nat,
            start: !no_start,
            open_firewall: *open_firewall,
        }),
        Command::Server {
            action: ServerAction::OpenFirewall { network },
        } => server_open_firewall(network),
        Command::Server {
            action: ServerAction::Doctor { network },
        } => server_doctor(network),
        Command::KillSwitch {
            action: KillSwitchAction::Off,
        } => kill_switch_off(),
        Command::Daemon {
            dir,
            socket,
            group,
            state,
            no_restore,
        } => run_daemon(
            dir,
            socket,
            group.as_deref(),
            (!no_restore).then_some(state.as_path()),
        ),
        Command::Net { socket, action } => net(socket, action),
    }
}

/// Parse process arguments and run the requested command.
pub fn run() -> ExitCode {
    match execute(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
