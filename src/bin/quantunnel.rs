//! The `quantunnel` command-line program.
//!
//! This file only parses arguments, installs a logger, and prints results.
//! Everything it does is a call into the `quantunnel` library.

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use log::{Level, LevelFilter, Log, Metadata, Record};
use quantunnel::config::{Config, RoleConfig};
use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::invite::{self, Invite, InviteOptions};
use quantunnel::platform::linux::firewall::remove_kill_switch;
use quantunnel::runtime::key_files::{load_public_identity, write_identity};
use quantunnel::runtime::{self, RunError, StatusReport, shutdown};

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
        /// The server's configuration file.
        config: PathBuf,
        /// A name for the device, such as laptop.
        name: String,
        /// Where devices reach the server, such as 203.0.113.10:51820.
        /// Needed when the server listens on every address.
        #[arg(long, value_name = "ADDRESS:PORT")]
        endpoint: Option<SocketAddr>,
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
        /// The name the device knows this network by; the configuration
        /// file's name by default.
        #[arg(long, value_name = "NAME")]
        network: Option<String>,
        /// Where to write the invite; <name>.invite by default.
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// On a device: turn an invite into a configuration and keys.
    Join {
        /// The invite file written by `quantunnel invite`.
        invite: PathBuf,
        /// Where to write the configuration and keys.
        #[arg(long, value_name = "DIRECTORY", default_value = "/etc/quantunnel")]
        dir: PathBuf,
    },
    /// On a server: remove a device from the configuration.
    Revoke {
        /// The server's configuration file.
        config: PathBuf,
        /// The device's name.
        name: String,
    },
    /// Manage a kill switch left behind by a client that did not stop cleanly.
    KillSwitch {
        #[command(subcommand)]
        action: KillSwitchAction,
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

    for peer in &keys.peers {
        let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();

        println!(
            "peer       {} {}{address}, allowed {}",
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
            if client.block_ipv6 {
                "blocked"
            } else {
                "unchanged"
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
            // SIGHUP, which `systemctl reload` sends, reads the file again.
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

    let invite = invite::create(config, name, options)?;

    if let Err(error) = invite.save(&output) {
        // Without its invite the device could never connect.
        let _ = invite::revoke(config, name);

        return Err(error.into());
    }

    println!("added      {name} to {}", config.display());
    println!("address    {}", invite.address);
    println!("identity   {}", invite.identity.public().id());
    println!(
        "invite     {} (contains a private key: treat it like a password)",
        output.display()
    );
    println!();
    println!(
        "1. If the server is running, reload it:  sudo systemctl reload quantunnel@{}",
        invite.network
    );
    println!("   or:  sudo kill -HUP <pid of quantunnel>");
    println!(
        "2. Send {} to the device over a channel you trust.",
        output.display()
    );
    println!(
        "3. On the device:  sudo quantunnel join {}",
        output.display()
    );
    println!("4. Delete the invite file on both sides.");

    Ok(())
}

fn join(path: &Path, directory: &Path) -> Result<(), RunError> {
    let invite = Invite::load(path)?;
    let files = invite::accept(&invite, directory)?;
    let network = &invite.network;

    println!("joined     {network} as {}", invite.name);
    println!("address    {}", invite.address);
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

    println!(
        "Then delete {}; it contains this device's private key.",
        path.display()
    );

    Ok(())
}

fn revoke(config: &Path, name: &str) -> Result<(), RunError> {
    invite::revoke(config, name)?;

    println!("removed    {name} from {}", config.display());
    println!("A running server keeps serving it until it is reloaded:");
    println!("  sudo systemctl reload quantunnel@<name>   or   sudo kill -HUP <pid of quantunnel>");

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
            network,
            output,
        } => invite(
            config,
            name,
            &InviteOptions {
                endpoint: *endpoint,
                network: network.clone(),
                full_tunnel: *full_tunnel,
                dns: dns.clone(),
                kill_switch: *kill_switch,
            },
            output.as_deref(),
        ),
        Command::Join { invite, dir } => join(invite, dir),
        Command::Revoke { config, name } => revoke(config, name),
        Command::KillSwitch {
            action: KillSwitchAction::Off,
        } => kill_switch_off(),
    }
}

fn main() -> ExitCode {
    match execute(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
