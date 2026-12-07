//! A long-running service that connects this device to its networks on
//! request, so that the program a person uses needs no privileges.
//!
//! Starting a tunnel takes `CAP_NET_ADMIN`: it creates an interface, changes
//! routes, and installs firewall rules. A desktop application should have
//! none of that. The daemon is the small privileged half: it owns the
//! networks this device has joined, runs at most one of them at a time, and
//! does what it is asked on a Unix socket.
//!
//! The same directory holds the servers this machine runs, and the daemon
//! manages their devices too: it lists the servers with who is connected,
//! adds a device and hands back its invite, and removes one. It does not
//! run the servers; `quantunnel@<name>` or `quantunnel up` does, and a
//! running server sees the change to its file by itself.
//!
//! The pieces, from the inside out:
//!
//! - `Request` and `Response` are the protocol: one line of JSON each way
//!   per connection.
//! - `Manager` does the work: it lists, joins, leaves, connects, and
//!   disconnects networks. It has no socket, so a program can drive it
//!   directly and tests can give it tunnels that need no privileges.
//! - `ControlSocket` puts a `Manager` on a Unix socket, and `request` is the
//!   client side of it.
//! - `run` is the whole service, which is what `quantunnel daemon` calls.
//!
//! A network that was connected stays wanted until someone disconnects it.
//! A tunnel that ends by itself is started again, after a pause that grows
//! with each failure; `Manager::attention` and `Manager::tend` are how a
//! program that drives a manager itself keeps that going.
//!
//! Whoever may connect to the socket may choose which of this device's
//! networks carries its traffic, may join new ones, and may add devices to
//! this machine's servers and remove them. By default that is
//! the socket's owner only; `ControlSocket::bind` can open it to one group.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::config::{Config, Expiry, RoleConfig};
use crate::invite::{self, Invite, InviteOptions, JoinedFiles, validate_name};
use crate::net::cidr::IpCidr;
use crate::net::server_address::ServerAddress;
use crate::platform::linux::firewall::remove_kill_switch;
use crate::runtime::{self, StatusReport};

mod control;

pub use control::{ControlSocket, Options, group_id, is_member, request, run};

/// Where the daemon looks for networks unless told otherwise; also where
/// `quantunnel join` writes them.
pub const DEFAULT_DIRECTORY: &str = "/etc/quantunnel";

/// Where the daemon remembers which network to connect again when it
/// starts, unless told otherwise.
pub const DEFAULT_STATE: &str = "/var/lib/quantunnel/daemon.json";

/// Where the daemon listens unless told otherwise.
pub const DEFAULT_SOCKET: &str = "/run/quantunnel-daemon/control.sock";

/// How long a tunnel that fails at once, for want of a privilege or an
/// address, is waited for, so that `connect` can say why.
const STARTUP_WAIT: Duration = Duration::from_millis(300);

/// How long a tunnel may take to undo its routes and rules when asked to
/// stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the manager waits before starting again a tunnel that ended by
/// itself. Each further failure doubles the pause, up to [`LONGEST_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(1);

/// The longest pause between two attempts, and how long a tunnel must have
/// run for its next failure to count as the first.
const LONGEST_RETRY: Duration = Duration::from_secs(60);

/// How long a running tunnel may take to answer on its status socket.
const STATUS_TIMEOUT: Duration = Duration::from_secs(1);

/// The largest status report read from a tunnel.
const MAX_REPORT_LENGTH: u64 = 16 * 1024 * 1024;

/// What a client asks the daemon to do. On the wire it is one JSON object
/// with a `command` member, such as `{"command":"connect","network":"office"}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// List the networks this device has joined, with their states.
    Networks,
    /// Describe a connected network in full: the one named, or the first
    /// by name when none is.
    Status {
        /// The network's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// Connect to a network. Connecting to the one that is already
    /// connected succeeds; any other is refused until `Disconnect`.
    Connect {
        /// The network's name.
        network: String,
    },
    /// Disconnect the network named, or every connected network when
    /// none is. Succeeds when nothing is connected.
    Disconnect {
        /// The network's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// Join a network from the text of an invite.
    Join {
        /// The contents of an invite file. It holds a private key.
        invite: String,
    },
    /// Forget a network and delete its configuration and keys.
    Leave {
        /// The network's name.
        network: String,
    },
    /// List the servers this machine runs, with their devices.
    Servers,
    /// Add a device to one of this machine's servers. The answer carries
    /// the invite, which is the only copy of the device's private key.
    Invite {
        /// The server's name: its configuration file's name without
        /// `.toml`.
        server: String,
        /// A name for the device, unique on the server.
        device: String,
        /// Send all of the device's traffic through the server.
        #[serde(default)]
        full_tunnel: bool,
        /// Resolvers for the device to use through the tunnel; needs
        /// `full_tunnel`.
        #[serde(default)]
        dns: Vec<Ipv4Addr>,
        /// Turn the device's kill switch on; needs `full_tunnel`.
        #[serde(default)]
        kill_switch: bool,
        /// Serve the device for this many seconds from now and no longer;
        /// absent for a device that stays until it is removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u64>,
    },
    /// Remove a device from one of this machine's servers.
    Revoke {
        /// The server's name.
        server: String,
        /// The device's name on the server.
        device: String,
    },
}

impl fmt::Debug for Request {
    /// The request without the invite, which contains a private key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Networks => formatter.write_str("Networks"),
            Self::Status { network } => write!(formatter, "Status {{ network: {network:?} }}"),
            Self::Connect { network } => write!(formatter, "Connect {{ network: {network:?} }}"),
            Self::Disconnect { network } => {
                write!(formatter, "Disconnect {{ network: {network:?} }}")
            }
            Self::Join { .. } => formatter.write_str("Join { invite: <hidden> }"),
            Self::Leave { network } => write!(formatter, "Leave {{ network: {network:?} }}"),
            Self::Servers => formatter.write_str("Servers"),
            Self::Invite { server, device, .. } => write!(
                formatter,
                "Invite {{ server: {server:?}, device: {device:?} }}"
            ),
            Self::Revoke { server, device } => write!(
                formatter,
                "Revoke {{ server: {server:?}, device: {device:?} }}"
            ),
        }
    }
}

/// The daemon's answer. On the wire it is one JSON object with a `result`
/// member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    /// The answer to [`Request::Networks`], sorted by name.
    Networks {
        /// Every network found in the daemon's directory.
        networks: Vec<NetworkInfo>,
    },
    /// The answer to [`Request::Status`].
    Status {
        /// The network that is connected or connecting; `None` when idle.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<NetworkInfo>,
        /// What its tunnel reports; `None` until the tunnel is far enough
        /// along to answer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<Box<StatusReport>>,
    },
    /// The request was carried out.
    Done {
        /// The network it was about; `None` for a `Disconnect` when nothing
        /// was connected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// The answer to [`Request::Servers`], sorted by name.
    Servers {
        /// Every server found in the daemon's directory.
        servers: Vec<ServerInfo>,
    },
    /// The answer to [`Request::Invite`]: the device is on the server.
    Invited {
        /// The server it was added to.
        server: String,
        /// The device as the server now knows it.
        device: DeviceInfo,
        /// The text of the device's invite file. It holds a private key,
        /// and nothing else has a copy.
        invite: InviteText,
    },
    /// The request was refused or failed, and nothing else is implied.
    Error {
        /// Why, in words meant for the person who asked.
        message: String,
    },
    /// This user may not use the daemon at all. The request was not read.
    Forbidden {
        /// Who may, and how to become one of them.
        message: String,
    },
}

/// The text of an invite on its way to whoever asked for it. It holds a
/// private key: it is never printed by `Debug`, and is erased when dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InviteText(String);

impl InviteText {
    /// Wraps the text of an invite file.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The text, to write to a file or hand to `Invite::from_text`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InviteText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<hidden>")
    }
}

impl Drop for InviteText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One server this machine runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// The server's name: its configuration file's name without `.toml`.
    pub name: String,
    /// The server's address in its network, and the network's size.
    pub address: String,
    /// The same for IPv6, when the network has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    /// The UDP port it listens on.
    pub port: u16,
    /// Where devices are told to find it, if its configuration says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<ServerAddress>,
    /// Whether it passes its devices' traffic on to the internet.
    #[serde(default)]
    pub nat: bool,
    /// Whether the server answered on its status socket just now. A server
    /// whose configuration names no status socket reads as not running.
    #[serde(default)]
    pub running: bool,
    /// Its devices, in the order of its configuration.
    #[serde(default)]
    pub devices: Vec<DeviceInfo>,
}

/// One device of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// The device's name on the server.
    pub name: String,
    /// The addresses the device may send from, as its configuration lists
    /// them: usually its own IPv4 address, and its IPv6 one if it has one.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Whether the device has a session with the server now. `false` when
    /// the server is not running.
    #[serde(default)]
    pub connected: bool,
    /// Where the server last heard the device from, if it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    /// Seconds since the server last received anything from the device;
    /// absent if it has not since it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_since_received: Option<u64>,
    /// When the server stops serving the device; absent for a device that
    /// stays until it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Expiry>,
    /// Whether that moment had come when the daemon answered. Such a
    /// device is still listed, and is not served.
    #[serde(default)]
    pub expired: bool,
}

/// Where a network is between idle and carrying traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkState {
    /// Not running.
    Disconnected,
    /// Running, and no handshake with the server has completed yet.
    Connecting,
    /// Running, with a session that carries traffic.
    Connected,
    /// Running; the session was lost and is being replaced.
    Reconnecting,
    /// Not running, because the last attempt ended with an error.
    Failed,
    /// The configuration file cannot be used.
    Invalid,
}

impl NetworkState {
    /// The state as the word used on the wire.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Failed => "failed",
            Self::Invalid => "invalid",
        }
    }
}

/// One network this device has joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// The network's name: its configuration file's name without `.toml`.
    pub name: String,
    /// Where it is between idle and carrying traffic.
    pub state: NetworkState,
    /// This device's address in the network; absent when `Invalid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Where the network's server is; absent when `Invalid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<ServerAddress>,
    /// Whether all of the device's traffic goes through this network.
    #[serde(default)]
    pub full_tunnel: bool,
    /// Whether traffic is blocked while this network is not established.
    #[serde(default)]
    pub kill_switch: bool,
    /// Why it is `Failed` or `Invalid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Starts one tunnel: given its configuration and a signal to stop, returns
/// the task that runs it. The task ends with `Ok` only after a clean stop.
///
/// The tunnel must stop when the receiver completes, whether with a value
/// or because the sender was dropped.
pub type Launcher =
    Box<dyn FnMut(Config, oneshot::Receiver<()>) -> JoinHandle<Result<(), String>> + Send + Sync>;

/// Undoes what a tunnel that failed leaves behind on purpose, and says
/// whether there was anything.
///
/// A tunnel with a kill switch keeps it when it ends with an error, so that
/// the host does not fall back to the open network while the manager tries
/// again. Once the person disconnects, nothing should be blocked any more:
/// that is when the manager calls this.
pub type Release = Box<dyn FnMut() -> Result<bool, String> + Send + Sync>;

/// The tunnel that is running now.
struct Active {
    network: String,
    /// Taken when the tunnel has been asked to stop.
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), String>>,
    /// How the task ended, once [`Manager::attention`] has seen it end. The
    /// task must not be awaited again after that.
    ended: Option<Result<Result<(), String>, JoinError>>,
    status_socket: Option<PathBuf>,
    started: Instant,
    /// How many attempts in a row had failed before this one.
    failed_before: u32,
}

/// A network that should be connected and is waiting for its next attempt.
struct Retry {
    network: String,
    /// How many attempts in a row have failed.
    failed: u32,
    due: Instant,
    /// Why the last attempt ended.
    reason: String,
}

/// Why a tunnel could not be started.
enum StartError {
    /// The network is not one this device has joined, so trying again
    /// would not help.
    Gone(String),
    /// Anything else: it may work the next time.
    Failed(String),
}

impl StartError {
    fn into_message(self) -> String {
        match self {
            Self::Gone(message) | Self::Failed(message) => message,
        }
    }
}

/// What a file in the daemon's directory turned out to be.
enum Found {
    Client(Box<Config>),
    Server(Box<Config>),
    Invalid(String),
}

/// The networks of one device, and the one that is connected.
///
/// Every method that changes something is safe to abandon half way: a
/// tunnel that was started is always remembered, so [`Manager::shutdown`]
/// stops it.
pub struct Manager {
    directory: PathBuf,
    runtime_directory: PathBuf,
    launch: Launcher,
    active: Option<Active>,
    /// Why a network's last attempt ended, until it is tried again.
    failures: BTreeMap<String, String>,
    /// Where the network to connect again at the next start is recorded.
    state: Option<PathBuf>,
    /// The network whose tunnel ended by itself and is to be started again.
    retry: Option<Retry>,
    /// The first and the longest pause before starting a tunnel again.
    pauses: (Duration, Duration),
    release: Option<Release>,
}

/// What a manager keeps between runs.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Remembered {
    /// The network the person connected and has not disconnected since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connected: Option<String>,
}

impl fmt::Debug for Manager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Manager")
            .field("directory", &self.directory)
            .field(
                "active",
                &self.active.as_ref().map(|active| &active.network),
            )
            .finish_non_exhaustive()
    }
}

fn outcome(result: Result<Result<(), String>, JoinError>) -> String {
    match result {
        Ok(Ok(())) => "the tunnel stopped by itself".to_owned(),
        Ok(Err(error)) => error,
        Err(error) => format!("the tunnel's task ended abnormally: {error}"),
    }
}

/// The state a running tunnel's report implies.
fn running_state(report: Option<&StatusReport>) -> NetworkState {
    match report
        .and_then(|report| report.peers.first())
        .map(|peer| peer.state.as_str())
    {
        Some("established") => NetworkState::Connected,
        Some("reconnecting") => NetworkState::Reconnecting,
        _ => NetworkState::Connecting,
    }
}

/// Reads a tunnel's status socket without blocking the thread the tunnel
/// runs on.
async fn read_report(path: &Path) -> Option<StatusReport> {
    let reading = async {
        let stream = UnixStream::connect(path).await.ok()?;
        let mut text = String::new();

        stream
            .take(MAX_REPORT_LENGTH)
            .read_to_string(&mut text)
            .await
            .ok()?;

        StatusReport::from_json(&text).ok()
    };

    tokio::time::timeout(STATUS_TIMEOUT, reading)
        .await
        .ok()
        .flatten()
}

/// A server as its configuration and, if it is running, its report
/// describe it.
fn describe_server(
    name: &str,
    config: &Config,
    report: Option<&StatusReport>,
    now: SystemTime,
) -> ServerInfo {
    let RoleConfig::Server(server) = &config.role else {
        unreachable!("only servers are described as servers");
    };
    let devices = server
        .peers
        .iter()
        .map(|peer| {
            // A report names its peers as the configuration does.
            let seen = report.and_then(|report| {
                report
                    .peers
                    .iter()
                    .find(|reported| reported.name == peer.name)
            });

            DeviceInfo {
                name: peer.name.clone(),
                addresses: peer
                    .allowed_ips
                    .iter()
                    .map(|network| match network {
                        // One address is written as an address.
                        IpCidr::V4(network) if network.prefix_length() == 32 => {
                            network.network().to_string()
                        }
                        IpCidr::V6(network) if network.prefix_length() == 128 => {
                            network.network().to_string()
                        }
                        network => network.to_string(),
                    })
                    .collect(),
                connected: seen.is_some_and(|seen| seen.state == "established"),
                endpoint: seen.and_then(|seen| seen.endpoint),
                seconds_since_received: seen.and_then(|seen| seen.traffic.seconds_since_received),
                expires: peer.expires,
                expired: peer.expires.is_some_and(|expiry| expiry.has_passed(now)),
            }
        })
        .collect();

    ServerInfo {
        name: name.to_owned(),
        address: config.interface.address.to_string(),
        address6: config
            .interface
            .address6
            .map(|address6| address6.to_string()),
        port: config.interface.listen.port(),
        endpoint: server.endpoint.clone(),
        nat: server.nat,
        running: report.is_some(),
        devices,
    }
}

impl Manager {
    /// A manager of the networks in `directory` that starts tunnels with
    /// `launch`, and puts their status sockets in `runtime_directory`.
    pub fn new(directory: &Path, runtime_directory: &Path, launch: Launcher) -> Self {
        Self {
            directory: directory.to_owned(),
            runtime_directory: runtime_directory.to_owned(),
            launch,
            active: None,
            failures: BTreeMap::new(),
            state: None,
            retry: None,
            pauses: (FIRST_RETRY, LONGEST_RETRY),
            release: None,
        }
    }

    /// Gives the manager the means to undo what a failed tunnel leaves
    /// behind. It is called when a network that is not running stops being
    /// wanted: after a disconnect, after a connection the person asked for
    /// could not start, and when a network being reconnected is gone.
    ///
    /// [`Manager::linux`] removes the kill switch this way.
    #[must_use]
    pub fn with_release(mut self, release: Release) -> Self {
        self.release = Some(release);
        self
    }

    /// Opens the host again after a tunnel that failed. What goes wrong is
    /// logged: the request it follows has been carried out.
    fn release(&mut self) {
        let Some(release) = &mut self.release else {
            return;
        };

        match release() {
            Ok(true) => log::info!("removed what the failed tunnel had left in place"),
            Ok(false) => {}
            Err(error) => log::error!(
                "could not undo what the failed tunnel left in place: {error}; \
                 `quantunnel kill-switch off` removes a kill switch"
            ),
        }
    }

    /// Changes how long the manager waits before starting again a tunnel
    /// that ended by itself: `first` after the first failure, doubling with
    /// each one after it, and never more than `longest`. A tunnel that ran
    /// for `longest` before it ended starts from `first` again.
    ///
    /// The default is one second and one minute.
    #[must_use]
    pub fn with_retry_pauses(mut self, first: Duration, longest: Duration) -> Self {
        self.pauses = (first, longest.max(first));
        self
    }

    /// Makes the manager remember, in the file at `path`, the network that
    /// was connected, so that [`Manager::restore`] can connect it again
    /// after a restart.
    ///
    /// A network is remembered from the moment it is connected until the
    /// person disconnects it. Stopping the manager, or the tunnel failing,
    /// does not forget it: a connection that was asked for is kept until it
    /// is asked to end, across reboots too.
    #[must_use]
    pub fn remembering(mut self, path: &Path) -> Self {
        self.state = Some(path.to_owned());
        self
    }

    /// Connects the network that was connected when the manager last
    /// stopped, if there is one. Returns its name when a tunnel was started.
    ///
    /// Call it once, before serving requests. A network that has been left
    /// in the meantime is forgotten; one that cannot start is reported in
    /// the log, stays remembered, and is tried again like a tunnel that
    /// ended by itself.
    pub async fn restore(&mut self) -> Option<String> {
        let network = self.remembered()?;

        if !matches!(
            self.find(&network),
            Some(Found::Client(_) | Found::Invalid(_))
        ) {
            log::info!("{network} was connected before, and is no longer a network here");
            self.remember(None);

            return None;
        }

        match self.start(&network, 0).await {
            Ok(()) => {
                log::info!("{network} was connected before; connecting it again");

                Some(network)
            }
            Err(error) => {
                let reason = error.into_message();

                log::error!("{network} was connected before: {reason}");
                self.failures.remove(&network);
                self.schedule(network, 0, reason);

                None
            }
        }
    }

    fn remembered(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.state.as_ref()?).ok()?;
        let remembered: Remembered = serde_json::from_str(&text)
            .inspect_err(|error| log::warn!("ignoring what was remembered: {error}"))
            .ok()?;

        remembered
            .connected
            .filter(|network| validate_name("network", network).is_ok())
    }

    /// Records which network to connect again. Failing to is logged and
    /// costs only the reconnection, so it never fails a request.
    fn remember(&self, connected: Option<&str>) {
        let Some(path) = &self.state else {
            return;
        };
        let text = serde_json::to_string(&Remembered {
            connected: connected.map(str::to_owned),
        })
        .expect("the record always serialises");
        let mut temporary = path.as_os_str().to_owned();

        temporary.push(".tmp");

        let temporary = PathBuf::from(temporary);
        // Written whole and moved into place, so a crash leaves the old
        // record or the new one.
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&temporary, text))
            .and_then(|()| std::fs::rename(&temporary, path));

        if let Err(error) = written {
            log::warn!(
                "could not record the connection in {}: {error}; it will not be restored \
                 after a restart",
                path.display()
            );
        }
    }

    /// A manager that runs real Linux tunnels with
    /// `runtime::run_embedded`. Must be used inside a `tokio` runtime, by
    /// a process with `CAP_NET_ADMIN`.
    ///
    /// Each tunnel gets a thread and an event loop of its own, so traffic
    /// is never held up by a request to the daemon.
    pub fn linux(directory: &Path, runtime_directory: &Path) -> Self {
        Self::new(
            directory,
            runtime_directory,
            Box::new(|config, stop| {
                tokio::task::spawn_blocking(move || {
                    let stop = async {
                        // A dropped sender means the manager is gone, which
                        // is as good a reason to stop.
                        let _ = stop.await;
                    };

                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|error| format!("could not start an event loop: {error}"))?
                        .block_on(runtime::run_embedded(&config, stop))
                        .map_err(|error| error.to_string())
                })
            }),
        )
        .with_release(Box::new(|| {
            remove_kill_switch().map_err(|error| error.to_string())
        }))
    }

    /// The name of the network that is connected or connecting.
    pub fn active(&self) -> Option<&str> {
        self.active.as_ref().map(|active| active.network.as_str())
    }

    /// The name of the network whose tunnel ended by itself and is waiting
    /// to be started again.
    pub fn retrying(&self) -> Option<&str> {
        self.retry.as_ref().map(|retry| retry.network.as_str())
    }

    /// Completes when [`Manager::tend`] has something to do: the tunnel has
    /// ended by itself, or it is time to start one again. Until then it
    /// waits, for ever if nothing is connected.
    ///
    /// Dropping it loses nothing. [`ControlSocket::serve`] does this for
    /// the managers it serves; a program that drives a manager directly
    /// runs it beside its own work:
    ///
    /// ```no_run
    /// # async fn example(mut manager: quantunnel::daemon::Manager) {
    /// loop {
    ///     manager.attention().await;
    ///     manager.tend().await;
    /// }
    /// # }
    /// ```
    pub async fn attention(&mut self) {
        if let Some(active) = &mut self.active {
            if active.ended.is_none() {
                // Kept, because a task's result can be taken only once.
                active.ended = Some((&mut active.task).await);
            }
        } else if let Some(retry) = &self.retry {
            tokio::time::sleep_until(retry.due).await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    /// Notices a tunnel that ended by itself and starts one again when it
    /// is time. Cheap when there is nothing to do.
    pub async fn tend(&mut self) {
        self.reap().await;

        if self.active.is_some()
            || self
                .retry
                .as_ref()
                .is_none_or(|retry| Instant::now() < retry.due)
        {
            return;
        }

        let Some(retry) = self.retry.take() else {
            return;
        };

        match self.start(&retry.network, retry.failed).await {
            Ok(()) => log::info!("connecting {} again", retry.network),
            Err(StartError::Gone(reason)) => {
                log::warn!("no longer trying to connect {}: {reason}", retry.network);
                self.remember(None);
                self.release();
            }
            Err(StartError::Failed(reason)) => {
                log::warn!("could not connect {} again: {reason}", retry.network);
                self.schedule(retry.network, retry.failed, reason);
            }
        }
    }

    /// Plans the next attempt for `network`, whose last one ended with
    /// `reason` after `failed_before` failures in a row.
    fn schedule(&mut self, network: String, failed_before: u32, reason: String) {
        let (first, longest) = self.pauses;
        let pause = first
            .checked_mul(2_u32.saturating_pow(failed_before))
            .map_or(longest, |pause| pause.min(longest));

        log::info!("trying {network} again in {:.1} s", pause.as_secs_f64());

        // The plan says more than the last failure does.
        self.failures.remove(&network);
        self.retry = Some(Retry {
            network,
            failed: failed_before.saturating_add(1),
            due: Instant::now() + pause,
            reason,
        });
    }

    /// Carries out one request. Never fails: what went wrong is a
    /// [`Response::Error`].
    pub async fn handle(&mut self, request: Request) -> Response {
        let result = match request {
            Request::Networks => Ok(Response::Networks {
                networks: self.networks().await,
            }),
            Request::Status { .. } => Ok(self.status().await),
            Request::Connect { network } => self.connect(&network).await,
            Request::Disconnect { .. } => {
                // Forgotten first: whatever stopping the tunnel reports,
                // the person no longer wants it back.
                self.remember(None);

                let stopped = self.disconnect().await;
                let retry = self.retry.take();

                // A tunnel that stopped when asked has undone everything.
                // One that failed earlier, or did not stop, may have left
                // its kill switch, and the person wants to be off it.
                if retry.is_some() || stopped.is_err() {
                    self.release();
                }

                // A tunnel that was waiting to be started again is as
                // disconnected as one that was running.
                match (stopped, retry) {
                    (Ok(Response::Done { network: None }), Some(retry)) => Ok(Response::Done {
                        network: Some(retry.network),
                    }),
                    (stopped, _) => stopped,
                }
            }
            Request::Join { mut invite } => {
                let result = self.join(&invite);

                invite.zeroize();
                result
            }
            Request::Leave { network } => self.leave(&network).await,
            Request::Servers => Ok(Response::Servers {
                servers: self.servers().await,
            }),
            Request::Invite {
                server,
                device,
                full_tunnel,
                dns,
                kill_switch,
                expires_in,
            } => match expires_in {
                Some(0) => Err("a device cannot be added for no time at all".to_owned()),
                _ => self.invite(
                    &server,
                    &device,
                    &InviteOptions {
                        full_tunnel,
                        dns,
                        kill_switch,
                        expires: expires_in.map(|seconds| {
                            Expiry::after(SystemTime::now(), Duration::from_secs(seconds))
                        }),
                        ..InviteOptions::default()
                    },
                ),
            },
            Request::Revoke { server, device } => self.revoke(&server, &device),
        };

        result.unwrap_or_else(|message| Response::Error { message })
    }

    /// Stops the connected tunnel, if any, and waits until it has undone
    /// its changes to the host. Call it before the process exits.
    ///
    /// Unlike a [`Request::Disconnect`] this does not forget the network:
    /// [`Manager::restore`] connects it again.
    pub async fn shutdown(&mut self) {
        if let Err(error) = self.disconnect().await {
            log::error!("{error}");
        }

        self.retry = None;
    }

    /// Notices a tunnel that ended without being asked to, and plans to
    /// start it again: it was connected and nobody has disconnected it.
    async fn reap(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        let ended = match active.ended.take() {
            Some(ended) => ended,
            None if active.task.is_finished() => (&mut active.task).await,
            None => return,
        };
        let reason = outcome(ended);

        log::warn!("{} is no longer connected: {reason}", active.network);

        if let Some(active) = self.active.take() {
            // A tunnel that held for a while has earned a prompt attempt.
            let failed_before = if active.started.elapsed() >= self.pauses.1 {
                0
            } else {
                active.failed_before
            };

            self.schedule(active.network, failed_before, reason);
        }
    }

    fn find(&self, network: &str) -> Option<Found> {
        let path = JoinedFiles::new(&self.directory, network).config;

        if !path.exists() {
            return None;
        }

        Some(match Config::load(&path) {
            Ok(config) => match config.role {
                RoleConfig::Client(_) => Found::Client(Box::new(config)),
                RoleConfig::Server(_) => Found::Server(Box::new(config)),
            },
            Err(error) => Found::Invalid(error.to_string()),
        })
    }

    /// Describes `network`, whose tunnel is in `running` if it is the
    /// active one. `None` for a server's configuration.
    fn describe(
        &self,
        network: &str,
        found: &Found,
        running: Option<NetworkState>,
    ) -> Option<NetworkInfo> {
        let mut info = NetworkInfo {
            name: network.to_owned(),
            state: NetworkState::Disconnected,
            address: None,
            endpoint: None,
            full_tunnel: false,
            kill_switch: false,
            error: None,
        };

        match found {
            Found::Server(_) => return None,
            Found::Invalid(error) => {
                info.state = NetworkState::Invalid;
                info.error = Some(error.clone());
            }
            Found::Client(config) => {
                if let RoleConfig::Client(client) = &config.role {
                    info.endpoint = Some(client.server.endpoint.clone());
                    info.full_tunnel = client.full_tunnel;
                    info.kill_switch = client.kill_switch;
                }

                info.address = Some(config.interface.address.to_string());

                if let Some(state) = running {
                    info.state = state;
                } else if let Some(retry) =
                    self.retry.as_ref().filter(|retry| retry.network == network)
                {
                    info.state = NetworkState::Reconnecting;
                    info.error = Some(retry.reason.clone());
                } else if let Some(error) = self.failures.get(network) {
                    info.state = NetworkState::Failed;
                    info.error = Some(error.clone());
                }
            }
        }

        Some(info)
    }

    /// What the active tunnel reports, if there is one and it answers.
    async fn report(&self) -> Option<StatusReport> {
        read_report(self.active.as_ref()?.status_socket.as_deref()?).await
    }

    /// The names of the configuration files in the directory, sorted.
    fn names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.directory) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "toml")
            })
            .filter_map(|path| Some(path.file_stem()?.to_str()?.to_owned()))
            .filter(|name| validate_name("network", name).is_ok())
            .collect();

        names.sort();
        names
    }

    /// The configuration of the server called `server`, or why there is
    /// none to manage.
    fn server_config(&self, server: &str) -> Result<Config, String> {
        validate_name("server", server).map_err(|error| error.to_string())?;

        match self.find(server) {
            Some(Found::Server(config)) => Ok(*config),
            Some(Found::Client(_)) => Err(format!(
                "{server} is a network this device joined, not a server this machine runs"
            )),
            Some(Found::Invalid(error)) => Err(error),
            None => Err(format!("this machine runs no server called {server:?}")),
        }
    }

    async fn servers(&self) -> Vec<ServerInfo> {
        let mut servers = Vec::new();

        for name in self.names() {
            let Some(Found::Server(config)) = self.find(&name) else {
                continue;
            };
            let report = match &config.interface.status_socket {
                Some(socket) => read_report(socket).await,
                None => None,
            };

            servers.push(describe_server(
                &name,
                &config,
                report.as_ref(),
                SystemTime::now(),
            ));
        }

        servers
    }

    fn invite(
        &self,
        server: &str,
        device: &str,
        options: &InviteOptions,
    ) -> Result<Response, String> {
        self.server_config(server)?;

        let path = JoinedFiles::new(&self.directory, server).config;
        let invite = invite::create(&path, device, options).map_err(|error| error.to_string())?;
        // Read back, so that the answer is what the server will be told.
        let config = self.server_config(server)?;
        let device = describe_server(server, &config, None, SystemTime::now())
            .devices
            .into_iter()
            .find(|known| known.name == device)
            .ok_or_else(|| format!("{device} was added to {server} and is not in its file"))?;

        log::info!("added {} to {server}", device.name);

        Ok(Response::Invited {
            server: server.to_owned(),
            device,
            invite: InviteText::new(invite.to_text().as_str()),
        })
    }

    fn revoke(&self, server: &str, device: &str) -> Result<Response, String> {
        self.server_config(server)?;
        validate_name("device name", device).map_err(|error| error.to_string())?;

        let path = JoinedFiles::new(&self.directory, server).config;

        invite::revoke(&path, device).map_err(|error| error.to_string())?;
        log::info!("removed {device} from {server}");

        Ok(Response::Done {
            network: Some(server.to_owned()),
        })
    }

    async fn networks(&mut self) -> Vec<NetworkInfo> {
        self.reap().await;

        let running = match &self.active {
            Some(active) => Some((
                active.network.clone(),
                running_state(self.report().await.as_ref()),
            )),
            None => None,
        };

        self.names()
            .iter()
            .filter_map(|name| {
                let state = running
                    .as_ref()
                    .filter(|(active, _)| active == name)
                    .map(|(_, state)| *state);

                self.describe(name, &self.find(name)?, state)
            })
            .collect()
    }

    async fn status(&mut self) -> Response {
        self.reap().await;

        let Some(network) = self.active().map(str::to_owned) else {
            // Between two attempts there is no tunnel to report, and the
            // network is still the one this device is on.
            let network = self.retrying().and_then(|network| {
                self.find(network)
                    .and_then(|found| self.describe(network, &found, None))
            });

            return Response::Status {
                network,
                report: None,
            };
        };
        let report = self.report().await;
        let state = running_state(report.as_ref());
        let network = self
            .find(&network)
            .and_then(|found| self.describe(&network, &found, Some(state)));

        Response::Status {
            network,
            report: report.map(Box::new),
        }
    }

    async fn connect(&mut self, network: &str) -> Result<Response, String> {
        validate_name("network", network).map_err(|error| error.to_string())?;
        self.reap().await;

        if let Some(active) = self.active() {
            if active == network {
                return Ok(Response::Done {
                    network: Some(network.to_owned()),
                });
            }

            return Err(format!(
                "{active} is connected; disconnect it before connecting {network}"
            ));
        }

        // Asking for the network that is waiting for its next attempt is
        // asking for that attempt now.
        let failed_before = match &self.retry {
            Some(retry) if retry.network == network => retry.failed,
            Some(retry) => {
                return Err(format!(
                    "{} is being reconnected; disconnect it before connecting {network}",
                    retry.network
                ));
            }
            None => 0,
        };

        match self.start(network, failed_before).await {
            Ok(()) => {
                self.retry = None;
                log::info!("connecting {network}");
                self.remember(Some(network));

                Ok(Response::Done {
                    network: Some(network.to_owned()),
                })
            }
            Err(error) => {
                let reason = error.into_message();

                if let Some(retry) = &mut self.retry {
                    // Still wanted, so it is still tried; `start` has
                    // recorded a failure that would hide that.
                    self.failures.remove(network);
                    retry.reason.clone_from(&reason);
                } else {
                    // Not connected, so nothing may stay blocked.
                    self.release();
                }

                Err(reason)
            }
        }
    }

    /// Starts the tunnel of `network`, which must not be running, and waits
    /// just long enough to catch one that fails at once.
    async fn start(&mut self, network: &str, failed_before: u32) -> Result<(), StartError> {
        let mut config = match self.find(network) {
            Some(Found::Client(config)) => *config,
            Some(Found::Invalid(error)) => return Err(StartError::Failed(error)),
            Some(Found::Server(_)) | None => {
                return Err(StartError::Gone(format!(
                    "this device has not joined a network called {network:?}"
                )));
            }
        };

        // Found now, and not a moment later inside a task: a key file that
        // is missing or has the wrong mode is the commonest mistake.
        runtime::load_keys(&config).map_err(|error| StartError::Failed(error.to_string()))?;

        // The tunnel's status socket is how its state is known.
        let _ = std::fs::create_dir_all(&self.runtime_directory);
        let status_socket = config
            .interface
            .status_socket
            .get_or_insert_with(|| self.runtime_directory.join(format!("{network}.status")))
            .clone();
        let (stop, stopped) = oneshot::channel();
        let task = (self.launch)(config, stopped);

        self.failures.remove(network);

        // Remembered before anything is awaited, so that a tunnel is never
        // running without the manager knowing.
        let active = self.active.insert(Active {
            network: network.to_owned(),
            stop: Some(stop),
            task,
            ended: None,
            status_socket: Some(status_socket),
            started: Instant::now(),
            failed_before,
        });

        if let Ok(ended) = tokio::time::timeout(STARTUP_WAIT, &mut active.task).await {
            let reason = outcome(ended);

            self.active = None;
            self.failures.insert(network.to_owned(), reason.clone());

            return Err(StartError::Failed(format!(
                "could not connect {network}: {reason}"
            )));
        }

        Ok(())
    }

    async fn disconnect(&mut self) -> Result<Response, String> {
        self.reap().await;

        let Some(active) = &mut self.active else {
            return Ok(Response::Done { network: None });
        };

        if let Some(stop) = active.stop.take() {
            let _ = stop.send(());
        }

        // Awaited in place: if this future is dropped while waiting, the
        // tunnel is still the active one and is waited for again.
        let ended = tokio::time::timeout(STOP_TIMEOUT, &mut active.task).await;
        let Some(active) = self.active.take() else {
            return Ok(Response::Done { network: None });
        };
        let network = active.network;

        match ended {
            Ok(Ok(Ok(()))) => {
                log::info!("disconnected {network}");

                Ok(Response::Done {
                    network: Some(network),
                })
            }
            Ok(other) => Err(format!(
                "{network} is disconnected, but stopping it reported: {}",
                outcome(other)
            )),
            Err(_) => {
                active.task.abort();

                Err(format!(
                    "{network} did not stop within {} s and was abandoned; if it had a kill \
                     switch, `quantunnel kill-switch off` removes it",
                    STOP_TIMEOUT.as_secs()
                ))
            }
        }
    }

    fn join(&self, text: &str) -> Result<Response, String> {
        let invite = Invite::from_text(text).map_err(|error| error.to_string())?;

        invite::accept(&invite, &self.directory).map_err(|error| error.to_string())?;
        log::info!("joined {} as {}", invite.network, invite.name);

        Ok(Response::Done {
            network: Some(invite.network.clone()),
        })
    }

    async fn leave(&mut self, network: &str) -> Result<Response, String> {
        self.reap().await;

        if self.active() == Some(network) {
            return Err(format!(
                "{network} is connected; disconnect it before leaving it"
            ));
        }

        if self.retrying() == Some(network) {
            return Err(format!(
                "{network} is being reconnected; disconnect it before leaving it"
            ));
        }

        invite::leave(&self.directory, network).map_err(|error| error.to_string())?;
        self.failures.remove(network);

        if self.remembered().as_deref() == Some(network) {
            self.remember(None);
        }

        log::info!("left {network}");

        Ok(Response::Done {
            network: Some(network.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests;
