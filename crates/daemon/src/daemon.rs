//! A long-running service that connects this device to its networks on
//! request, so that the program a person uses needs no privileges.
//!
//! Starting a tunnel takes `CAP_NET_ADMIN`: it creates an interface, changes
//! routes, and installs firewall rules. A desktop application should have
//! none of that. The daemon is the small privileged half: it owns the
//! networks this device has joined, keeps connected the ones it is asked
//! to, and does what it is asked on a Unix socket.
//!
//! Several networks may be connected at once, each with a tunnel and an
//! interface of its own, as long as they can be told apart:
//!
//! - A network that takes all of the device's traffic is connected alone.
//!   Nothing would be left for another, and its kill switch would block
//!   the other's server.
//! - Two networks whose addresses inside the tunnel overlap are not
//!   connected together: a packet for such an address could belong to
//!   either. A network's addresses are the network of the device's own
//!   address, IPv4 and IPv6, and those its server may send from.
//!
//! What does not fit is refused with the name of the network in the way;
//! nothing is disconnected to make room.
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
//! with each failure, while the other networks stay connected;
//! `Manager::attention` and `Manager::tend` are how a program that drives
//! a manager itself keeps that going.
//!
//! Whoever may connect to the socket may choose which of this device's
//! networks carry its traffic, may join new ones, and may add devices to
//! this machine's servers and remove them. By default that is
//! the socket's owner only; `ControlSocket::bind` can open it to one group.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::config::{ClientConfig, Config, Expiry, RoleConfig};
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

/// Where the daemon remembers which networks to connect again when it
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
    /// Describe one network in full, with what its tunnel reports.
    ///
    /// With a name it is that network, connected or not. With none it is
    /// the first connected network by name, or else the first that is
    /// being reconnected: the only one, when one network is connected.
    Status {
        /// The network's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// Connect to a network, beside those that are connected already.
    /// Connecting to one that is already connected succeeds, and one that
    /// is waiting to be tried again is tried now.
    ///
    /// It is refused while a network is connected, or being reconnected,
    /// that cannot run beside it: one of the two takes all of the device's
    /// traffic, or both use some of the same addresses inside the tunnel.
    /// The answer names the network to `Disconnect` first.
    Connect {
        /// The network's name.
        network: String,
    },
    /// Disconnect the network named and leave the others connected, or
    /// disconnect every network when none is named. A network that is
    /// being reconnected is no longer tried. Succeeds when there is
    /// nothing to disconnect.
    Disconnect {
        /// The network's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// Join a network from the text of an invite.
    Join {
        /// The contents of an invite file. It holds a private key.
        invite: InviteText,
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
        /// The network that was asked about. `None` when it was named and
        /// is not one this device has joined, or when none was named and
        /// nothing is connected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<NetworkInfo>,
        /// What its tunnel reports; `None` while the network has no
        /// tunnel, and until the tunnel is far enough along to answer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<Box<StatusReport>>,
    },
    /// The request was carried out.
    Done {
        /// The network it was about. `None` for a `Disconnect` that found
        /// nothing to disconnect, and for one that named no network and
        /// disconnected several.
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

/// The text of an invite sent to or received from the daemon. It holds a
/// private key: it is never printed by `Debug`, and is erased when dropped.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InviteText(String);

impl InviteText {
    /// Wraps the text of an invite file.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Borrow the underlying buffer for editing in a text widget.
    pub fn as_mut_string(&mut self) -> &mut String {
        &mut self.0
    }

    /// The text, to write to a file or hand to `Invite::from_text`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<zeroize::Zeroizing<String>> for InviteText {
    fn from(mut text: zeroize::Zeroizing<String>) -> Self {
        Self(std::mem::take(&mut *text))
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

/// One tunnel that is running now.
struct Active {
    /// The interface it was told to create: no two running tunnels share
    /// one.
    interface: String,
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

/// The networks of one device, and the tunnels of those that are
/// connected.
///
/// Any number of networks may be connected at once, except that one which
/// takes all of the device's traffic is connected alone, and that two
/// which use some of the same addresses inside the tunnel are not
/// connected together. Each tunnel gets an interface of its own: when the
/// name in a network's configuration is taken by a running tunnel, the
/// first free one of `qtun0`, `qtun1`, and so on is used instead.
///
/// Every method that changes something is safe to abandon half way: a
/// tunnel that was started is always remembered, so [`Manager::shutdown`]
/// stops it.
pub struct Manager {
    directory: PathBuf,
    runtime_directory: PathBuf,
    launch: Launcher,
    /// The tunnels that are running, by the name of their network.
    active: BTreeMap<String, Active>,
    /// Why a network's last attempt ended, until it is tried again.
    failures: BTreeMap<String, String>,
    /// Where the networks to connect again at the next start are recorded.
    state: Option<PathBuf>,
    /// What that record holds: every network the person connected and has
    /// not disconnected since. Stopping the manager leaves it as it is.
    wanted: BTreeSet<String>,
    /// The networks whose tunnels ended by themselves and are to be started
    /// again, by name.
    retries: BTreeMap<String, Retry>,
    /// The first and the longest pause before starting a tunnel again.
    pauses: (Duration, Duration),
    release: Option<Release>,
}

/// What a manager keeps between runs, as it is written.
#[derive(Serialize)]
struct Remembered<'a> {
    /// The networks the person connected and has not disconnected since.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    connected: &'a BTreeSet<String>,
}

/// What a manager kept between runs, as it is read.
#[derive(Default, Deserialize)]
struct Recalled {
    #[serde(default)]
    connected: Option<Connected>,
}

/// The two ways the connected networks have been written.
#[derive(Deserialize)]
#[serde(untagged)]
enum Connected {
    /// By a daemon that connected one network at a time.
    One(String),
    Several(Vec<String>),
}

impl fmt::Debug for Manager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Manager")
            .field("directory", &self.directory)
            .field("active", &self.active.keys())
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

/// Reads the networks recorded in the file at `path`: none if there is no
/// usable record.
fn recall(path: &Path) -> BTreeSet<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let connected = serde_json::from_str::<Recalled>(&text)
        .inspect_err(|error| log::warn!("ignoring what was remembered: {error}"))
        .unwrap_or_default()
        .connected;
    let names = match connected {
        Some(Connected::One(network)) => vec![network],
        Some(Connected::Several(networks)) => networks,
        None => Vec::new(),
    };

    names
        .into_iter()
        .filter(|network| validate_name("network", network).is_ok())
        .collect()
}

/// The networks inside the tunnel that `config` reaches: its own, and
/// those its server may send from.
fn inner_networks(config: &Config, client: &ClientConfig) -> Vec<IpCidr> {
    let mut networks = vec![IpCidr::V4(config.interface.address.network())];

    if let Some(address6) = &config.interface.address6 {
        networks.push(IpCidr::V6(address6.network()));
    }

    networks.extend(client.server.allowed_ips.iter().copied());
    networks
}

/// The name of an interface none of `used` has: `qtun0`, or the first
/// after it that is free.
fn free_interface(unavailable: &BTreeSet<String>) -> String {
    (0_u32..)
        .map(|number| format!("qtun{number}"))
        .find(|name| !unavailable.contains(name))
        .expect("there are more names than tunnels")
}

fn host_interfaces() -> BTreeSet<String> {
    std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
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
            active: BTreeMap::new(),
            failures: BTreeMap::new(),
            state: None,
            wanted: BTreeSet::new(),
            retries: BTreeMap::new(),
            pauses: (FIRST_RETRY, LONGEST_RETRY),
            release: None,
        }
    }

    /// Gives the manager the means to undo what a failed tunnel leaves
    /// behind. It is called when a network that is not running stops being
    /// wanted: after a disconnect, after a connection the person asked for
    /// could not start, and when a network being reconnected is gone.
    ///
    /// It is never called while another network is still connected or
    /// being reconnected. What is left behind is a kill switch, which
    /// belongs to a network that takes all traffic, and such a network is
    /// always connected alone: with another one still wanted there is
    /// nothing of this kind to undo, and nothing of that one's may be
    /// touched.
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

    /// [`Manager::release`], unless a network is still connected or being
    /// reconnected.
    fn release_when_idle(&mut self) {
        if self.active.is_empty() && self.retries.is_empty() {
            self.release();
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

    /// Makes the manager remember, in the file at `path`, the networks
    /// that were connected, so that [`Manager::restore`] can connect them
    /// again after a restart. What the file holds already is read now.
    ///
    /// A network is remembered from the moment it is connected until the
    /// person disconnects it. Stopping the manager, or the tunnel failing,
    /// does not forget it: a connection that was asked for is kept until it
    /// is asked to end, across reboots too.
    #[must_use]
    pub fn remembering(mut self, path: &Path) -> Self {
        self.wanted = recall(path);
        self.state = Some(path.to_owned());
        self
    }

    /// Connects the networks that were connected when the manager last
    /// stopped. Returns the names of those a tunnel was started for,
    /// sorted.
    ///
    /// Call it once, before serving requests. A network that has been left
    /// in the meantime is forgotten, and so is one that can no longer be
    /// connected together with those before it; one that cannot start is
    /// reported in the log, stays remembered, and is tried again like a
    /// tunnel that ended by itself.
    pub async fn restore(&mut self) -> Vec<String> {
        let mut started = Vec::new();

        for network in self.wanted.clone() {
            if self.in_use(&network) {
                continue;
            }

            if !matches!(
                self.find(&network),
                Some(Found::Client(_) | Found::Invalid(_))
            ) {
                log::info!("{network} was connected before, and is no longer a network here");
                self.forget(&network);
                self.release_when_idle();

                continue;
            }

            // Their files may have changed since they were connected
            // together.
            if let Err(reason) = self.fits(&network) {
                log::error!("{network} was connected before: {reason}");
                self.forget(&network);

                continue;
            }

            match self.start(&network, 0).await {
                Ok(()) => {
                    log::info!("{network} was connected before; connecting it again");
                    started.push(network);
                }
                Err(error) => {
                    let reason = error.into_message();

                    log::error!("{network} was connected before: {reason}");
                    self.schedule(network, 0, reason);
                }
            }
        }

        started
    }

    /// Stops remembering `network`, if it was remembered.
    fn forget(&mut self, network: &str) {
        if self.wanted.remove(network) {
            self.record();
        }
    }

    /// Records which networks to connect again. Failing to is logged and
    /// costs only the reconnection, so it never fails a request.
    fn record(&self) {
        let Some(path) = &self.state else {
            return;
        };
        let text = serde_json::to_string(&Remembered {
            connected: &self.wanted,
        })
        .expect("the record always serialises");
        let directory = crate::persistence::directory_of(path);
        let written = std::fs::create_dir_all(directory)
            .and_then(|()| crate::persistence::replace(path, &text, 0o600))
            .and_then(|()| crate::persistence::sync_directory(directory));

        if let Err(error) = written {
            log::warn!(
                "could not record the connections in {}: {error}; restoring them \
                 after a restart may fail",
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

    /// The names of the networks that are connected or connecting, sorted.
    pub fn active(&self) -> Vec<&str> {
        self.active.keys().map(String::as_str).collect()
    }

    /// The names of the networks whose tunnels ended by themselves and are
    /// waiting to be started again, sorted.
    pub fn retrying(&self) -> Vec<&str> {
        self.retries.keys().map(String::as_str).collect()
    }

    /// Whether `network` is connected, connecting, or waiting to be
    /// started again.
    fn in_use(&self, network: &str) -> bool {
        self.active.contains_key(network) || self.retries.contains_key(network)
    }

    /// Completes when [`Manager::tend`] has something to do: a tunnel has
    /// ended by itself, or it is time to start one again. Until then it
    /// waits, for ever if nothing is connected.
    ///
    /// Dropping it loses nothing. [`ControlSocket::serve`] does this for
    /// the managers it serves; a program that drives a manager directly
    /// runs it beside its own work:
    ///
    /// ```no_run
    /// # async fn example(mut manager: quantunnel_daemon::daemon::Manager) {
    /// loop {
    ///     manager.attention().await;
    ///     manager.tend().await;
    /// }
    /// # }
    /// ```
    pub async fn attention(&mut self) {
        let due = self.retries.values().map(|retry| retry.due).min();
        let active = &mut self.active;
        let ended = std::future::poll_fn(|context| {
            let mut any = false;

            for tunnel in active.values_mut() {
                if tunnel.ended.is_none()
                    && let Poll::Ready(ended) = Pin::new(&mut tunnel.task).poll(context)
                {
                    // Kept at once, because a task's result can be taken
                    // only once: nothing is lost if this future is dropped.
                    tunnel.ended = Some(ended);
                }

                any |= tunnel.ended.is_some();
            }

            if any { Poll::Ready(()) } else { Poll::Pending }
        });
        let time = async {
            match due {
                Some(due) => tokio::time::sleep_until(due).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            () = ended => {}
            () = time => {}
        }
    }

    /// Notices every tunnel that ended by itself and starts again each one
    /// whose time has come. Cheap when there is nothing to do.
    pub async fn tend(&mut self) {
        self.reap().await;

        let now = Instant::now();
        let due: Vec<String> = self
            .retries
            .iter()
            .filter(|(_, retry)| retry.due <= now)
            .map(|(network, _)| network.clone())
            .collect();

        for network in due {
            let Some(retry) = self.retries.remove(&network) else {
                continue;
            };

            match self.start(&network, retry.failed).await {
                Ok(()) => log::info!("connecting {network} again"),
                Err(StartError::Gone(reason)) => {
                    log::warn!("no longer trying to connect {network}: {reason}");
                    self.forget(&network);
                    self.release_when_idle();
                }
                Err(StartError::Failed(reason)) => {
                    log::warn!("could not connect {network} again: {reason}");
                    self.schedule(network, retry.failed, reason);
                }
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
        self.retries.insert(
            network,
            Retry {
                failed: failed_before.saturating_add(1),
                due: Instant::now() + pause,
                reason,
            },
        );
    }

    /// Carries out one request. Never fails: what went wrong is a
    /// [`Response::Error`].
    pub async fn handle(&mut self, request: Request) -> Response {
        let result = match request {
            Request::Networks => Ok(Response::Networks {
                networks: self.networks().await,
            }),
            Request::Status { network } => self.status(network.as_deref()).await,
            Request::Connect { network } => self.connect(&network).await,
            Request::Disconnect { network } => self.disconnect(network.as_deref()).await,
            Request::Join { invite } => self.join(invite.as_str()),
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

    /// Stops every connected tunnel and waits until each has undone its
    /// changes to the host. Call it before the process exits.
    ///
    /// Unlike a [`Request::Disconnect`] this does not forget the networks:
    /// [`Manager::restore`] connects them again.
    pub async fn shutdown(&mut self) {
        self.reap().await;

        for network in self.names_of_active() {
            if let Err(error) = self.stop(&network).await {
                log::error!("{error}");
            }
        }

        self.retries.clear();
    }

    fn names_of_active(&self) -> Vec<String> {
        self.active.keys().cloned().collect()
    }

    /// Notices the tunnels that ended without being asked to, and plans to
    /// start each again: it was connected and nobody has disconnected it.
    async fn reap(&mut self) {
        for network in self.names_of_active() {
            let Some(active) = self.active.get_mut(&network) else {
                continue;
            };
            let ended = match active.ended.take() {
                Some(ended) => ended,
                None if active.task.is_finished() => (&mut active.task).await,
                None => continue,
            };
            let reason = outcome(ended);

            log::warn!("{network} is no longer connected: {reason}");

            if let Some(active) = self.active.remove(&network) {
                // A tunnel that held for a while has earned a prompt
                // attempt.
                let failed_before = if active.started.elapsed() >= self.pauses.1 {
                    0
                } else {
                    active.failed_before
                };

                self.schedule(network, failed_before, reason);
            }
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

    /// Describes `network`, whose tunnel is in `running` if it has one.
    /// `None` for a server's configuration.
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
                } else if let Some(retry) = self.retries.get(network) {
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

    /// What the tunnel of `network` reports, if it has one and it answers.
    async fn report(&self, network: &str) -> Option<StatusReport> {
        read_report(self.active.get(network)?.status_socket.as_deref()?).await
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
        // Respond from the committed invite. Another writer can revoke or
        // replace the device as soon as create releases its directory lock.
        let mut addresses = vec![invite.address.address().to_string()];
        if let Some(address) = invite.address6 {
            addresses.push(address.address().to_string());
        }
        let device = DeviceInfo {
            name: invite.name.clone(),
            addresses,
            connected: false,
            endpoint: None,
            seconds_since_received: None,
            expires: options.expires,
            expired: options
                .expires
                .is_some_and(|expiry| expiry.has_passed(SystemTime::now())),
        };

        log::info!("added {} to {server}", device.name);

        Ok(Response::Invited {
            server: server.to_owned(),
            device,
            invite: invite.to_text().into(),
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

        // Each running tunnel is asked for its own state.
        let mut running = BTreeMap::new();

        for network in self.names_of_active() {
            let state = running_state(self.report(&network).await.as_ref());

            running.insert(network, state);
        }

        self.names()
            .iter()
            .filter_map(|name| self.describe(name, &self.find(name)?, running.get(name).copied()))
            .collect()
    }

    async fn status(&mut self, network: Option<&str>) -> Result<Response, String> {
        if let Some(network) = network {
            validate_name("network", network).map_err(|error| error.to_string())?;
        }

        self.reap().await;

        // With no name, a network that is running comes before one that is
        // between two attempts: only the first has a tunnel to report.
        let chosen = network.map(str::to_owned).or_else(|| {
            self.active
                .keys()
                .chain(self.retries.keys())
                .next()
                .cloned()
        });
        let Some(network) = chosen else {
            return Ok(Response::Status {
                network: None,
                report: None,
            });
        };
        let (state, report) = if self.active.contains_key(&network) {
            let report = self.report(&network).await;

            (Some(running_state(report.as_ref())), report)
        } else {
            // Not running: there is no tunnel to ask, and the network is
            // described as it is listed.
            (None, None)
        };
        let network = self
            .find(&network)
            .and_then(|found| self.describe(&network, &found, state));

        Ok(Response::Status {
            network,
            report: report.map(Box::new),
        })
    }

    /// Says why `network` cannot be connected beside the networks that are
    /// connected or being reconnected, if it cannot.
    ///
    /// A network that takes all of the device's traffic leaves nothing for
    /// another, and two networks that use the same addresses would each
    /// claim the other's packets.
    fn fits(&self, network: &str) -> Result<(), String> {
        // What is wrong with a network that cannot be read is said when it
        // is started.
        let Some(Found::Client(config)) = self.find(network) else {
            return Ok(());
        };
        let RoleConfig::Client(client) = &config.role else {
            return Ok(());
        };
        let mine = inner_networks(&config, client);
        let mut others: BTreeMap<&str, &str> = BTreeMap::new();

        others.extend(self.active.keys().map(|name| (name.as_str(), "connected")));
        others.extend(
            self.retries
                .keys()
                .map(|name| (name.as_str(), "being reconnected")),
        );
        others.remove(network);

        for (other, state) in others {
            let Some(Found::Client(theirs)) = self.find(other) else {
                continue;
            };
            let RoleConfig::Client(their_client) = &theirs.role else {
                continue;
            };

            if their_client.full_tunnel {
                return Err(format!(
                    "{other} is {state} and takes all of this device's traffic; disconnect it \
                     before connecting {network}"
                ));
            }

            if client.full_tunnel {
                return Err(format!(
                    "{network} takes all of this device's traffic and {other} is {state}; \
                     disconnect it before connecting {network}"
                ));
            }

            let theirs = inner_networks(&theirs, their_client);
            let shared = mine
                .iter()
                .flat_map(|one| theirs.iter().map(move |other| (one, other)))
                .find(|(one, other)| one.overlaps(other));

            if let Some((one, theirs)) = shared {
                // Of two networks that overlap, the smaller lies wholly
                // inside the other: it is what both use.
                let both = if one.prefix_length() >= theirs.prefix_length() {
                    one
                } else {
                    theirs
                };

                return Err(format!(
                    "{other} is {state} and uses {both} too; disconnect it before connecting \
                     {network}"
                ));
            }
        }

        Ok(())
    }

    async fn connect(&mut self, network: &str) -> Result<Response, String> {
        validate_name("network", network).map_err(|error| error.to_string())?;
        self.reap().await;

        if self.active.contains_key(network) {
            return Ok(Response::Done {
                network: Some(network.to_owned()),
            });
        }

        self.fits(network)?;

        // Asking for a network that is waiting for its next attempt is
        // asking for that attempt now.
        let failed_before = self.retries.get(network).map_or(0, |retry| retry.failed);

        match self.start(network, failed_before).await {
            Ok(()) => {
                self.retries.remove(network);
                log::info!("connecting {network}");
                self.wanted.insert(network.to_owned());
                self.record();

                Ok(Response::Done {
                    network: Some(network.to_owned()),
                })
            }
            Err(error) => {
                let reason = error.into_message();

                if let Some(retry) = self.retries.get_mut(network) {
                    // Still wanted, so it is still tried; `start` has
                    // recorded a failure that would hide that.
                    self.failures.remove(network);
                    retry.reason.clone_from(&reason);
                } else {
                    // Not connected, so nothing of its may stay blocked.
                    self.release_when_idle();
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

        // Every network that was joined names the same interface, and two
        // tunnels cannot share one: the later one gets the first free name.
        let mut unavailable: BTreeSet<String> = self
            .active
            .values()
            .map(|active| active.interface.clone())
            .collect();
        unavailable.extend(host_interfaces());

        if unavailable.contains(&config.interface.name) {
            config.interface.name = free_interface(&unavailable);
        }

        let interface = config.interface.name.clone();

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
        let active = self.active.entry(network.to_owned()).or_insert(Active {
            interface,
            stop: Some(stop),
            task,
            ended: None,
            status_socket: Some(status_socket),
            started: Instant::now(),
            failed_before,
        });

        if let Ok(ended) = tokio::time::timeout(STARTUP_WAIT, &mut active.task).await {
            let reason = outcome(ended);

            self.active.remove(network);
            self.failures.insert(network.to_owned(), reason.clone());

            return Err(StartError::Failed(format!(
                "could not connect {network}: {reason}"
            )));
        }

        Ok(())
    }

    /// Disconnects `network`, or every network when none is named.
    async fn disconnect(&mut self, network: Option<&str>) -> Result<Response, String> {
        if let Some(network) = network {
            validate_name("network", network).map_err(|error| error.to_string())?;
        }

        // Forgotten first: whatever stopping a tunnel reports, the person
        // no longer wants it back.
        match network {
            Some(network) => {
                self.wanted.remove(network);
            }
            None => self.wanted.clear(),
        }

        self.record();
        self.reap().await;

        // A tunnel that is waiting to be started again is as disconnected
        // as one that was running.
        let networks: Vec<String> = self
            .active
            .keys()
            .chain(self.retries.keys())
            .filter(|name| network.is_none_or(|network| network == name.as_str()))
            .cloned()
            .collect();
        let mut left_behind = false;
        let mut failure = None;

        for network in &networks {
            let stopped = self.stop(network).await;

            // A tunnel that stopped when asked has undone everything. One
            // that failed earlier, or did not stop, may have left its kill
            // switch.
            left_behind |= self.retries.remove(network).is_some() || stopped.is_err();

            if let Err(error) = stopped {
                failure.get_or_insert(error);
            }
        }

        // The person wants to be off what was left, and it can only be
        // this network's when no other is still wanted.
        if left_behind {
            self.release_when_idle();
        }

        if let Some(error) = failure {
            return Err(error);
        }

        Ok(Response::Done {
            network: match networks.as_slice() {
                [network] => Some(network.clone()),
                _ => None,
            },
        })
    }

    /// Stops the tunnel of `network`, if it has one, and waits until it
    /// has undone its changes to the host.
    async fn stop(&mut self, network: &str) -> Result<(), String> {
        let Some(active) = self.active.get_mut(network) else {
            return Ok(());
        };

        if let Some(stop) = active.stop.take() {
            let _ = stop.send(());
        }

        // Awaited in place: if this future is dropped while waiting, the
        // tunnel is still an active one and is waited for again.
        let ended = match active.ended.take() {
            Some(ended) => Ok(ended),
            None => tokio::time::timeout(STOP_TIMEOUT, &mut active.task).await,
        };
        let Some(active) = self.active.remove(network) else {
            return Ok(());
        };

        match ended {
            Ok(Ok(Ok(()))) => {
                log::info!("disconnected {network}");

                Ok(())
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

        if self.active.contains_key(network) {
            return Err(format!(
                "{network} is connected; disconnect it before leaving it"
            ));
        }

        if self.retries.contains_key(network) {
            return Err(format!(
                "{network} is being reconnected; disconnect it before leaving it"
            ));
        }

        invite::leave(&self.directory, network).map_err(|error| error.to_string())?;
        self.failures.remove(network);

        self.forget(network);

        log::info!("left {network}");

        Ok(Response::Done {
            network: Some(network.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests;
