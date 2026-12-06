//! A long-running service that connects this device to its networks on
//! request, so that the program a person uses needs no privileges.
//!
//! Starting a tunnel takes `CAP_NET_ADMIN`: it creates an interface, changes
//! routes, and installs firewall rules. A desktop application should have
//! none of that. The daemon is the small privileged half: it owns the
//! networks this device has joined, runs at most one of them at a time, and
//! does what it is asked on a Unix socket.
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
//! Whoever may connect to the socket may choose which of this device's
//! networks carries its traffic, and may join new ones. By default that is
//! the socket's owner only; `ControlSocket::bind` can open it to one group.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle};
use zeroize::Zeroize;

use crate::config::{Config, RoleConfig};
use crate::invite::{self, Invite, JoinedFiles, validate_name};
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
    /// Describe the connected network in full.
    Status,
    /// Connect to a network. Connecting to the one that is already
    /// connected succeeds; any other is refused until `Disconnect`.
    Connect {
        /// The network's name.
        network: String,
    },
    /// Disconnect from whatever is connected. Succeeds when nothing is.
    Disconnect,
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
}

impl fmt::Debug for Request {
    /// The request without the invite, which contains a private key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Networks => formatter.write_str("Networks"),
            Self::Status => formatter.write_str("Status"),
            Self::Connect { network } => write!(formatter, "Connect {{ network: {network:?} }}"),
            Self::Disconnect => formatter.write_str("Disconnect"),
            Self::Join { .. } => formatter.write_str("Join { invite: <hidden> }"),
            Self::Leave { network } => write!(formatter, "Leave {{ network: {network:?} }}"),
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
    pub endpoint: Option<SocketAddr>,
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

/// The tunnel that is running now.
struct Active {
    network: String,
    /// Taken when the tunnel has been asked to stop.
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), String>>,
    status_socket: Option<PathBuf>,
}

/// What a file in the daemon's directory turned out to be.
enum Found {
    Client(Box<Config>),
    Server,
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
        }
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
    /// the log and shown as failed, and stays remembered.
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

        match self.connect(&network).await {
            Ok(_) => {
                log::info!("{network} was connected before; connecting it again");

                Some(network)
            }
            Err(error) => {
                log::error!("{network} was connected before: {error}");

                // `connect` records only tunnels that started.
                self.failures.entry(network).or_insert(error);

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
    }

    /// The name of the network that is connected or connecting.
    pub fn active(&self) -> Option<&str> {
        self.active.as_ref().map(|active| active.network.as_str())
    }

    /// Carries out one request. Never fails: what went wrong is a
    /// [`Response::Error`].
    pub async fn handle(&mut self, request: Request) -> Response {
        let result = match request {
            Request::Networks => Ok(Response::Networks {
                networks: self.networks().await,
            }),
            Request::Status => Ok(self.status().await),
            Request::Connect { network } => self.connect(&network).await,
            Request::Disconnect => {
                // Forgotten first: whatever stopping the tunnel reports,
                // the person no longer wants it back.
                self.remember(None);
                self.disconnect().await
            }
            Request::Join { mut invite } => {
                let result = self.join(&invite);

                invite.zeroize();
                result
            }
            Request::Leave { network } => self.leave(&network).await,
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
    }

    /// Notices a tunnel that ended without being asked to.
    async fn reap(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };

        if !active.task.is_finished() {
            return;
        }

        let reason = outcome((&mut active.task).await);

        log::warn!("{} is no longer connected: {reason}", active.network);

        if let Some(active) = self.active.take() {
            self.failures.insert(active.network, reason);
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
                RoleConfig::Server(_) => Found::Server,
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
            Found::Server => return None,
            Found::Invalid(error) => {
                info.state = NetworkState::Invalid;
                info.error = Some(error.clone());
            }
            Found::Client(config) => {
                if let RoleConfig::Client(client) = &config.role {
                    info.endpoint = Some(client.server.endpoint);
                    info.full_tunnel = client.full_tunnel;
                    info.kill_switch = client.kill_switch;
                }

                info.address = Some(config.interface.address.to_string());

                if let Some(state) = running {
                    info.state = state;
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

    async fn networks(&mut self) -> Vec<NetworkInfo> {
        self.reap().await;

        let running = match &self.active {
            Some(active) => Some((
                active.network.clone(),
                running_state(self.report().await.as_ref()),
            )),
            None => None,
        };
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
            return Response::Status {
                network: None,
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

        let mut config = match self.find(network) {
            Some(Found::Client(config)) => *config,
            Some(Found::Invalid(error)) => return Err(error),
            Some(Found::Server) | None => {
                return Err(format!(
                    "this device has not joined a network called {network:?}"
                ));
            }
        };

        // Found now, and not a moment later inside a task: a key file that
        // is missing or has the wrong mode is the commonest mistake.
        runtime::load_keys(&config).map_err(|error| error.to_string())?;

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
            status_socket: Some(status_socket),
        });

        if let Ok(ended) = tokio::time::timeout(STARTUP_WAIT, &mut active.task).await {
            let reason = outcome(ended);

            self.active = None;
            self.failures.insert(network.to_owned(), reason.clone());

            return Err(format!("could not connect {network}: {reason}"));
        }

        log::info!("connecting {network}");
        self.remember(Some(network));

        Ok(Response::Done {
            network: Some(network.to_owned()),
        })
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
