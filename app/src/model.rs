//! What the window knows, and what it decides.

use std::io;
use std::path::Path;

use quantunnel::daemon::{NetworkInfo, NetworkState, Response};
use quantunnel::invite::Invite;
use quantunnel::runtime::StatusReport;

/// The largest file accepted as an invite. A real one is about 8 KiB.
const MAX_INVITE_LENGTH: u64 = 64 * 1024;

/// Whether the daemon can be talked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Daemon {
    /// Not asked yet.
    Unknown,
    /// It answers.
    Ready,
    /// Nothing is listening on its socket.
    NotRunning,
    /// This user may not use its socket.
    Forbidden,
    /// It could not be reached for another reason.
    Unreachable(String),
}

impl Daemon {
    /// Sorts a failure to reach the daemon by what the person can do about it.
    pub fn from_error(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Self::NotRunning,
            io::ErrorKind::PermissionDenied => Self::Forbidden,
            _ => Self::Unreachable(error.to_string()),
        }
    }
}

/// Something the person asked for, which the worker carries out.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    /// Connect to this network.
    Connect(String),
    /// Disconnect from whatever is connected.
    Disconnect,
    /// Join a network; the text of its invite.
    Join(String),
    /// Forget this network.
    Leave(String),
}

impl std::fmt::Debug for Action {
    /// The action without the invite, which contains a private key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(network) => write!(formatter, "Connect({network:?})"),
            Self::Disconnect => formatter.write_str("Disconnect"),
            Self::Join(_) => formatter.write_str("Join(<hidden>)"),
            Self::Leave(network) => write!(formatter, "Leave({network:?})"),
        }
    }
}

impl Action {
    /// What the window says while the action is under way.
    pub fn progress(&self) -> String {
        match self {
            Self::Connect(network) => format!("Connecting to {network}…"),
            Self::Disconnect => "Disconnecting…".to_owned(),
            Self::Join(_) => "Joining…".to_owned(),
            Self::Leave(network) => format!("Removing {network}…"),
        }
    }
}

/// What the daemon said when it was last asked for everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Every network this device has joined.
    pub networks: Vec<NetworkInfo>,
    /// The connected tunnel's own report, when one is connected.
    pub report: Option<StatusReport>,
}

/// News from the worker.
#[derive(Debug)]
pub enum Update {
    /// The regular look at the daemon.
    Polled(Result<Snapshot, Daemon>),
    /// An [`Action`] has been answered, or could not be sent.
    Finished(Action, Result<Response, Daemon>),
}

/// How a line of text should look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Carrying traffic.
    Good,
    /// On the way: connecting, reconnecting, or working on a request.
    Busy,
    /// Nothing is happening.
    Idle,
    /// Something went wrong.
    Bad,
}

/// One line for the person, and how it should look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// How it should look.
    pub tone: Tone,
    /// What it says.
    pub text: String,
}

impl Notice {
    fn new(tone: Tone, text: impl Into<String>) -> Self {
        Self {
            tone,
            text: text.into(),
        }
    }
}

/// Everything the window shows.
#[derive(Debug, Default)]
pub struct Model {
    daemon: Option<Daemon>,
    snapshot: Snapshot,
    /// The request that has been sent and not answered yet.
    busy: Option<Action>,
    /// The outcome of the last request, until the next one or until dismissed.
    message: Option<Notice>,
    /// The invite being pasted. It is erased as soon as it has been sent.
    pub invite_text: String,
    /// The network whose removal is waiting for a second click.
    pub confirming_leave: Option<String>,
    /// The name of the person using the application, when it is known and
    /// safe to pass to a command.
    pub user: Option<String>,
    /// Whether the desktop is asking for an administrator's password.
    allowing: bool,
}

/// Whether a network has a tunnel running.
pub const fn is_running(state: NetworkState) -> bool {
    matches!(
        state,
        NetworkState::Connecting | NetworkState::Connected | NetworkState::Reconnecting
    )
}

/// A number of bytes in the largest unit that keeps it readable.
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

    let mut unit = 0;
    // Precision is lost only far beyond what a counter of bytes reaches.
    #[expect(clippy::cast_precision_loss, reason = "shown to one decimal place")]
    let mut value = count as f64;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{count} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A number of seconds as the person would say it.
pub fn ago(seconds: u64) -> String {
    match seconds {
        0..=1 => "just now".to_owned(),
        2..=119 => format!("{seconds} seconds ago"),
        120..=7199 => format!("{} minutes ago", seconds / 60),
        _ => format!("{} hours ago", seconds / 3600),
    }
}

impl Model {
    /// A model that has not heard from the daemon yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the daemon can be talked to.
    pub fn daemon(&self) -> &Daemon {
        self.daemon.as_ref().unwrap_or(&Daemon::Unknown)
    }

    /// The networks, sorted by name.
    pub fn networks(&self) -> &[NetworkInfo] {
        &self.snapshot.networks
    }

    /// The network that has a tunnel running, if any.
    pub fn running(&self) -> Option<&NetworkInfo> {
        self.snapshot
            .networks
            .iter()
            .find(|network| is_running(network.state))
    }

    /// The request that is under way.
    pub fn busy(&self) -> Option<&Action> {
        self.busy.as_ref()
    }

    /// The outcome of the last request.
    pub fn message(&self) -> Option<&Notice> {
        self.message.as_ref()
    }

    /// Whether the desktop is asking for an administrator's password.
    pub fn allowing(&self) -> bool {
        self.allowing
    }

    /// Records that the person asked to be allowed to use the daemon.
    /// Returns their name, or `None` if it is unknown or the desktop is
    /// already asking.
    pub fn start_allowing(&mut self) -> Option<String> {
        if self.allowing {
            return None;
        }

        let user = self.user.clone()?;

        self.allowing = true;
        self.message = None;

        Some(user)
    }

    /// Takes in how the desktop's password window ended. Success needs no
    /// words: the next look at the daemon shows the networks.
    pub fn allowed(&mut self, result: Result<(), String>) {
        self.allowing = false;
        self.message = result.err().map(|reason| Notice::new(Tone::Bad, reason));
    }

    /// Forgets the outcome of the last request.
    pub fn dismiss_message(&mut self) {
        self.message = None;
    }

    /// Takes in news from the worker.
    pub fn apply(&mut self, update: Update) {
        match update {
            Update::Polled(Ok(snapshot)) => {
                self.daemon = Some(Daemon::Ready);
                self.snapshot = snapshot;

                // A network that is gone cannot be waiting to be removed.
                if let Some(name) = &self.confirming_leave
                    && !self
                        .snapshot
                        .networks
                        .iter()
                        .any(|network| &network.name == name)
                {
                    self.confirming_leave = None;
                }
            }
            Update::Polled(Err(daemon)) => {
                self.daemon = Some(daemon);
                self.snapshot = Snapshot::default();
            }
            Update::Finished(action, result) => {
                if self.busy.as_ref() == Some(&action) {
                    self.busy = None;
                }

                self.message = match result {
                    Ok(Response::Error { message }) => Some(Notice::new(Tone::Bad, message)),
                    Ok(_) => match action {
                        Action::Join(_) => Some(Notice::new(
                            Tone::Good,
                            "Joined. You can delete the invite file now: it contains this \
                             device's private key.",
                        )),
                        Action::Connect(_) | Action::Disconnect | Action::Leave(_) => None,
                    },
                    Err(daemon) => {
                        self.daemon = Some(daemon);
                        None
                    }
                };
            }
        }
    }

    /// Records that the person asked for `action` and returns it for the
    /// worker, or `None` while another request is under way.
    pub fn start(&mut self, action: Action) -> Option<Action> {
        if self.busy.is_some() {
            return None;
        }

        self.message = None;
        self.confirming_leave = None;
        self.busy = Some(action.clone());

        Some(action)
    }

    /// Checks pasted or dropped text and, if it is an invite, starts joining
    /// with it. Text that is not an invite never leaves the application.
    pub fn join_text(&mut self, text: &str) -> Option<Action> {
        if self.busy.is_some() {
            return None;
        }

        match Invite::from_text(text) {
            Ok(invite) => {
                self.invite_text.clear();
                self.start(Action::Join(invite.to_text().to_string()))
            }
            Err(error) => {
                self.message = Some(Notice::new(Tone::Bad, format!("That is {error}.")));

                None
            }
        }
    }

    /// Reads an invite file and starts joining with it.
    pub fn join_file(&mut self, path: &Path) -> Option<Action> {
        let read = std::fs::metadata(path).and_then(|metadata| {
            if metadata.len() > MAX_INVITE_LENGTH {
                return Err(io::Error::other("it is too large to be an invite"));
            }

            std::fs::read_to_string(path)
        });

        match read {
            Ok(text) => self.join_text(&text),
            Err(error) => {
                self.message = Some(Notice::new(
                    Tone::Bad,
                    format!("Could not read {}: {error}.", path.display()),
                ));

                None
            }
        }
    }

    /// The one line at the top of the window.
    pub fn headline(&self) -> Notice {
        if let Some(action) = &self.busy {
            return Notice::new(Tone::Busy, action.progress());
        }

        match self.daemon() {
            Daemon::Unknown => {
                return Notice::new(Tone::Busy, "Looking for the Quantunnel service…");
            }
            Daemon::Ready => {}
            Daemon::NotRunning => {
                return Notice::new(Tone::Bad, "The Quantunnel service is not running");
            }
            Daemon::Forbidden => {
                return Notice::new(Tone::Bad, "You are not allowed to use Quantunnel yet");
            }
            Daemon::Unreachable(_) => {
                return Notice::new(Tone::Bad, "The Quantunnel service does not answer");
            }
        }

        match self.running() {
            Some(network) => match network.state {
                NetworkState::Connected => {
                    Notice::new(Tone::Good, format!("Connected to {}", network.name))
                }
                NetworkState::Reconnecting => {
                    Notice::new(Tone::Busy, format!("Reconnecting to {}…", network.name))
                }
                _ => Notice::new(Tone::Busy, format!("Connecting to {}…", network.name)),
            },
            None => Notice::new(Tone::Idle, "Not connected"),
        }
    }

    /// What is worth knowing below the headline, if anything.
    pub fn detail(&self) -> Option<String> {
        let network = self.running()?;

        match network.state {
            NetworkState::Connected => {
                let traffic = self.snapshot.report.as_ref()?.peers.first()?.traffic;
                let mut line = format!(
                    "{} sent, {} received",
                    bytes(traffic.bytes_sent),
                    bytes(traffic.bytes_received)
                );

                if network.full_tunnel {
                    line.push_str(". All traffic goes through this network.");
                }

                Some(line)
            }
            NetworkState::Reconnecting => {
                // The service gives a reason when the tunnel itself ended
                // and it is starting another; otherwise the tunnel runs
                // and only the server is silent.
                if let Some(error) = &network.error {
                    let mut line =
                        format!("The connection stopped and is being started again: {error}.");

                    if network.kill_switch {
                        line.push_str(" Traffic is blocked until it is back.");
                    }

                    return Some(line);
                }

                let heard = self
                    .snapshot
                    .report
                    .as_ref()
                    .and_then(|report| report.peers.first())
                    .and_then(|peer| peer.traffic.seconds_since_received);
                let mut line = match heard {
                    Some(seconds) => format!("The server was last heard {}.", ago(seconds)),
                    None => "The server has stopped answering.".to_owned(),
                };

                if network.kill_switch {
                    line.push_str(" Traffic is blocked until it answers.");
                }

                Some(line)
            }
            _ => Some(if network.kill_switch {
                "Waiting for the server to answer. Traffic is blocked until it does.".to_owned()
            } else {
                "Waiting for the server to answer.".to_owned()
            }),
        }
    }

    /// The label of a network's main button and what it does. `None` when
    /// the button should not be there, as for a network that cannot be used.
    pub fn button(&self, network: &NetworkInfo) -> Option<(&'static str, Action)> {
        match network.state {
            NetworkState::Invalid => None,
            NetworkState::Connected => Some(("Disconnect", Action::Disconnect)),
            NetworkState::Connecting | NetworkState::Reconnecting => {
                Some(("Cancel", Action::Disconnect))
            }
            NetworkState::Disconnected | NetworkState::Failed => {
                Some(("Connect", Action::Connect(network.name.clone())))
            }
        }
    }

    /// Whether a network's main button can be pressed now: nothing is under
    /// way, and no other network is in the way.
    pub fn button_enabled(&self, network: &NetworkInfo) -> bool {
        self.busy.is_none()
            && self
                .running()
                .is_none_or(|running| running.name == network.name)
    }
}

/// One line under a network's name: its state in words.
pub fn state_line(network: &NetworkInfo) -> Notice {
    match network.state {
        NetworkState::Disconnected => Notice::new(Tone::Idle, "Not connected"),
        NetworkState::Connecting => Notice::new(Tone::Busy, "Connecting…"),
        NetworkState::Connected => Notice::new(Tone::Good, "Connected"),
        NetworkState::Reconnecting => Notice::new(Tone::Busy, "Reconnecting…"),
        NetworkState::Failed => Notice::new(
            Tone::Bad,
            format!(
                "Could not connect: {}",
                network.error.as_deref().unwrap_or("no reason was given")
            ),
        ),
        NetworkState::Invalid => Notice::new(
            Tone::Bad,
            format!(
                "Its configuration cannot be used: {}",
                network.error.as_deref().unwrap_or("no reason was given")
            ),
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests;
