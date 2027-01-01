//! What the window knows, and what it decides.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use quantunnel::config::Expiry;
use quantunnel::daemon::{DeviceInfo, InviteText, NetworkInfo, NetworkState, Response, ServerInfo};
use quantunnel::invite::Invite;
use quantunnel::runtime::StatusReport;
use rustix::fs::OFlags;
use zeroize::Zeroizing;

/// The largest file accepted as an invite. A real one is about 8 KiB.
const MAX_INVITE_LENGTH: u64 = 64 * 1024;

fn read_invite_file(path: &Path) -> io::Result<Zeroizing<String>> {
    // Opening a pipe must not wait for a writer. Inspect the same descriptor
    // we read, and avoid reading zero-length virtual files such as procfs.
    let file = std::fs::File::options()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(io::Error::other("choose a non-empty regular invite file"));
    }
    read_invite_text(file)
}

fn read_invite_text(reader: impl Read) -> io::Result<Zeroizing<String>> {
    // A regular file can grow after the metadata check. One extra byte
    // distinguishes an exact fit from an oversized input.
    let limit = MAX_INVITE_LENGTH + 1;
    let mut text = Zeroizing::new(String::with_capacity(limit as usize));
    reader.take(limit).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_INVITE_LENGTH {
        return Err(io::Error::other("it is too large to be an invite"));
    }
    Ok(text)
}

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
    /// Disconnect from this network, or stop connecting to it.
    Disconnect(String),
    /// Join a network; the text of its invite.
    Join(InviteText),
    /// Forget this network.
    Leave(String),
    /// Add a device to a server this computer runs.
    Invite {
        /// The server's name.
        server: String,
        /// A name for the device.
        device: String,
        /// Send all of the device's traffic through the server.
        full_tunnel: bool,
        /// Serve the device for this many seconds and no longer.
        expires_in: Option<u64>,
    },
    /// Remove a device from a server this computer runs.
    Revoke {
        /// The server's name.
        server: String,
        /// The device's name.
        device: String,
    },
}

impl std::fmt::Debug for Action {
    /// The action without the invite, which contains a private key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(network) => write!(formatter, "Connect({network:?})"),
            Self::Disconnect(network) => write!(formatter, "Disconnect({network:?})"),
            Self::Join(_) => formatter.write_str("Join(<hidden>)"),
            Self::Leave(network) => write!(formatter, "Leave({network:?})"),
            Self::Invite { server, device, .. } => {
                write!(formatter, "Invite({server:?}, {device:?})")
            }
            Self::Revoke { server, device } => {
                write!(formatter, "Revoke({server:?}, {device:?})")
            }
        }
    }
}

impl Action {
    /// What the window says while the action is under way.
    pub fn progress(&self) -> String {
        match self {
            Self::Connect(network) => format!("Connecting to {network}…"),
            Self::Disconnect(network) => format!("Disconnecting from {network}…"),
            Self::Join(_) => "Joining…".to_owned(),
            Self::Leave(network) => format!("Removing {network}…"),
            Self::Invite { server, device, .. } => format!("Adding {device} to {server}…"),
            Self::Revoke { server, device } => format!("Removing {device} from {server}…"),
        }
    }
}

/// What the daemon said when it was last asked for everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// Every network this device has joined.
    pub networks: Vec<NetworkInfo>,
    /// Every server this computer runs, with its devices.
    pub servers: Vec<ServerInfo>,
    /// What each running network's tunnel reports, by the network's name.
    /// A tunnel that is not far enough along to answer has no entry.
    pub reports: BTreeMap<String, StatusReport>,
}

/// A device being named, before it is added to a server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NewDevice {
    /// The server it is for.
    pub server: String,
    /// The name typed so far.
    pub name: String,
    /// Send all of the device's traffic through the server.
    pub full_tunnel: bool,
    /// How long the device may connect, in seconds; `None` for until it is
    /// removed.
    pub lifetime: Option<u64>,
}

/// How long a new device can be given, and what the window calls it.
pub const LIFETIMES: [(Option<u64>, &str); 3] = [
    (None, "until I remove it"),
    (Some(86_400), "for a day"),
    (Some(604_800), "for a week"),
];

/// The invite of a device that was just added. Nothing else has a copy, so
/// it stays here until it is in a file or the device is removed again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsaved {
    /// The server the device was added to.
    pub server: String,
    /// The device's name.
    pub device: String,
    text: InviteText,
}

impl Unsaved {
    /// The name to offer for the invite's file.
    pub fn file_name(&self) -> String {
        let name = Path::new(&self.device);
        if name.file_name() == Some(name.as_os_str()) && !self.device.contains(char::is_control) {
            format!("{}.invite", self.device)
        } else {
            "device.invite".to_owned()
        }
    }
}

/// One save dialog. Return it with the chosen path, even on cancellation.
/// Only this handle and the suggested name go to the file picker.
#[derive(Debug)]
pub struct SaveDialog {
    /// Suggested file name for this invite.
    pub file_name: String,
    token: Arc<()>,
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
    pub(crate) socket: Option<std::path::PathBuf>,
    snapshot: Snapshot,
    /// The request that has been sent and not answered yet.
    busy: Option<Action>,
    /// The outcome of the last request, until the next one or until dismissed.
    message: Option<Notice>,
    /// The invite being pasted. It is erased as soon as it has been sent.
    pub invite_text: InviteText,
    /// The network whose removal is waiting for a second click.
    pub confirming_leave: Option<String>,
    /// The name of the person using the application, when it is known and
    /// safe to pass to a command.
    pub user: Option<String>,
    /// Whether the desktop is asking for an administrator's password.
    allowing: bool,
    /// The device being named for one of this computer's servers.
    pub adding: Option<NewDevice>,
    /// The server and device whose removal is waiting for a second click.
    pub confirming_revoke: Option<(String, String)>,
    /// The invite of the device that was added last, until it is saved.
    unsaved: Option<Unsaved>,
    /// Whether the desktop is asking where to save that invite.
    saving: Option<Arc<()>>,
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

    /// The servers this computer runs, sorted by name.
    pub fn servers(&self) -> &[ServerInfo] {
        &self.snapshot.servers
    }

    /// The invite that still has to be saved, if there is one.
    pub fn unsaved(&self) -> Option<&Unsaved> {
        self.unsaved.as_ref()
    }

    /// Whether the desktop is asking where to save an invite.
    pub fn saving(&self) -> bool {
        self.saving.is_some()
    }

    /// Whether a device can be added now: nothing is under way, and the
    /// last invite is not still waiting for a file.
    pub fn can_add_device(&self) -> bool {
        self.busy.is_none() && self.unsaved.is_none() && !self.saving()
    }

    /// Opens the form that names a new device for `server`.
    pub fn name_device(&mut self, server: &str) {
        self.adding = Some(NewDevice {
            server: server.to_owned(),
            ..NewDevice::default()
        });
    }

    /// Starts adding the device that has been named. The form stays until
    /// the service has taken the device, so a refused name can be changed.
    pub fn add_device(&mut self) -> Option<Action> {
        if !self.can_add_device() {
            return None;
        }

        let form = self.adding.clone()?;
        let device = form.name.trim();

        if device.is_empty() {
            return None;
        }

        self.start(Action::Invite {
            server: form.server.clone(),
            device: device.to_owned(),
            full_tunnel: form.full_tunnel,
            expires_in: form.lifetime,
        })
    }

    /// Open at most one dialog for the pending invite.
    pub fn start_saving(&mut self) -> Option<SaveDialog> {
        if self.saving() {
            return None;
        }
        let file_name = self.unsaved.as_ref()?.file_name();
        let token = Arc::new(());
        self.saving = Some(Arc::clone(&token));
        self.message = None;
        Some(SaveDialog { file_name, token })
    }

    /// Ignore completions from superseded dialogs, including cancellations.
    pub fn save_invite(&mut self, dialog: SaveDialog, path: Option<&Path>) {
        if !self
            .saving
            .as_ref()
            .is_some_and(|token| Arc::ptr_eq(token, &dialog.token))
        {
            return;
        }
        self.saving = None;

        let (Some(path), Some(unsaved)) = (path, &self.unsaved) else {
            return;
        };
        // The desktop has already asked whether to replace a file.
        let saved =
            Invite::from_text(unsaved.text.as_str()).and_then(|invite| invite.save_replacing(path));

        match saved {
            Ok(()) => {
                self.message = Some(Notice::new(
                    Tone::Good,
                    format!(
                        "Saved {}. Send it to {} over a channel you trust, then delete it: it \
                         contains that device's private key.",
                        path.display(),
                        unsaved.device
                    ),
                ));
                self.unsaved = None;
            }
            Err(error) => {
                self.message = Some(Notice::new(
                    Tone::Bad,
                    format!("Could not save {}: {error}.", path.display()),
                ));
            }
        }
    }

    /// Starts removing the device whose invite was never saved.
    pub fn discard_invite(&mut self) -> Option<Action> {
        let unsaved = self.unsaved.as_ref()?;
        let action = Action::Revoke {
            server: unsaved.server.clone(),
            device: unsaved.device.clone(),
        };

        self.start(action)
    }

    /// Every network that has a tunnel running, in the order of
    /// [`Model::networks`].
    pub fn running(&self) -> Vec<&NetworkInfo> {
        self.snapshot
            .networks
            .iter()
            .filter(|network| is_running(network.state))
            .collect()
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

                let has = |server: &str, device: &str| {
                    self.snapshot.servers.iter().any(|known| {
                        known.name == server && known.devices.iter().any(|it| it.name == device)
                    })
                };

                if let Some((server, device)) = &self.confirming_revoke
                    && !has(server, device)
                {
                    self.confirming_revoke = None;
                }

                // An invite for a device its server no longer has opens
                // nothing. A server that is not listed says nothing either
                // way.
                if let Some(unsaved) = &self.unsaved
                    && self
                        .snapshot
                        .servers
                        .iter()
                        .any(|known| known.name == unsaved.server)
                    && !has(&unsaved.server, &unsaved.device)
                {
                    // Keep additions blocked until the outstanding picker returns.
                    // Its completion has no invite left to write.
                    self.unsaved = None;
                }

                if let Some(form) = &self.adding
                    && !self
                        .snapshot
                        .servers
                        .iter()
                        .any(|known| known.name == form.server)
                {
                    self.adding = None;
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
                    Ok(Response::Invited {
                        server,
                        device,
                        invite,
                    }) => {
                        self.adding = None;
                        // Even a new invite with the same names needs its own dialog.
                        self.saving = None;
                        self.unsaved = Some(Unsaved {
                            server,
                            device: device.name,
                            text: invite,
                        });

                        None
                    }
                    Ok(_) => match action {
                        Action::Join(_) => Some(Notice::new(
                            Tone::Good,
                            "Joined. You can delete the invite file now: it contains this \
                             device's private key.",
                        )),
                        Action::Revoke { server, device } => {
                            if self.unsaved.as_ref().is_some_and(|unsaved| {
                                unsaved.server == server && unsaved.device == device
                            }) {
                                self.unsaved = None;
                            }

                            None
                        }
                        Action::Connect(_)
                        | Action::Disconnect(_)
                        | Action::Leave(_)
                        | Action::Invite { .. } => None,
                    },
                    Err(daemon) => {
                        let reason = match &daemon {
                            Daemon::NotRunning => "The service is not running.",
                            Daemon::Forbidden => "The service denied access.",
                            Daemon::Unreachable(reason) => reason.as_str(),
                            _ => "The service did not confirm the request.",
                        };
                        let notice =
                            Notice::new(Tone::Bad, format!("{} {reason}", action.progress()));
                        self.daemon = Some(daemon);
                        Some(notice)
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
        self.confirming_revoke = None;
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
                self.invite_text = InviteText::default();
                self.start(Action::Join(invite.to_text().into()))
            }
            Err(error) => {
                self.message = Some(Notice::new(Tone::Bad, format!("That is {error}.")));

                None
            }
        }
    }

    /// Reads an invite file and starts joining with it.
    pub fn join_file(&mut self, path: &Path) -> Option<Action> {
        if self.busy.is_some() {
            return None;
        }

        match read_invite_file(path) {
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

        let running = self.running();
        // The daemon lists networks by name, but which one is named here
        // must not depend on that.
        let on_its_way = running
            .iter()
            .filter(|network| network.state != NetworkState::Connected)
            .min_by(|one, other| one.name.cmp(&other.name));

        if let Some(network) = on_its_way {
            return match network.state {
                NetworkState::Reconnecting => {
                    Notice::new(Tone::Busy, format!("Reconnecting to {}…", network.name))
                }
                _ => Notice::new(Tone::Busy, format!("Connecting to {}…", network.name)),
            };
        }

        match running.as_slice() {
            [] => Notice::new(Tone::Idle, "Not connected"),
            [only] => Notice::new(Tone::Good, format!("Connected to {}", only.name)),
            [one, other] => Notice::new(
                Tone::Good,
                format!("Connected to {} and {}", one.name, other.name),
            ),
            many => Notice::new(Tone::Good, format!("Connected to {} networks", many.len())),
        }
    }

    /// What is worth knowing below the headline, if anything. With several
    /// networks running there is no one thing to say: each network's own
    /// line is under its name, from [`Model::network_detail`].
    pub fn detail(&self) -> Option<String> {
        match self.running().as_slice() {
            [only] => self.network_detail(only),
            _ => None,
        }
    }

    /// What is worth knowing about a running network besides its state:
    /// its traffic, or what it is waiting for. `None` for a network that is
    /// not running, and for a connected one whose tunnel has not reported.
    pub fn network_detail(&self, network: &NetworkInfo) -> Option<String> {
        let report = self.snapshot.reports.get(&network.name);

        match network.state {
            NetworkState::Connected => {
                let traffic = report?.peers.first()?.traffic;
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

                let heard = report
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
            NetworkState::Connecting => Some(if network.kill_switch {
                "Waiting for the server to answer. Traffic is blocked until it does.".to_owned()
            } else {
                "Waiting for the server to answer.".to_owned()
            }),
            NetworkState::Disconnected | NetworkState::Failed | NetworkState::Invalid => None,
        }
    }

    /// The label of a network's main button and what it does. `None` when
    /// the button should not be there, as for a network that cannot be used.
    pub fn button(&self, network: &NetworkInfo) -> Option<(&'static str, Action)> {
        match network.state {
            NetworkState::Invalid => None,
            NetworkState::Connected => {
                Some(("Disconnect", Action::Disconnect(network.name.clone())))
            }
            NetworkState::Connecting | NetworkState::Reconnecting => {
                Some(("Cancel", Action::Disconnect(network.name.clone())))
            }
            NetworkState::Disconnected | NetworkState::Failed => {
                Some(("Connect", Action::Connect(network.name.clone())))
            }
        }
    }

    /// Whether a network's main button can be pressed now: no request is
    /// under way. Whether a network may be connected beside the ones that
    /// are is for the service to say, and its refusal is shown as it is.
    pub fn button_enabled(&self) -> bool {
        self.busy.is_none()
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

/// One line under a server's name: whether it runs, and who is there.
pub fn server_line(server: &ServerInfo) -> Notice {
    if !server.running {
        return Notice::new(Tone::Idle, "Not running");
    }

    let connected = server
        .devices
        .iter()
        .filter(|device| device.connected)
        .count();

    match server.devices.len() {
        0 => Notice::new(Tone::Good, "Running"),
        1 if connected == 1 => Notice::new(Tone::Good, "Running · its device is connected"),
        1 => Notice::new(Tone::Good, "Running · its device is not connected"),
        total => Notice::new(
            Tone::Good,
            format!("Running · {connected} of {total} devices connected"),
        ),
    }
}

/// A moment as the person would read it: `2026-12-08 14:00 UTC`.
pub fn moment(expiry: Expiry) -> String {
    let text = expiry.to_string();

    // The form is fixed: a date, `T`, hours and minutes, seconds, `Z`.
    match (text.get(..10), text.get(11..16)) {
        (Some(date), Some(time)) => format!("{date} {time} UTC"),
        _ => text,
    }
}

/// What is worth knowing about a device besides its state: its addresses,
/// and until when it may connect if that is limited.
pub fn device_facts(device: &DeviceInfo) -> String {
    let mut facts = device.addresses.join(", ");

    if let Some(expiry) = device.expires.filter(|_| !device.expired) {
        if !facts.is_empty() {
            facts.push_str(" · ");
        }

        facts.push_str(&format!("until {}", moment(expiry)));
    }

    facts
}

/// A device's state in words.
pub fn device_line(device: &DeviceInfo) -> Notice {
    if device.expired {
        return Notice::new(Tone::Idle, "Its time is up");
    }

    match (device.connected, device.seconds_since_received) {
        (true, _) => Notice::new(Tone::Good, "Connected"),
        (false, Some(seconds)) => Notice::new(Tone::Idle, format!("Last heard {}", ago(seconds))),
        (false, None) => Notice::new(Tone::Idle, "Not connected"),
    }
}

#[cfg(test)]
pub(crate) mod tests;
