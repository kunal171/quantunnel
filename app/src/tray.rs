//! The icon in the desktop's panel.
//!
//! `quantunnel-app --tray` shows whether this computer is connected without
//! a window being open, and connects or disconnects from its menu. It is a
//! process of its own, started when the person logs in, with nothing in it
//! but the same [`Model`] and worker the window uses: no window, no
//! drawing toolkit, and no privileges.
//!
//! - [`view`] decides what the icon says and what its menu offers. It is a
//!   function of the model, so it is tested as plain values.
//! - [`icon`] draws the icon for each [`Mood`].
//! - [`run`] puts both on the desktop's panel and keeps them current.

use quantunnel::daemon::{NetworkInfo, NetworkState};

use crate::model::{Action, Daemon, Model, Tone};

pub mod icon;
mod item;

pub use item::{TrayError, run};

/// What the icon's colour says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mood {
    /// Nothing is connected.
    Off,
    /// On the way: a network is connecting or reconnecting, or a request is
    /// under way.
    Busy,
    /// Every network that runs is connected.
    On,
    /// Something needs the person: the service is not there, or a network
    /// could not be connected.
    Trouble,
}

/// What a click in the menu asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Something for the daemon to do.
    Do(Action),
    /// Open the window.
    Open,
    /// Take the icon away. Nothing is disconnected by it.
    Hide,
}

/// One line of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Words that cannot be clicked.
    Label(String),
    /// Something to click.
    Button {
        /// What it says.
        label: String,
        /// Whether it can be clicked now.
        enabled: bool,
        /// What a click asks for.
        command: Command,
    },
    /// A line between groups.
    Separator,
}

/// Everything the icon shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The icon's colour.
    pub mood: Mood,
    /// The state in a few words, such as "Connected to work" or "Connected
    /// to home and work".
    pub title: String,
    /// What is worth knowing besides, if anything.
    pub detail: Option<String>,
    /// The menu, top to bottom.
    pub entries: Vec<Entry>,
}

/// What the icon and its menu should show for `model`.
///
/// Nothing here changes from one second to the next while the state stays
/// the same, so the panel is only told when there is something new.
pub fn view(model: &Model) -> View {
    let headline = model.headline();
    let mut mood = match headline.tone {
        Tone::Good => Mood::On,
        Tone::Busy => Mood::Busy,
        Tone::Idle => Mood::Off,
        Tone::Bad => Mood::Trouble,
    };
    let mut title = headline.text;

    // A connection that could not be made is the news until the next try,
    // whatever else is connected; the window has the reason. A request
    // that is under way may be that next try, so it keeps the icon busy.
    if let Some(failed) = failed(model) {
        mood = Mood::Trouble;

        // With something connected the title stays what the window says,
        // and the failure is the line under it.
        if model.running().is_empty() {
            title = format!("Could not connect to {}", failed.name);
        }
    }

    let mut detail = detail(model);
    if let Some(notice) = model.message().filter(|notice| notice.tone == Tone::Bad) {
        mood = Mood::Trouble;
        detail = Some(match detail {
            Some(info) => format!("{} — {info}", notice.text),
            None => notice.text.clone(),
        });
    }
    let mut entries = vec![Entry::Label(title.clone())];

    entries.extend(detail.clone().map(Entry::Label));
    entries.push(Entry::Separator);

    let mut offered = false;

    for network in model.networks() {
        let Some((_, action)) = model.button(network) else {
            continue;
        };
        let name = &network.name;
        let label = match network.state {
            NetworkState::Connected => format!("Disconnect from {name}"),
            NetworkState::Connecting | NetworkState::Reconnecting => {
                format!("Stop connecting to {name}")
            }
            _ => format!("Connect to {name}"),
        };

        entries.push(Entry::Button {
            label,
            enabled: model.button_enabled(),
            command: Command::Do(action),
        });
        offered = true;
    }

    if !offered && *model.daemon() == Daemon::Ready {
        entries.push(Entry::Label(
            "No networks yet. Open Quantunnel to join one.".to_owned(),
        ));
        offered = true;
    }

    if offered {
        entries.push(Entry::Separator);
    }

    entries.push(Entry::Button {
        label: "Open Quantunnel".to_owned(),
        enabled: true,
        command: Command::Open,
    });
    entries.push(Entry::Button {
        label: "Hide this icon".to_owned(),
        enabled: true,
        command: Command::Hide,
    });

    View {
        mood,
        title,
        detail,
        entries,
    }
}

/// The network whose connection could not be made, when that is what the
/// icon should say: the service answers and no request is under way.
fn failed(model: &Model) -> Option<&NetworkInfo> {
    if *model.daemon() != Daemon::Ready || model.busy().is_some() {
        return None;
    }

    model
        .networks()
        .iter()
        .find(|network| network.state == NetworkState::Failed)
}

/// The one thing worth saying under the state: that a network could not be
/// connected, that traffic is blocked, or where it goes.
fn detail(model: &Model) -> Option<String> {
    if *model.daemon() != Daemon::Ready {
        return None;
    }

    let running = model.running();

    // With nothing running the title already says it.
    if let Some(failed) = failed(model)
        && !running.is_empty()
    {
        return Some(format!("Could not connect to {}", failed.name));
    }

    if let [only] = running.as_slice() {
        return match only.state {
            NetworkState::Connected => only
                .full_tunnel
                .then(|| "All traffic goes through this network".to_owned()),
            _ => only
                .kill_switch
                .then(|| "Traffic is blocked until it is connected".to_owned()),
        };
    }

    // Among several, "it" and "this network" would not say which.
    let blocking = running
        .iter()
        .find(|network| network.state != NetworkState::Connected && network.kill_switch)
        .map(|network| format!("Traffic is blocked until {} is connected", network.name));
    let taking_all = || {
        running
            .iter()
            .find(|network| network.state == NetworkState::Connected && network.full_tunnel)
            .map(|network| format!("All traffic goes through {}", network.name))
    };

    blocking.or_else(taking_all)
}

#[cfg(test)]
mod tests;
