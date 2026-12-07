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

use quantunnel::daemon::NetworkState;

use crate::model::{Action, Daemon, Model, Tone};

pub mod icon;
mod item;

pub use item::{TrayError, run};

/// What the icon's colour says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mood {
    /// Nothing is connected.
    Off,
    /// On the way: connecting, reconnecting, or working on a request.
    Busy,
    /// Connected.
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
    /// The state in a few words, such as "Connected to work".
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

    // A connection that could not be made is the news until the next try;
    // the window has the reason.
    if mood == Mood::Off
        && let Some(failed) = model
            .networks()
            .iter()
            .find(|network| network.state == NetworkState::Failed)
    {
        mood = Mood::Trouble;
        title = format!("Could not connect to {}", failed.name);
    }

    let detail = detail(model);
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

/// The one thing worth saying under the state: where traffic goes, or that
/// it is blocked.
fn detail(model: &Model) -> Option<String> {
    if *model.daemon() != Daemon::Ready {
        return None;
    }

    let network = *model.running().first()?;

    match network.state {
        NetworkState::Connected => network
            .full_tunnel
            .then(|| "All traffic goes through this network".to_owned()),
        _ => network
            .kill_switch
            .then(|| "Traffic is blocked until it is connected".to_owned()),
    }
}

#[cfg(test)]
mod tests;
