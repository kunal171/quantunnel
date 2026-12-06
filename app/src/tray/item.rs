//! The icon on the desktop's panel, and the loop that keeps it current.
//!
//! Panels take icons as a `StatusNotifierItem`: an object on the session's
//! D-Bus that the panel reads and sends clicks to. KDE, Xfce, Cinnamon and
//! others do so themselves; GNOME does with the AppIndicator extension,
//! which Ubuntu ships switched on.

use std::collections::HashMap;
use std::fmt;
use std::fs::{File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use ksni::blocking::TrayMethods;

use super::icon::{self, Pixmap};
use super::{Command, Entry, Mood, View, view};
use crate::instance;
use crate::model::Model;
use crate::worker::{Socket, Worker};

/// How long the panel is given to receive the answer to a click that ends
/// the process.
const ANSWER_PAUSE: Duration = Duration::from_millis(200);

/// Why the icon could not be shown.
#[derive(Debug)]
pub enum TrayError {
    /// The session's D-Bus could not be used.
    Desktop(String),
}

impl fmt::Display for TrayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Desktop(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for TrayError {}

/// What wakes the loop.
enum Event {
    /// The worker has news from the daemon.
    News,
    /// The person clicked something.
    Clicked(Command),
}

/// A menu label as the panel must be sent it: the menu protocol reads an
/// underscore as "underline the next letter", and two as one underscore.
fn menu_label(text: &str) -> String {
    text.replace('_', "__")
}

/// The object the panel sees.
struct Item {
    view: View,
    icons: HashMap<Mood, Vec<ksni::Icon>>,
    events: Sender<Event>,
}

impl Item {
    fn new(view: View, events: Sender<Event>) -> Self {
        let icons = [Mood::Off, Mood::Busy, Mood::On, Mood::Trouble]
            .into_iter()
            .map(|mood| {
                let pixmaps = icon::all_sizes(mood).into_iter().map(as_icon).collect();

                (mood, pixmaps)
            })
            .collect();

        Self {
            view,
            icons,
            events,
        }
    }

    fn click(&self, command: Command) {
        // The loop only ends by taking this object down with it.
        let _ = self.events.send(Event::Clicked(command));
    }

    /// The state in one line, with what is worth knowing besides.
    fn description(&self) -> String {
        match &self.view.detail {
            Some(detail) => format!("{}. {detail}.", self.view.title),
            None => self.view.title.clone(),
        }
    }
}

fn as_icon(pixmap: Pixmap) -> ksni::Icon {
    // Sizes are a few dozen pixels.
    let side = i32::try_from(pixmap.size).unwrap_or(i32::MAX);

    ksni::Icon {
        width: side,
        height: side,
        data: pixmap.argb,
    }
}

impl ksni::Tray for Item {
    fn id(&self) -> String {
        crate::app::APP_ID.to_owned()
    }

    fn title(&self) -> String {
        format!("Quantunnel: {}", self.view.title)
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icons.get(&self.view.mood).cloned().unwrap_or_default()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Quantunnel".to_owned(),
            description: self.description(),
            ..ksni::ToolTip::default()
        }
    }

    /// A plain click on the icon.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.click(Command::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        self.view
            .entries
            .iter()
            .map(|entry| match entry {
                Entry::Separator => ksni::MenuItem::Separator,
                Entry::Label(text) => ksni::menu::StandardItem {
                    label: menu_label(text),
                    enabled: false,
                    ..ksni::menu::StandardItem::default()
                }
                .into(),
                Entry::Button {
                    label,
                    enabled,
                    command,
                } => {
                    let command = command.clone();

                    ksni::menu::StandardItem {
                        label: menu_label(label),
                        enabled: *enabled,
                        activate: Box::new(move |item: &mut Self| item.click(command.clone())),
                        ..ksni::menu::StandardItem::default()
                    }
                    .into()
                }
            })
            .collect()
    }

    /// A panel that goes away may come back, as when a desktop restarts
    /// its shell; the icon waits for it.
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        true
    }
}

/// Whether this process is the session's one icon.
enum Only {
    /// It is, for as long as the lock is kept. There is no lock when the
    /// session has no place for one; the icon is shown regardless.
    Yes(Option<File>),
    /// Another process is.
    No,
}

fn only_icon() -> io::Result<Only> {
    let Some(directory) = instance::runtime_directory() else {
        return Ok(Only::Yes(None));
    };
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory.join("quantunnel-tray.lock"))?;

    match file.try_lock() {
        Ok(()) => Ok(Only::Yes(Some(file))),
        Err(TryLockError::WouldBlock) => Ok(Only::No),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Starts the window, as a process of its own. One that is already open
/// comes to the front instead: the window sees to that itself.
fn open_window(program: &Path, socket: &Path) -> Option<Child> {
    std::process::Command::new(program)
        .arg("--socket")
        .arg(socket)
        .spawn()
        .inspect_err(|error| eprintln!("could not open {}: {error}", program.display()))
        .ok()
}

/// Shows the icon and keeps it current until the person hides it or the
/// desktop session ends.
///
/// Returns at once, and successfully, when the session already has the
/// icon. `program` is what "Open Quantunnel" starts.
pub fn run(socket: &Path, program: &Path) -> Result<(), TrayError> {
    let lock = only_icon().map_err(|error| {
        TrayError::Desktop(format!("could not take the lock for the icon: {error}"))
    })?;

    let Only::Yes(lock) = lock else {
        return Ok(());
    };

    let (events, wakes) = mpsc::channel();
    let news = events.clone();
    let worker = Worker::start(Socket::new(socket), move || {
        let _ = news.send(Event::News);
    });
    let mut model = Model::new();
    let mut shown = view(&model);
    // A session whose panel is not up yet gets the icon when it is.
    let handle = Item::new(shown.clone(), events)
        .assume_sni_available(true)
        .spawn()
        .map_err(|error| TrayError::Desktop(format!("the desktop takes no icons: {error}")))?;
    let mut windows: Vec<Child> = Vec::new();
    let socket: PathBuf = socket.to_owned();

    for event in &wakes {
        match event {
            Event::News => {}
            Event::Clicked(Command::Open) => windows.extend(open_window(program, &socket)),
            Event::Clicked(Command::Hide) => {
                // The click is a call the panel waits on, and it is
                // answered once the menu's handler has returned, which is
                // about now. Leaving first would leave the panel without
                // its answer.
                thread::sleep(ANSWER_PAUSE);

                break;
            }
            Event::Clicked(Command::Do(action)) => {
                if let Some(action) = model.start(action) {
                    worker.send(action);
                }
            }
        }

        for update in worker.updates() {
            model.apply(update);
        }

        let next = view(&model);

        if next != shown {
            shown = next.clone();

            if handle.update(|item| item.view = next).is_none() {
                break;
            }
        }

        // Windows that were closed are done with.
        windows.retain_mut(|window| !matches!(window.try_wait(), Ok(Some(_))));
    }

    handle.shutdown().wait();
    drop(lock);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::menu_label;

    #[test]
    fn an_underscore_in_a_name_is_shown_as_one() {
        assert_eq!(
            menu_label("Connect to home_office"),
            "Connect to home__office"
        );
        assert_eq!(menu_label("Connect to work"), "Connect to work");
    }
}
