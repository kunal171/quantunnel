//! The window: a model, a worker, and the drawing between them.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui;

use crate::allow;
use crate::instance;
use crate::model::{Model, SaveDialog};
use crate::ui;
use crate::worker::{Socket, Worker};

/// The application's name, as the window title and the desktop's ID for it.
pub const APP_ID: &str = "quantunnel";

/// How asking the desktop for an administrator ended.
type Allowed = Result<(), String>;

type SaveResult = (SaveDialog, Option<PathBuf>);

/// The running application.
pub struct App {
    model: Model,
    worker: Worker,
    /// Files chosen in the system's file window, which runs on its own
    /// thread because it blocks until the person is done.
    chosen: (Sender<PathBuf>, Receiver<PathBuf>),
    /// How the desktop's password window ended; it blocks too.
    allowed: (Sender<Allowed>, Receiver<Allowed>),
    /// Where the person chose to save an invite, or that they chose
    /// nowhere.
    saved: (Sender<SaveResult>, Receiver<SaveResult>),
}

impl App {
    /// An application that talks to the daemon at `socket` and redraws
    /// `context` when the daemon has news.
    pub fn new(socket: &Path, context: &egui::Context) -> Self {
        let context = context.clone();

        let mut model = Model::new();

        model.user = allow::user_name();
        model.socket = Some(socket.to_owned());

        Self {
            model,
            worker: Worker::start(Socket::new(socket), move || context.request_repaint()),
            chosen: mpsc::channel(),
            allowed: mpsc::channel(),
            saved: mpsc::channel(),
        }
    }

    fn allow(&self, user: String, context: &egui::Context) {
        let allowed = self.allowed.0.clone();
        let context = context.clone();

        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(|| allow::allow(&user)).unwrap_or_else(|_| {
                Err("The authorization dialog closed unexpectedly. Try again.".to_owned())
            });
            let _ = allowed.send(result);

            context.request_repaint();
        });
    }

    fn choose_file(&self, context: &egui::Context) {
        let chosen = self.chosen.0.clone();
        let context = context.clone();

        std::thread::spawn(move || {
            let file = rfd::FileDialog::new()
                .set_title("Choose an invite file")
                .add_filter("Quantunnel invite", &["invite"])
                .add_filter("All files", &["*"])
                .pick_file();

            if let Some(file) = file {
                let _ = chosen.send(file);

                context.request_repaint();
            }
        });
    }
}

impl App {
    fn save_invite(&self, dialog: SaveDialog, context: &egui::Context) {
        let saved = self.saved.0.clone();
        let context = context.clone();

        std::thread::spawn(move || {
            let file = std::panic::catch_unwind(|| {
                rfd::FileDialog::new()
                    .set_title("Save the invite file")
                    .set_file_name(&dialog.file_name)
                    .add_filter("Quantunnel invite", &["invite"])
                    .save_file()
            })
            .unwrap_or(None);

            // Also when nothing was chosen: the window is waiting to hear.
            let _ = saved.send((dialog, file));

            context.request_repaint();
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        for update in self.worker.updates() {
            self.model.apply(update);
        }

        for result in self.allowed.1.try_iter() {
            self.model.allowed(result);
        }

        for (dialog, file) in self.saved.1.try_iter() {
            self.model.save_invite(dialog, file.as_deref());
        }

        let mut actions = Vec::new();

        for file in self.chosen.1.try_iter() {
            actions.extend(self.model.join_file(&file));
        }

        // An invite file dropped anywhere on the window.
        let dropped = ui.ctx().input(|input| input.raw.dropped_files.clone());

        for file in dropped {
            if !file.path().as_os_str().is_empty() {
                actions.extend(self.model.join_file(file.path()));
            }
        }

        let outcome = egui::CentralPanel::default()
            .show(ui, |ui| ui::draw(ui, &mut self.model))
            .inner;

        if outcome.choose_file {
            self.choose_file(ui.ctx());
        }

        if let Some(user) = outcome.allow {
            self.allow(user, ui.ctx());
        }

        if let Some(dialog) = outcome.save_invite {
            self.save_invite(dialog, ui.ctx());
        }

        actions.extend(outcome.actions);

        for action in actions {
            self.worker.send(action);
        }

        // The worker wakes the window when something changes; this keeps
        // the traffic figures moving while it is merely open.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
}

/// Opens the window and runs until it is closed.
///
/// Closing the window does not disconnect: the daemon owns the tunnel.
/// With `instance`, the window comes to the front whenever the program is
/// started again.
pub fn run(socket: &Path, instance: Option<UnixListener>) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Quantunnel")
            .with_app_id(APP_ID)
            .with_inner_size([440.0, 620.0])
            .with_min_inner_size([360.0, 420.0]),
        ..eframe::NativeOptions::default()
    };
    let socket = socket.to_owned();

    eframe::run_native(
        "Quantunnel",
        options,
        Box::new(move |creation| {
            if let Some(listener) = instance {
                let context = creation.egui_ctx.clone();

                instance::listen(listener, move || {
                    context.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    context.send_viewport_cmd(egui::ViewportCommand::Focus);
                    context.request_repaint();
                });
            }

            Ok(Box::new(App::new(&socket, &creation.egui_ctx)))
        }),
    )
}
