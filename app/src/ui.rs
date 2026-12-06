//! Drawing a [`Model`], and collecting what the person asked for.
//!
//! Nothing here talks to the daemon or decides anything: every label and
//! every button's meaning comes from the model.

use eframe::egui::{self, Align, Color32, Layout, RichText};
use quantunnel::daemon::{DEFAULT_SOCKET, NetworkInfo};

use crate::allow;
use crate::model::{Action, Daemon, Model, Notice, Tone, is_running, state_line};

/// What one frame's clicks amount to.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Requests for the daemon.
    pub actions: Vec<Action>,
    /// The person wants to pick an invite file.
    pub choose_file: bool,
    /// The person wants to be allowed to use the daemon; their name.
    pub allow: Option<String>,
}

fn color(ui: &egui::Ui, tone: Tone) -> Color32 {
    let dark = ui.visuals().dark_mode;

    match (tone, dark) {
        (Tone::Good, true) => Color32::from_rgb(90, 200, 120),
        (Tone::Good, false) => Color32::from_rgb(0, 120, 60),
        (Tone::Busy, true) => Color32::from_rgb(235, 190, 80),
        (Tone::Busy, false) => Color32::from_rgb(150, 100, 0),
        (Tone::Bad, true) => Color32::from_rgb(240, 110, 110),
        (Tone::Bad, false) => Color32::from_rgb(180, 30, 30),
        (Tone::Idle, _) => ui.visuals().text_color(),
    }
}

fn notice(ui: &mut egui::Ui, notice: &Notice) {
    ui.colored_label(color(ui, notice.tone), &notice.text);
}

/// A command for the person to copy into a terminal.
fn command(ui: &mut egui::Ui, text: &str) {
    // Wrapped, like everything else: nothing may make the window scroll
    // sideways.
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::Label::new(RichText::new(text).monospace()).selectable(true));

        if ui.small_button("Copy").clicked() {
            ui.ctx().copy_text(text.to_owned());
        }
    });
}

/// What to do when the daemon cannot be used. Returns whether the rest of
/// the window has anything to show.
fn daemon_help(ui: &mut egui::Ui, model: &mut Model, outcome: &mut Outcome) -> bool {
    match &model.daemon().clone() {
        Daemon::Ready => return true,
        Daemon::Unknown => {
            ui.spinner();
        }
        Daemon::NotRunning => {
            ui.label(
                "Quantunnel has a small background service that makes the connections. It is \
                 not running on this computer. Start it with:",
            );
            command(ui, "sudo systemctl enable --now quantunnel-daemon");
            ui.label("This window carries on by itself once the service is running.");
        }
        Daemon::Forbidden => {
            ui.label(
                "Connecting changes where this computer's traffic goes, so only people who \
                 have been allowed may do it. Allowing takes an administrator's password, once.",
            );

            if model.user.is_some() {
                ui.add_space(4.0);

                if model.allowing() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Waiting for the password window…");
                    });
                } else if ui.button("Allow me to use Quantunnel…").clicked() {
                    outcome.allow = model.start_allowing();
                }

                ui.add_space(4.0);
                ui.weak("Or, in a terminal:");
            }

            command(ui, &allow::command_line(model.user.as_deref()));
            ui.weak("This window carries on by itself once you are allowed.");
        }
        Daemon::Unreachable(reason) => {
            ui.label(format!(
                "The Quantunnel service at {DEFAULT_SOCKET} could not be asked: {reason}"
            ));
            command(ui, "systemctl status quantunnel-daemon");
        }
    }

    false
}

fn network(ui: &mut egui::Ui, model: &mut Model, network: &NetworkInfo, outcome: &mut Outcome) {
    ui.group(|ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(&network.name).strong().size(16.0));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some((label, action)) = model.button(network) {
                    let enabled = model.button_enabled(network);
                    let button = ui
                        .add_enabled(enabled, egui::Button::new(label))
                        .on_disabled_hover_text(match model.running() {
                            Some(running) if running.name != network.name => {
                                format!("Disconnect {} first", running.name)
                            }
                            _ => "One moment…".to_owned(),
                        });

                    if button.clicked() {
                        outcome.actions.extend(model.start(action));
                    }
                }
            });
        });

        notice(ui, &state_line(network));

        let mut facts = Vec::new();

        if let Some(address) = &network.address {
            facts.push(format!("This computer is {address}"));
        }

        if let Some(endpoint) = &network.endpoint {
            facts.push(format!("server {endpoint}"));
        }

        if network.full_tunnel {
            facts.push("all traffic".to_owned());
        }

        if network.kill_switch {
            facts.push("kill switch".to_owned());
        }

        if !facts.is_empty() {
            ui.weak(facts.join(" · "));
        }

        if model.confirming_leave.as_deref() == Some(network.name.as_str()) {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Remove {}? Its keys are deleted from this computer.",
                    network.name
                ));

                if ui.button("Yes, remove").clicked() {
                    outcome
                        .actions
                        .extend(model.start(Action::Leave(network.name.clone())));
                }

                if ui.button("Keep").clicked() {
                    model.confirming_leave = None;
                }
            });
        } else {
            let removable = model.busy().is_none() && !is_running(network.state);
            let remove = ui
                .add_enabled(removable, egui::Button::new("Remove…").small().frame(false))
                .on_disabled_hover_text("Disconnect it first");

            if remove.clicked() {
                model.confirming_leave = Some(network.name.clone());
            }
        }
    });
}

fn add_network(ui: &mut egui::Ui, model: &mut Model, outcome: &mut Outcome) {
    ui.heading("Add a network");
    ui.label(
        "Whoever runs the network gives you an invite file. Choose it here, or drop it on this \
         window.",
    );

    let idle = model.busy().is_none();

    if ui
        .add_enabled(idle, egui::Button::new("Choose an invite file…"))
        .clicked()
    {
        outcome.choose_file = true;
    }

    ui.collapsing("Paste an invite instead", |ui| {
        // An invite is a few long lines; without a height of its own the
        // box would push everything below it off the window.
        egui::ScrollArea::vertical()
            .id_salt("pasted invite")
            .max_height(90.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut model.invite_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("The contents of the invite file"),
                );
            });

        let ready = idle && !model.invite_text.trim().is_empty();

        if ui.add_enabled(ready, egui::Button::new("Join")).clicked() {
            let text = std::mem::take(&mut model.invite_text);

            outcome.actions.extend(model.join_text(&text));
        }
    });
}

/// Draws the whole window into `ui` and returns what was asked for.
pub fn draw(ui: &mut egui::Ui, model: &mut Model) -> Outcome {
    let mut outcome = Outcome::default();

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let headline = model.headline();

            ui.horizontal_wrapped(|ui| {
                if headline.tone == Tone::Busy {
                    ui.spinner();
                }

                ui.label(
                    RichText::new(&headline.text)
                        .size(22.0)
                        .strong()
                        .color(color(ui, headline.tone)),
                );
            });

            if let Some(detail) = model.detail() {
                ui.label(detail);
            }

            if let Some(message) = model.message().cloned() {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    notice(ui, &message);

                    if ui.small_button("Dismiss").clicked() {
                        model.dismiss_message();
                    }
                });
            }

            ui.add_space(10.0);

            if !daemon_help(ui, model, &mut outcome) {
                return;
            }

            ui.heading("Networks");

            let networks = model.networks().to_vec();

            if networks.is_empty() {
                ui.label("None yet. Add your first one below.");
            }

            for info in &networks {
                network(ui, model, info, &mut outcome);
            }

            ui.add_space(14.0);
            add_network(ui, model, &mut outcome);

            ui.add_space(14.0);
            ui.weak("Closing this window does not disconnect.");
        });

    outcome
}

#[cfg(test)]
mod tests;
