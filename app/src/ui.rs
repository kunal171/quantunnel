//! Drawing a [`Model`], and collecting what the person asked for.
//!
//! Nothing here talks to the daemon or decides anything: every label and
//! every button's meaning comes from the model.

use eframe::egui::{self, Align, Color32, Layout, RichText};
use quantunnel::daemon::{DEFAULT_SOCKET, DeviceInfo, NetworkInfo, ServerInfo};

use crate::allow;
use crate::model::{
    Action, Daemon, LIFETIMES, Model, Notice, SaveDialog, Tone, device_facts, device_line,
    is_running, server_line, state_line,
};

/// What one frame's clicks amount to.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Requests for the daemon.
    pub actions: Vec<Action>,
    /// The person wants to pick an invite file.
    pub choose_file: bool,
    /// The person wants to be allowed to use the daemon; their name.
    pub allow: Option<String>,
    /// The pending save dialog and its suggested file name.
    pub save_invite: Option<SaveDialog>,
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
            let socket = model
                .socket
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new(DEFAULT_SOCKET));
            ui.label(format!(
                "The Quantunnel service at {} could not be asked: {reason}",
                socket.display()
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
                    let button = ui
                        .add_enabled(model.button_enabled(), egui::Button::new(label))
                        .on_disabled_hover_text("One moment…");

                    if button.clicked() {
                        outcome.actions.extend(model.start(action));
                    }
                }
            });
        });

        notice(ui, &state_line(network));

        // One running network's traffic is under the headline. Several
        // cannot share that line, so each has its own here.
        if model.running().len() > 1
            && let Some(detail) = model.network_detail(network)
        {
            ui.label(detail);
        }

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
                .on_disabled_hover_text(if is_running(network.state) {
                    "Disconnect it first"
                } else {
                    "Wait for the current request to finish"
                });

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
                // Don't retain a separate undo history of private keys across frames.
                egui::TextEdit::multiline(model.invite_text.as_mut_string())
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("The contents of the invite file")
                    .show(ui)
                    .state
                    .clear_undoer();
            });

        let ready = idle && !model.invite_text.as_str().trim().is_empty();

        if ui.add_enabled(ready, egui::Button::new("Join")).clicked() {
            let text = std::mem::take(&mut model.invite_text);

            outcome.actions.extend(model.join_text(text.as_str()));
        }
    });
}

/// The invite of the device that was just added, which exists nowhere else
/// until it is saved.
fn unsaved_invite(ui: &mut egui::Ui, model: &mut Model, outcome: &mut Outcome) {
    let Some(unsaved) = model.unsaved().cloned() else {
        return;
    };

    ui.group(|ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(format!(
                "{} was added to {}",
                unsaved.device, unsaved.server
            ))
            .strong(),
        );
        ui.label(
            "Save its invite file and send it to the device. The file is the only way for the \
             device to join, and it cannot be made again.",
        );

        ui.horizontal_wrapped(|ui| {
            if model.saving() {
                ui.spinner();
                ui.label("Waiting for the file window…");
            } else if ui.button("Save the invite file…").clicked() {
                outcome.save_invite = model.start_saving();
            }

            let idle = model.busy().is_none() && !model.saving();

            if ui
                .add_enabled(idle, egui::Button::new("Remove the device again"))
                .clicked()
            {
                outcome.actions.extend(model.discard_invite());
            }
        });
    });

    ui.add_space(10.0);
}

fn device(
    ui: &mut egui::Ui,
    model: &mut Model,
    server: &ServerInfo,
    device: &DeviceInfo,
    outcome: &mut Outcome,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(&device.name).strong());
        notice(ui, &device_line(device));
    });

    let asked = model
        .confirming_revoke
        .as_ref()
        .is_some_and(|(asked_server, asked_device)| {
            asked_server == &server.name && asked_device == &device.name
        });

    if asked {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Remove {}? It is cut off, and its invite stops working.",
                device.name
            ));

            if ui.button("Yes, remove").clicked() {
                outcome.actions.extend(model.start(Action::Revoke {
                    server: server.name.clone(),
                    device: device.name.clone(),
                }));
            }

            if ui.button("Keep").clicked() {
                model.confirming_revoke = None;
            }
        });
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.weak(device_facts(device));

            let remove = ui.add_enabled(
                model.busy().is_none(),
                egui::Button::new("Remove…").small().frame(false),
            );

            if remove.clicked() {
                model.confirming_revoke = Some((server.name.clone(), device.name.clone()));
            }
        });
    }
}

fn new_device(ui: &mut egui::Ui, model: &mut Model, server: &ServerInfo, outcome: &mut Outcome) {
    let naming = model
        .adding
        .as_ref()
        .is_some_and(|form| form.server == server.name);

    if !naming {
        let add = ui
            .add_enabled(model.can_add_device(), egui::Button::new("Add a device…"))
            .on_disabled_hover_text(if model.unsaved().is_some() {
                "Save the last invite first"
            } else {
                "One moment…"
            });

        if add.clicked() {
            model.name_device(&server.name);
        }

        return;
    }

    let ready = model.can_add_device();
    let mut add = false;
    let mut cancel = false;

    if let Some(form) = &mut model.adding {
        ui.label("A name for the device:");
        ui.add(
            egui::TextEdit::singleline(&mut form.name)
                .desired_width(f32::INFINITY)
                .hint_text("laptop"),
        );

        // Sending everything through a server that passes nothing on would
        // leave the device with no internet.
        if server.nat {
            ui.checkbox(
                &mut form.full_tunnel,
                "Send all of the device's traffic through this network",
            );
            if form.full_tunnel {
                ui.label("This invite keeps the existing DNS settings and leaves the kill switch off. To set DNS or block traffic if the tunnel drops, use quantunnel invite with --dns and --kill-switch.");
            }
        }

        ui.horizontal_wrapped(|ui| {
            ui.label("It may connect");

            for (lifetime, label) in LIFETIMES {
                ui.selectable_value(&mut form.lifetime, lifetime, label);
            }
        });

        ui.horizontal(|ui| {
            let named = !form.name.trim().is_empty();

            add = ui
                .add_enabled(ready && named, egui::Button::new("Add"))
                .clicked();
            cancel = ui.button("Cancel").clicked();
        });
    }

    if add {
        outcome.actions.extend(model.add_device());
    } else if cancel {
        model.adding = None;
    }
}

fn server(ui: &mut egui::Ui, model: &mut Model, server: &ServerInfo, outcome: &mut Outcome) {
    ui.group(|ui| {
        // As wide as the networks above it, however little it says.
        ui.set_width(ui.available_width());
        ui.label(RichText::new(&server.name).strong().size(16.0));
        notice(ui, &server_line(server));

        let mut facts = Vec::new();

        if let Some(endpoint) = &server.endpoint {
            facts.push(format!("Devices reach it at {endpoint}"));
        }

        if server.nat {
            facts.push("passes traffic on to the internet".to_owned());
        }

        if !facts.is_empty() {
            ui.weak(facts.join(" · "));
        }

        ui.add_space(4.0);

        if server.devices.is_empty() {
            ui.label("No devices yet.");
        }

        for info in &server.devices {
            device(ui, model, server, info, outcome);
        }

        ui.add_space(4.0);
        new_device(ui, model, server, outcome);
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

            unsaved_invite(ui, model, &mut outcome);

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

            let servers = model.servers().to_vec();

            if !servers.is_empty() {
                ui.add_space(14.0);
                ui.heading("Networks this computer runs");
                ui.label("Add a device here, then send it the invite file that is made for it.");

                for info in &servers {
                    server(ui, model, info, &mut outcome);
                }
            }

            ui.add_space(14.0);
            ui.weak("Closing this window does not disconnect.");
        });

    outcome
}

#[cfg(test)]
mod tests;
