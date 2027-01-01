use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use quantunnel::daemon::{NetworkState, Response};

use super::draw;
use crate::model::tests::{
    device, holding_an_invite, invite_text, network, polled, polled_each, report, server, serving,
};
#[cfg(feature = "screenshots")]
use crate::model::tests::{invite_action, invited};
use crate::model::{Action, Daemon, Model, SaveDialog, Update};

/// A window with nothing behind it: what was asked for is collected.
#[derive(Default)]
struct Screen {
    model: Model,
    actions: Vec<Action>,
    choose_file: bool,
    allow: Option<String>,
    save_invite: Option<SaveDialog>,
}

fn screen(updates: Vec<Update>) -> Harness<'static, Screen> {
    screen_at(updates, 1.0)
}

/// The window with `pixels_per_point` pixels to each of its 440 by 620
/// points.
fn screen_at(updates: Vec<Update>, pixels_per_point: f32) -> Harness<'static, Screen> {
    let mut model = Model::new();

    for update in updates {
        model.apply(update);
    }

    screen_of(model, pixels_per_point)
}

/// The window drawing `model`.
fn screen_of(model: Model, pixels_per_point: f32) -> Harness<'static, Screen> {
    let state = Screen {
        model,
        ..Screen::default()
    };

    let mut harness = Harness::builder()
        .with_size(eframe::egui::vec2(440.0, 620.0))
        .with_pixels_per_point(pixels_per_point)
        .build_ui_state(
            |ui, state: &mut Screen| {
                let outcome = draw(ui, &mut state.model);

                state.actions.extend(outcome.actions);
                state.choose_file |= outcome.choose_file;

                if outcome.allow.is_some() {
                    state.allow = outcome.allow;
                }

                if outcome.save_invite.is_some() {
                    state.save_invite = outcome.save_invite;
                }
            },
            state,
        );

    // Not `run`: a spinner asks to be redrawn for as long as it is shown.
    harness.run_steps(2);

    harness
}

fn click(harness: &mut Harness<'static, Screen>, label: &str) {
    harness.get_by_label(label).click();
    harness.run_steps(2);
}

fn shows(harness: &Harness<'static, Screen>, label: &str) -> bool {
    harness.query_by_label(label).is_some()
}

#[test]
fn a_daemon_that_is_not_running_is_explained_with_the_command_to_start_it() {
    let harness = screen(vec![Update::Polled(Err(Daemon::NotRunning))]);

    assert!(shows(&harness, "The Quantunnel service is not running"));
    assert!(shows(
        &harness,
        "sudo systemctl enable --now quantunnel-daemon"
    ));
    assert!(!shows(&harness, "Networks"), "nothing else is offered");
    assert!(!shows(&harness, "Choose an invite file…"));
}

#[test]
fn a_user_who_is_not_allowed_can_ask_to_be_with_one_click() {
    let mut harness = screen(vec![Update::Polled(Err(Daemon::Forbidden))]);

    // Without a name there is only the command to copy.
    assert!(shows(&harness, "You are not allowed to use Quantunnel yet"));
    assert!(shows(
        &harness,
        "sudo usermod -aG quantunnel \"$(/usr/bin/id -run)\""
    ));
    assert!(!shows(&harness, "Allow me to use Quantunnel…"));

    harness.state_mut().model.user = Some("alice".to_owned());
    harness.run_steps(2);
    assert!(shows(&harness, "sudo usermod -aG quantunnel alice"));

    click(&mut harness, "Allow me to use Quantunnel…");
    assert_eq!(harness.state().allow.as_deref(), Some("alice"));
    assert!(shows(&harness, "Waiting for the password window…"));
    assert!(
        !shows(&harness, "Allow me to use Quantunnel…"),
        "one password window at a time"
    );

    // The window was dismissed: the reason is shown and the button is back.
    harness.state_mut().model.allowed(Err(
        "The password window was closed, so nothing was changed.".to_owned(),
    ));
    harness.run_steps(2);
    assert!(shows(
        &harness,
        "The password window was closed, so nothing was changed."
    ));
    assert!(shows(&harness, "Allow me to use Quantunnel…"));

    // Allowed: the daemon answers at the next look, and the window follows.
    harness.state_mut().model.allowed(Ok(()));
    harness.state_mut().model.apply(polled(Vec::new(), None));
    harness.run_steps(2);
    assert!(shows(&harness, "Not connected"));
    assert!(!shows(&harness, "Allow me to use Quantunnel…"));
}

#[test]
fn an_empty_daemon_offers_to_add_a_network() {
    let mut harness = screen(vec![polled(Vec::new(), None)]);

    assert!(shows(&harness, "Not connected"));
    assert!(shows(&harness, "None yet. Add your first one below."));

    click(&mut harness, "Choose an invite file…");
    assert!(harness.state().choose_file);
}

#[test]
fn connect_asks_for_the_network_and_says_so() {
    let mut harness = screen(vec![polled(
        vec![network("office", NetworkState::Disconnected)],
        None,
    )]);

    assert!(shows(&harness, "office"));
    click(&mut harness, "Connect");

    assert_eq!(
        harness.state().actions,
        [Action::Connect("office".to_owned())]
    );
    assert!(shows(&harness, "Connecting to office…"));

    // Nothing else can be asked for while that is under way.
    harness.get_by_label("Connect").click();
    harness.run_steps(2);
    assert_eq!(harness.state().actions.len(), 1);
}

#[test]
fn a_connected_network_shows_its_traffic_and_can_be_disconnected() {
    let mut harness = screen(vec![polled(
        vec![network("office", NetworkState::Connected)],
        Some(report(2048, 4096, Some(0))),
    )]);

    assert!(shows(&harness, "Connected to office"));
    assert!(shows(
        &harness,
        "2.0 KiB sent, 4.0 KiB received. All traffic goes through this network."
    ));

    // It cannot be removed while it is connected.
    harness.get_by_label("Remove…").click();
    harness.run_steps(2);
    assert_eq!(harness.state().model.confirming_leave, None);

    click(&mut harness, "Disconnect");
    assert_eq!(
        harness.state().actions,
        [Action::Disconnect("office".to_owned())]
    );
    assert!(shows(&harness, "Disconnecting from office…"));
}

/// Clicks the `index`th of the buttons labelled `label`, top to bottom.
fn click_nth(harness: &mut Harness<'static, Screen>, label: &str, index: usize) {
    harness
        .get_all_by_label(label)
        .nth(index)
        .unwrap_or_else(|| panic!("there are not {} buttons labelled {label}", index + 1))
        .click();
    harness.run_steps(2);
}

/// Two networks that can run side by side: neither takes all traffic.
fn side_by_side(home: NetworkState, office: NetworkState) -> Vec<quantunnel::daemon::NetworkInfo> {
    [("home", home), ("office", office)]
        .into_iter()
        .map(|(name, state)| {
            let mut network = network(name, state);

            network.full_tunnel = false;
            network.kill_switch = false;

            network
        })
        .collect()
}

#[test]
fn two_connected_networks_each_show_their_own_traffic_and_are_disconnected_by_name() {
    let mut harness = screen(vec![polled_each(
        side_by_side(NetworkState::Connected, NetworkState::Connected),
        &[
            ("home", report(1024, 2048, Some(0))),
            ("office", report(3 * 1024, 4 * 1024, Some(0))),
        ],
    )]);

    assert!(shows(&harness, "Connected to home and office"));
    assert!(shows(&harness, "1.0 KiB sent, 2.0 KiB received"));
    assert!(shows(&harness, "3.0 KiB sent, 4.0 KiB received"));
    assert_eq!(harness.get_all_by_label("Disconnect").count(), 2);

    // The lower box is office's.
    click_nth(&mut harness, "Disconnect", 1);
    assert_eq!(
        harness.state().actions,
        [Action::Disconnect("office".to_owned())]
    );
    assert!(shows(&harness, "Disconnecting from office…"));

    // That request is answered, and the upper box is home's.
    let answered = Update::Finished(
        Action::Disconnect("office".to_owned()),
        Ok(Response::Done {
            network: Some("office".to_owned()),
        }),
    );

    harness.state_mut().model.apply(answered);
    harness.run_steps(2);
    click_nth(&mut harness, "Disconnect", 0);
    assert_eq!(
        harness.state().actions[1..],
        [Action::Disconnect("home".to_owned())]
    );
}

#[test]
fn a_network_on_its_way_and_a_connected_one_each_say_how_they_are() {
    let mut harness = screen(vec![polled_each(
        side_by_side(NetworkState::Connecting, NetworkState::Connected),
        &[("office", report(2048, 4096, Some(0)))],
    )]);

    assert!(shows(&harness, "Connecting to home…"));
    assert!(shows(&harness, "Connecting…"));
    assert!(shows(&harness, "Waiting for the server to answer."));
    assert!(shows(&harness, "Connected"));
    assert!(shows(&harness, "2.0 KiB sent, 4.0 KiB received"));

    click(&mut harness, "Cancel");
    assert_eq!(
        harness.state().actions,
        [Action::Disconnect("home".to_owned())]
    );
}

#[test]
fn a_second_network_can_be_asked_for_and_the_service_s_refusal_is_shown() {
    let refusal = "office is connected and takes all of this device's traffic; disconnect it \
                   before connecting home";
    let mut harness = screen(vec![polled(
        vec![
            network("home", NetworkState::Disconnected),
            network("office", NetworkState::Connected),
        ],
        Some(report(2048, 4096, Some(0))),
    )]);

    // The window does not decide which networks go together.
    click(&mut harness, "Connect");
    assert_eq!(
        harness.state().actions,
        [Action::Connect("home".to_owned())]
    );

    let refused = Update::Finished(
        Action::Connect("home".to_owned()),
        Ok(Response::Error {
            message: refusal.to_owned(),
        }),
    );

    harness.state_mut().model.apply(refused);
    harness.run_steps(2);
    assert!(shows(&harness, refusal));
    assert!(shows(&harness, "Connected to office"));

    // And it can be asked for again once the person has made room.
    click(&mut harness, "Connect");
    assert_eq!(harness.state().actions.len(), 2);
    assert!(!shows(&harness, refusal));
}

#[test]
fn removing_a_network_takes_two_clicks() {
    let mut harness = screen(vec![polled(
        vec![network("office", NetworkState::Disconnected)],
        None,
    )]);

    click(&mut harness, "Remove…");
    assert!(shows(
        &harness,
        "Remove office? Its keys are deleted from this computer."
    ));
    assert!(harness.state().actions.is_empty());

    click(&mut harness, "Keep");
    assert!(shows(&harness, "Remove…"));
    assert!(harness.state().actions.is_empty());

    click(&mut harness, "Remove…");
    click(&mut harness, "Yes, remove");
    assert_eq!(
        harness.state().actions,
        [Action::Leave("office".to_owned())]
    );
}

#[test]
fn a_pasted_invite_is_joined_and_anything_else_is_explained() {
    let mut harness = screen(vec![polled(Vec::new(), None)]);

    click(&mut harness, "Paste an invite instead");
    harness.run_steps(8);

    harness.state_mut().model.invite_text = quantunnel::daemon::InviteText::new("not an invite");
    harness.run_steps(2);
    click(&mut harness, "Join");
    assert!(harness.state().actions.is_empty());
    assert!(
        harness
            .query_by_label_contains("not a usable invite")
            .is_some()
    );

    harness.state_mut().model.invite_text = quantunnel::daemon::InviteText::new(invite_text());
    harness.run_steps(2);
    click(&mut harness, "Join");
    assert!(matches!(harness.state().actions[..], [Action::Join(_)]));
    assert!(harness.state().model.invite_text.as_str().is_empty());
}

#[test]
fn a_refusal_from_the_daemon_is_shown_and_can_be_dismissed() {
    let mut harness = screen(vec![
        polled(vec![network("office", NetworkState::Disconnected)], None),
        Update::Finished(
            Action::Connect("office".to_owned()),
            Ok(Response::Error {
                message: "could not connect office: the key file is missing".to_owned(),
            }),
        ),
    ]);

    assert!(shows(
        &harness,
        "could not connect office: the key file is missing"
    ));
    click(&mut harness, "Dismiss");
    assert!(!shows(
        &harness,
        "could not connect office: the key file is missing"
    ));
}

#[test]
fn a_network_that_failed_says_why_and_can_be_tried_again() {
    let mut failed = network("office", NetworkState::Failed);

    failed.error = Some("the interface disappeared".to_owned());

    let mut harness = screen(vec![polled(vec![failed], None)]);

    assert!(shows(
        &harness,
        "Could not connect: the interface disappeared"
    ));
    click(&mut harness, "Connect");
    assert_eq!(
        harness.state().actions,
        [Action::Connect("office".to_owned())]
    );
}

#[test]
fn a_computer_that_runs_no_network_is_not_shown_any() {
    let harness = screen(vec![polled(Vec::new(), None)]);

    assert!(!shows(&harness, "Networks this computer runs"));
    assert!(!shows(&harness, "Add a device…"));
}

#[test]
fn a_network_this_computer_runs_is_shown_with_its_devices() {
    let mut phone = device("phone", false);

    phone.seconds_since_received = Some(600);

    let harness = screen(vec![serving(vec![server(
        "office",
        true,
        vec![device("laptop", true), phone],
    )])]);

    assert!(shows(&harness, "Networks this computer runs"));
    assert!(shows(&harness, "office"));
    assert!(shows(&harness, "Running · 1 of 2 devices connected"));
    assert!(shows(&harness, "laptop"));
    assert!(shows(&harness, "Connected"));
    assert!(shows(&harness, "phone"));
    assert!(shows(&harness, "Last heard 10 minutes ago"));
    assert!(shows(&harness, "Add a device…"));
    // What the person joined is still offered above it.
    assert!(shows(&harness, "Choose an invite file…"));
}

#[test]
fn a_device_is_added_by_naming_it() {
    let mut harness = screen(vec![serving(vec![server("office", true, Vec::new())])]);

    assert!(shows(&harness, "No devices yet."));
    click(&mut harness, "Add a device…");
    assert!(shows(&harness, "A name for the device:"));
    assert!(
        shows(
            &harness,
            "Send all of the device's traffic through this network"
        ),
        "the server passes traffic on, so a device may send everything"
    );
    assert!(!shows(&harness, "Add a device…"));

    // Without a name there is nothing to add.
    click(&mut harness, "Add");
    assert!(harness.state().actions.is_empty());

    harness.state_mut().model.adding.as_mut().unwrap().name = "phone".to_owned();
    harness.run_steps(2);
    click(
        &mut harness,
        "Send all of the device's traffic through this network",
    );
    assert!(shows(
        &harness,
        "This invite keeps the existing DNS settings and leaves the kill switch off. To set DNS or block traffic if the tunnel drops, use quantunnel invite with --dns and --kill-switch."
    ));
    click(&mut harness, "Add");

    assert_eq!(
        harness.state().actions,
        [Action::Invite {
            server: "office".to_owned(),
            device: "phone".to_owned(),
            full_tunnel: true,
            expires_in: None,
        }]
    );
    assert!(shows(&harness, "Adding phone to office…"));
}

#[test]
fn a_device_can_be_added_for_a_week_and_shows_until_when() {
    let mut harness = screen(vec![serving(vec![server("office", true, Vec::new())])]);

    click(&mut harness, "Add a device…");
    assert!(shows(&harness, "It may connect"));
    assert!(shows(&harness, "until I remove it"));

    harness.state_mut().model.adding.as_mut().unwrap().name = "guest".to_owned();
    harness.run_steps(2);
    click(&mut harness, "for a week");
    click(&mut harness, "Add");

    assert_eq!(
        harness.state().actions,
        [Action::Invite {
            server: "office".to_owned(),
            device: "guest".to_owned(),
            full_tunnel: false,
            expires_in: Some(604_800),
        }]
    );

    let mut guest = device("guest", true);

    guest.expires = Some("2026-12-08T14:00:00Z".parse().unwrap());

    let mut ended = device("visitor", false);

    ended.expires = Some("2026-12-01T09:30:00Z".parse().unwrap());
    ended.expired = true;

    let harness = screen(vec![serving(vec![server(
        "office",
        true,
        vec![guest, ended],
    )])]);

    assert!(shows(
        &harness,
        "10.210.0.2, fd4c:91e2:7a10::2 · until 2026-12-08 14:00 UTC"
    ));
    assert!(shows(&harness, "Its time is up"));
}

#[test]
fn naming_a_device_can_be_given_up_and_a_server_that_passes_nothing_on_offers_no_full_tunnel() {
    let mut closed = server("office", true, Vec::new());

    closed.nat = false;

    let mut harness = screen(vec![serving(vec![closed])]);

    click(&mut harness, "Add a device…");
    assert!(!shows(
        &harness,
        "Send all of the device's traffic through this network"
    ));

    click(&mut harness, "Cancel");
    assert!(shows(&harness, "Add a device…"));
    assert!(harness.state().actions.is_empty());
}

#[test]
fn a_new_device_s_invite_is_offered_for_saving_until_it_is_saved() {
    let mut harness = screen_of(holding_an_invite(), 1.0);

    assert!(shows(&harness, "phone was added to office"));
    assert!(harness.state().save_invite.is_none());

    click(&mut harness, "Save the invite file…");
    let dialog = harness.state_mut().save_invite.take().unwrap();
    assert_eq!(dialog.file_name, "phone.invite");
    assert!(shows(&harness, "Waiting for the file window…"));
    assert!(!shows(&harness, "Save the invite file…"));

    // The person closed the file window without choosing.
    harness.state_mut().model.save_invite(dialog, None);
    harness.run_steps(2);
    assert!(shows(&harness, "Save the invite file…"));

    // Another device has to wait for this one's file.
    click(&mut harness, "Add a device…");
    assert!(!shows(&harness, "A name for the device:"));

    click(&mut harness, "Remove the device again");
    assert_eq!(
        harness.state().actions,
        [Action::Revoke {
            server: "office".to_owned(),
            device: "phone".to_owned(),
        }]
    );
}

#[test]
fn removing_a_device_takes_two_clicks() {
    let mut harness = screen(vec![serving(vec![server(
        "office",
        true,
        vec![device("phone", true)],
    )])]);

    click(&mut harness, "Remove…");
    assert!(shows(
        &harness,
        "Remove phone? It is cut off, and its invite stops working."
    ));
    assert!(harness.state().actions.is_empty());

    click(&mut harness, "Keep");
    assert!(shows(&harness, "Remove…"));

    click(&mut harness, "Remove…");
    click(&mut harness, "Yes, remove");
    assert_eq!(
        harness.state().actions,
        [Action::Revoke {
            server: "office".to_owned(),
            device: "phone".to_owned(),
        }]
    );
}

/// Renders the window's main states to PNG files, for the book and for
/// looking at. It needs a graphics adapter, so it runs only when asked:
///
///     QUANTUNNEL_SCREENSHOTS=book/src/images \
///         cargo test -p quantunnel-app --features screenshots screenshots
#[cfg(feature = "screenshots")]
#[test]
fn screenshots() {
    let directory = std::path::PathBuf::from(
        std::env::var_os("QUANTUNNEL_SCREENSHOTS").expect("QUANTUNNEL_SCREENSHOTS is not set"),
    );
    let home = network("home", NetworkState::Disconnected);
    let mut split = home.clone();

    split.full_tunnel = false;
    split.kill_switch = false;
    split.address = Some("10.99.0.4/24".to_owned());
    split.endpoint = Some("198.51.100.20:51820".parse().unwrap());

    let mut phone = device("phone", false);

    phone.addresses = vec!["10.210.0.3".to_owned(), "fd4c:91e2:7a10::3".to_owned()];

    let office = server("office", true, vec![device("laptop", true), phone.clone()]);
    let before = server("office", true, vec![device("laptop", true)]);

    let states: [(&str, Vec<Update>); 7] = [
        ("app-server", vec![serving(vec![office.clone()])]),
        (
            "app-invite",
            vec![
                serving(vec![before]),
                Update::Finished(invite_action("office", "phone"), invited("office", "phone")),
                serving(vec![office]),
            ],
        ),
        (
            "app-connected",
            vec![polled(
                vec![split.clone(), network("office", NetworkState::Connected)],
                Some(report(48_300_000, 912_000_000, Some(0))),
            )],
        ),
        (
            "app-disconnected",
            vec![polled(
                vec![split, network("office", NetworkState::Disconnected)],
                None,
            )],
        ),
        ("app-empty", vec![polled(Vec::new(), None)]),
        (
            "app-no-daemon",
            vec![Update::Polled(Err(Daemon::NotRunning))],
        ),
        (
            "app-not-allowed",
            vec![Update::Polled(Err(Daemon::Forbidden))],
        ),
    ];

    std::fs::create_dir_all(&directory).unwrap();

    for (name, updates) in states {
        // Twice the pixels for the same window, so the image is sharp.
        let mut harness = screen_at(updates, 2.0);

        harness.state_mut().model.user = Some("alice".to_owned());
        harness.run_steps(2);
        harness
            .render()
            .expect("the window could not be rendered")
            .save(directory.join(format!("{name}.png")))
            .unwrap();
    }
}

#[test]
fn daemon_help_names_the_selected_socket() {
    let mut model = Model::new();
    model.socket = Some("/tmp/custom.sock".into());
    model.apply(Update::Polled(Err(Daemon::Unreachable("timed out".into()))));
    let harness = screen_of(model, 1.0);
    assert!(shows(
        &harness,
        "The Quantunnel service at /tmp/custom.sock could not be asked: timed out"
    ));
}
