use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use quantunnel::daemon::{NetworkState, Response};

use super::draw;
use crate::model::tests::{invite_text, network, polled, report};
use crate::model::{Action, Daemon, Model, Update};

/// A window with nothing behind it: what was asked for is collected.
#[derive(Default)]
struct Screen {
    model: Model,
    actions: Vec<Action>,
    choose_file: bool,
    allow: Option<String>,
}

fn screen(updates: Vec<Update>) -> Harness<'static, Screen> {
    screen_at(updates, 1.0)
}

/// The window with `pixels_per_point` pixels to each of its 440 by 620
/// points.
fn screen_at(updates: Vec<Update>, pixels_per_point: f32) -> Harness<'static, Screen> {
    let mut state = Screen::default();

    for update in updates {
        state.model.apply(update);
    }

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
    assert!(shows(&harness, "sudo usermod -aG quantunnel \"$USER\""));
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
    assert_eq!(harness.state().actions, [Action::Disconnect]);
}

#[test]
fn a_second_network_waits_for_the_first_to_be_disconnected() {
    let mut harness = screen(vec![polled(
        vec![
            network("home", NetworkState::Disconnected),
            network("office", NetworkState::Connecting),
        ],
        None,
    )]);

    harness.get_by_label("Connect").click();
    harness.run_steps(2);
    assert!(harness.state().actions.is_empty());

    click(&mut harness, "Cancel");
    assert_eq!(harness.state().actions, [Action::Disconnect]);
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

    harness.state_mut().model.invite_text = "not an invite".to_owned();
    harness.run_steps(2);
    click(&mut harness, "Join");
    assert!(harness.state().actions.is_empty());
    assert!(
        harness
            .query_by_label_contains("not a usable invite")
            .is_some()
    );

    harness.state_mut().model.invite_text = invite_text();
    harness.run_steps(2);
    click(&mut harness, "Join");
    assert!(matches!(harness.state().actions[..], [Action::Join(_)]));
    assert!(harness.state().model.invite_text.is_empty());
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

    let states: [(&str, Vec<Update>); 5] = [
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
