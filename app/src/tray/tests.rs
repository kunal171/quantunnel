use quantunnel::daemon::{NetworkInfo, NetworkState, Response};

use super::{Command, Entry, Mood, View, view};
use crate::model::tests::{network, polled, polled_each, report};
use crate::model::{Action, Daemon, Model, Update};

fn showing(networks: Vec<NetworkInfo>) -> Model {
    let mut model = Model::new();

    model.apply(polled(networks, None));

    model
}

fn plain(name: &str, state: NetworkState) -> NetworkInfo {
    NetworkInfo {
        full_tunnel: false,
        kill_switch: false,
        ..network(name, state)
    }
}

/// The buttons of a menu: label, whether it can be clicked, what it asks.
fn buttons(view: &View) -> Vec<(&str, bool, &Command)> {
    view.entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Button {
                label,
                enabled,
                command,
            } => Some((label.as_str(), *enabled, command)),
            _ => None,
        })
        .collect()
}

fn labels(view: &View) -> Vec<&str> {
    view.entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Label(text) => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

const OPEN: (&str, bool, &Command) = ("Open Quantunnel", true, &Command::Open);
const HIDE: (&str, bool, &Command) = ("Hide this icon", true, &Command::Hide);

#[test]
fn before_the_daemon_has_answered_the_icon_is_busy_and_offers_only_the_window() {
    let view = view(&Model::new());

    assert_eq!(view.mood, Mood::Busy);
    assert_eq!(view.title, "Looking for the Quantunnel service…");
    assert_eq!(buttons(&view), [OPEN, HIDE]);
}

#[test]
fn a_daemon_that_is_not_there_is_trouble() {
    let mut model = Model::new();

    model.apply(Update::Polled(Err(Daemon::NotRunning)));

    let view = view(&model);

    assert_eq!(view.mood, Mood::Trouble);
    assert_eq!(view.title, "The Quantunnel service is not running");
    assert_eq!(view.detail, None);
    assert_eq!(buttons(&view), [OPEN, HIDE]);
}

#[test]
fn with_no_networks_the_menu_says_where_to_get_one() {
    let view = view(&showing(Vec::new()));

    assert_eq!(view.mood, Mood::Off);
    assert_eq!(
        labels(&view),
        [
            "Not connected",
            "No networks yet. Open Quantunnel to join one."
        ]
    );
    assert_eq!(buttons(&view), [OPEN, HIDE]);
}

#[test]
fn every_network_can_be_connected_while_none_is() {
    let view = view(&showing(vec![
        plain("home", NetworkState::Disconnected),
        plain("work", NetworkState::Disconnected),
    ]));
    let home = Command::Do(Action::Connect("home".to_owned()));
    let work = Command::Do(Action::Connect("work".to_owned()));

    assert_eq!(view.mood, Mood::Off);
    assert_eq!(view.title, "Not connected");
    assert_eq!(
        buttons(&view),
        [
            ("Connect to home", true, &home),
            ("Connect to work", true, &work),
            OPEN,
            HIDE
        ]
    );
}

#[test]
fn a_connected_network_can_be_disconnected_and_the_others_can_still_be_asked_for() {
    let view = view(&showing(vec![
        plain("home", NetworkState::Disconnected),
        network("work", NetworkState::Connected),
    ]));
    let home = Command::Do(Action::Connect("home".to_owned()));
    let disconnect = Command::Do(Action::Disconnect("work".to_owned()));

    assert_eq!(view.mood, Mood::On);
    assert_eq!(view.title, "Connected to work");
    assert_eq!(
        view.detail.as_deref(),
        Some("All traffic goes through this network")
    );
    // Whether home may run beside work is for the service to say.
    assert_eq!(
        buttons(&view),
        [
            ("Connect to home", true, &home),
            ("Disconnect from work", true, &disconnect),
            OPEN,
            HIDE
        ]
    );
}

#[test]
fn two_connected_networks_are_both_named_and_each_is_disconnected_by_name() {
    let view = view(&showing(vec![
        plain("home", NetworkState::Connected),
        plain("lab", NetworkState::Disconnected),
        plain("work", NetworkState::Connected),
    ]));
    let home = Command::Do(Action::Disconnect("home".to_owned()));
    let lab = Command::Do(Action::Connect("lab".to_owned()));
    let work = Command::Do(Action::Disconnect("work".to_owned()));

    assert_eq!(view.mood, Mood::On);
    assert_eq!(view.title, "Connected to home and work");
    assert_eq!(view.detail, None);
    assert_eq!(labels(&view), ["Connected to home and work"]);
    assert_eq!(
        buttons(&view),
        [
            ("Disconnect from home", true, &home),
            ("Connect to lab", true, &lab),
            ("Disconnect from work", true, &work),
            OPEN,
            HIDE
        ]
    );
}

#[test]
fn one_network_on_its_way_keeps_the_icon_busy_beside_a_connected_one() {
    for (state, title) in [
        (NetworkState::Connecting, "Connecting to home…"),
        (NetworkState::Reconnecting, "Reconnecting to home…"),
    ] {
        let view = view(&showing(vec![
            network("home", state),
            plain("work", NetworkState::Connected),
        ]));
        let home = Command::Do(Action::Disconnect("home".to_owned()));
        let work = Command::Do(Action::Disconnect("work".to_owned()));

        assert_eq!(view.mood, Mood::Busy);
        assert_eq!(view.title, title);
        // "It" would not say which of the two.
        assert_eq!(
            view.detail.as_deref(),
            Some("Traffic is blocked until home is connected")
        );
        assert_eq!(
            buttons(&view)[..2],
            [
                ("Stop connecting to home", true, &home),
                ("Disconnect from work", true, &work),
            ]
        );
    }

    let open = view(&showing(vec![
        plain("home", NetworkState::Connecting),
        network("work", NetworkState::Connected),
    ]));

    assert_eq!(
        open.detail.as_deref(),
        Some("All traffic goes through work")
    );
}

#[test]
fn a_network_on_its_way_can_be_stopped_and_says_when_traffic_is_blocked() {
    for state in [NetworkState::Connecting, NetworkState::Reconnecting] {
        let view = view(&showing(vec![network("work", state)]));

        assert_eq!(view.mood, Mood::Busy);
        assert_eq!(
            view.detail.as_deref(),
            Some("Traffic is blocked until it is connected")
        );
        assert_eq!(
            buttons(&view)[0],
            (
                "Stop connecting to work",
                true,
                &Command::Do(Action::Disconnect("work".to_owned()))
            )
        );
    }

    let open = view(&showing(vec![plain("work", NetworkState::Connecting)]));

    assert_eq!(open.detail, None);
}

#[test]
fn a_failed_network_is_trouble_whatever_else_is_connected() {
    let failed = NetworkInfo {
        error: Some("no permission".to_owned()),
        ..plain("home", NetworkState::Failed)
    };

    for (state, title) in [
        (NetworkState::Connected, "Connected to work"),
        (NetworkState::Connecting, "Connecting to work…"),
    ] {
        let model = showing(vec![failed.clone(), network("work", state)]);
        let view = view(&model);

        assert_eq!(view.mood, Mood::Trouble);
        assert_eq!(view.title, title, "as the window says it");
        assert_eq!(view.detail.as_deref(), Some("Could not connect to home"));
        assert_eq!(
            buttons(&view)[0],
            (
                "Connect to home",
                true,
                &Command::Do(Action::Connect("home".to_owned()))
            )
        );
    }

    // The next try is under way: that is what the icon says.
    let mut model = showing(vec![failed, plain("work", NetworkState::Connected)]);

    model.start(Action::Connect("home".to_owned())).unwrap();

    let trying = view(&model);

    assert_eq!(trying.mood, Mood::Busy);
    assert_eq!(trying.title, "Connecting to home…");
    assert_eq!(trying.detail, None);
}

#[test]
fn a_connection_that_could_not_be_made_is_trouble_until_the_next_try() {
    let failed = NetworkInfo {
        error: Some("no permission".to_owned()),
        ..plain("work", NetworkState::Failed)
    };
    let view = view(&showing(vec![failed]));

    assert_eq!(view.mood, Mood::Trouble);
    assert_eq!(view.title, "Could not connect to work");
    assert_eq!(
        buttons(&view)[0],
        (
            "Connect to work",
            true,
            &Command::Do(Action::Connect("work".to_owned()))
        )
    );
}

#[test]
fn a_network_that_cannot_be_used_is_not_offered() {
    let view = view(&showing(vec![plain("broken", NetworkState::Invalid)]));

    assert_eq!(buttons(&view), [OPEN, HIDE]);
    assert_eq!(
        labels(&view),
        [
            "Not connected",
            "No networks yet. Open Quantunnel to join one."
        ]
    );
}

#[test]
fn nothing_can_be_clicked_twice_while_a_request_is_under_way() {
    let mut model = showing(vec![plain("work", NetworkState::Disconnected)]);
    let connect = Action::Connect("work".to_owned());

    assert_eq!(model.start(connect.clone()), Some(connect.clone()));

    let busy = view(&model);

    assert_eq!(busy.mood, Mood::Busy);
    assert_eq!(busy.title, "Connecting to work…");
    assert!(!buttons(&busy)[0].1);

    model.apply(Update::Finished(
        connect,
        Ok(Response::Done {
            network: Some("work".to_owned()),
        }),
    ));

    assert!(buttons(&view(&model))[0].1);
}

#[test]
fn the_view_does_not_change_while_only_the_traffic_does() {
    let mut model = Model::new();

    model.apply(polled(
        vec![network("work", NetworkState::Connected)],
        Some(report(10, 20, Some(1))),
    ));

    let before = view(&model);

    model.apply(polled(
        vec![network("work", NetworkState::Connected)],
        Some(report(5000, 9000, Some(0))),
    ));

    assert_eq!(view(&model), before);
}

#[test]
fn the_view_of_two_networks_does_not_change_while_only_their_traffic_does() {
    let networks = || {
        vec![
            plain("home", NetworkState::Connected),
            plain("work", NetworkState::Connected),
        ]
    };
    let mut model = Model::new();

    model.apply(polled_each(
        networks(),
        &[
            ("home", report(10, 20, Some(1))),
            ("work", report(30, 40, Some(1))),
        ],
    ));

    let before = view(&model);

    model.apply(polled_each(
        networks(),
        &[
            ("home", report(5000, 9000, Some(0))),
            ("work", report(7000, 8000, Some(0))),
        ],
    ));

    assert_eq!(view(&model), before);
}

#[test]
fn a_refusal_survives_the_following_poll_in_the_menu_and_tooltip() {
    let mut model = showing(Vec::new());
    model.apply(Update::Finished(
        Action::Connect("office".into()),
        Ok(Response::Error {
            message: "Route conflict".into(),
        }),
    ));
    model.apply(polled(Vec::new(), None));
    let shown = view(&model);
    assert_eq!(shown.mood, Mood::Trouble);
    assert_eq!(shown.detail.as_deref(), Some("Route conflict"));
    assert!(
        shown
            .entries
            .contains(&Entry::Label("Route conflict".into()))
    );
}
