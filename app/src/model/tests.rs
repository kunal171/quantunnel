use std::io;

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::daemon::{NetworkInfo, NetworkState, Response};
use quantunnel::invite::Invite;
use quantunnel::runtime::StatusReport;
use quantunnel::runtime::status::{PeerReport, TrafficReport};

use super::{Action, Daemon, Model, Snapshot, Tone, Update, ago, bytes, state_line};

pub(crate) fn network(name: &str, state: NetworkState) -> NetworkInfo {
    NetworkInfo {
        name: name.to_owned(),
        state,
        address: Some("10.210.0.2/24".to_owned()),
        endpoint: Some("203.0.113.10:51820".parse().unwrap()),
        full_tunnel: true,
        kill_switch: true,
        error: None,
    }
}

pub(crate) fn report(sent: u64, received: u64, heard: Option<u64>) -> StatusReport {
    StatusReport {
        version: "test".to_owned(),
        role: "client".to_owned(),
        interface: "qtun0".to_owned(),
        identity: "ab".repeat(32),
        listen: "0.0.0.0:40000".parse().unwrap(),
        uptime_seconds: 5,
        peers: vec![PeerReport {
            name: "server".to_owned(),
            identity: "01".repeat(32),
            state: "established".to_owned(),
            endpoint: Some("203.0.113.10:51820".parse().unwrap()),
            traffic: TrafficReport {
                bytes_sent: sent,
                bytes_received: received,
                seconds_since_received: heard,
                ..TrafficReport::default()
            },
        }],
        server: None,
    }
}

pub(crate) fn polled(networks: Vec<NetworkInfo>, report: Option<StatusReport>) -> Update {
    Update::Polled(Ok(Snapshot { networks, report }))
}

pub(crate) fn invite_text() -> String {
    let invite = Invite {
        network: "office".to_owned(),
        name: "laptop".to_owned(),
        address: "10.210.0.2/24".parse().unwrap(),
        address6: None,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        allowed_ips: vec!["10.210.0.0/24".parse().unwrap()],
        full_tunnel: false,
        dns: Vec::new(),
        kill_switch: false,
        server: PrivateIdentity::generate().unwrap().public().clone(),
        identity: PrivateIdentity::generate().unwrap(),
    };

    invite.to_text().to_string()
}

fn done() -> Result<Response, Daemon> {
    Ok(Response::Done { network: None })
}

#[test]
fn the_headline_follows_the_daemon_and_the_running_network() {
    let mut model = Model::new();

    assert_eq!(model.headline().tone, Tone::Busy);
    assert!(model.headline().text.contains("Looking for"));

    model.apply(polled(Vec::new(), None));
    assert_eq!(model.headline().text, "Not connected");
    assert_eq!(model.headline().tone, Tone::Idle);
    assert_eq!(model.detail(), None);

    for (state, tone, text) in [
        (
            NetworkState::Connecting,
            Tone::Busy,
            "Connecting to office…",
        ),
        (NetworkState::Connected, Tone::Good, "Connected to office"),
        (
            NetworkState::Reconnecting,
            Tone::Busy,
            "Reconnecting to office…",
        ),
        (NetworkState::Failed, Tone::Idle, "Not connected"),
    ] {
        model.apply(polled(
            vec![
                network("home", NetworkState::Disconnected),
                network("office", state),
            ],
            None,
        ));

        assert_eq!(model.headline().text, text);
        assert_eq!(model.headline().tone, tone);
    }
}

#[test]
fn the_headline_says_what_is_wrong_with_the_daemon() {
    let mut model = Model::new();

    for (kind, daemon, text) in [
        (
            io::ErrorKind::NotFound,
            Daemon::NotRunning,
            "is not running",
        ),
        (
            io::ErrorKind::ConnectionRefused,
            Daemon::NotRunning,
            "is not running",
        ),
        (
            io::ErrorKind::PermissionDenied,
            Daemon::Forbidden,
            "not allowed",
        ),
    ] {
        let found = Daemon::from_error(&io::Error::from(kind));

        assert_eq!(found, daemon);
        model.apply(Update::Polled(Err(found)));
        assert_eq!(model.headline().tone, Tone::Bad);
        assert!(
            model.headline().text.contains(text),
            "{}",
            model.headline().text
        );
    }

    let other = Daemon::from_error(&io::Error::other("timed out"));

    assert_eq!(other, Daemon::Unreachable("timed out".to_owned()));
}

#[test]
fn what_was_known_is_forgotten_when_the_daemon_goes_away() {
    let mut model = Model::new();

    model.apply(polled(
        vec![network("office", NetworkState::Connected)],
        None,
    ));
    model.apply(Update::Polled(Err(Daemon::NotRunning)));

    assert!(model.networks().is_empty());
    assert_eq!(model.running(), None);

    // And it comes back by itself.
    model.apply(polled(
        vec![network("office", NetworkState::Connected)],
        None,
    ));
    assert_eq!(model.daemon(), &Daemon::Ready);
    assert_eq!(model.headline().text, "Connected to office");
}

#[test]
fn the_detail_line_reports_traffic_and_what_a_kill_switch_is_doing() {
    let mut model = Model::new();

    model.apply(polled(
        vec![network("office", NetworkState::Connected)],
        Some(report(1536, 3 * 1024 * 1024, Some(0))),
    ));
    assert_eq!(
        model.detail().unwrap(),
        "1.5 KiB sent, 3.0 MiB received. All traffic goes through this network."
    );

    model.apply(polled(
        vec![network("office", NetworkState::Connecting)],
        None,
    ));
    assert_eq!(
        model.detail().unwrap(),
        "Waiting for the server to answer. Traffic is blocked until it does."
    );

    model.apply(polled(
        vec![network("office", NetworkState::Reconnecting)],
        Some(report(0, 0, Some(45))),
    ));
    assert_eq!(
        model.detail().unwrap(),
        "The server was last heard 45 seconds ago. Traffic is blocked until it answers."
    );

    // The tunnel itself ended, and the service is starting another.
    let mut restarting = network("office", NetworkState::Reconnecting);

    restarting.error = Some("the interface disappeared".to_owned());
    model.apply(polled(vec![restarting.clone()], None));
    assert_eq!(model.headline().text, "Reconnecting to office…");
    assert_eq!(
        model.detail().unwrap(),
        "The connection stopped and is being started again: the interface disappeared. \
         Traffic is blocked until it is back."
    );
    assert_eq!(
        model.button(&restarting),
        Some(("Cancel", Action::Disconnect))
    );

    restarting.kill_switch = false;
    model.apply(polled(vec![restarting], None));
    assert_eq!(
        model.detail().unwrap(),
        "The connection stopped and is being started again: the interface disappeared."
    );

    let mut plain = network("office", NetworkState::Connecting);

    plain.kill_switch = false;
    model.apply(polled(vec![plain], None));
    assert_eq!(model.detail().unwrap(), "Waiting for the server to answer.");
}

#[test]
fn each_network_has_the_button_its_state_calls_for() {
    let model = Model::new();
    let button = |state| model.button(&network("office", state));

    assert_eq!(
        button(NetworkState::Disconnected),
        Some(("Connect", Action::Connect("office".to_owned())))
    );
    assert_eq!(
        button(NetworkState::Failed),
        Some(("Connect", Action::Connect("office".to_owned())))
    );
    assert_eq!(
        button(NetworkState::Connected),
        Some(("Disconnect", Action::Disconnect))
    );
    assert_eq!(
        button(NetworkState::Connecting),
        Some(("Cancel", Action::Disconnect))
    );
    assert_eq!(
        button(NetworkState::Reconnecting),
        Some(("Cancel", Action::Disconnect))
    );
    assert_eq!(button(NetworkState::Invalid), None);
}

#[test]
fn only_the_running_network_can_be_acted_on_and_only_one_request_at_a_time() {
    let mut model = Model::new();
    let home = network("home", NetworkState::Disconnected);
    let office = network("office", NetworkState::Connected);

    model.apply(polled(vec![home.clone(), office.clone()], None));

    assert!(model.button_enabled(&office));
    assert!(
        !model.button_enabled(&home),
        "a second network would be refused"
    );

    assert_eq!(model.start(Action::Disconnect), Some(Action::Disconnect));
    assert_eq!(model.headline().text, "Disconnecting…");
    assert!(!model.button_enabled(&office));
    assert_eq!(model.start(Action::Connect("home".to_owned())), None);

    // An answer to something else does not end the wait.
    model.apply(Update::Finished(Action::Leave("x".to_owned()), done()));
    assert!(model.busy().is_some());

    model.apply(Update::Finished(Action::Disconnect, done()));
    assert_eq!(model.busy(), None);
    assert_eq!(model.message(), None);
}

#[test]
fn a_refusal_is_shown_until_dismissed_or_the_next_request() {
    let mut model = Model::new();

    model.apply(polled(
        vec![network("office", NetworkState::Disconnected)],
        None,
    ));
    model.start(Action::Connect("office".to_owned()));
    model.apply(Update::Finished(
        Action::Connect("office".to_owned()),
        Ok(Response::Error {
            message: "could not connect office: no permission".to_owned(),
        }),
    ));

    let message = model.message().unwrap().clone();

    assert_eq!(message.tone, Tone::Bad);
    assert_eq!(message.text, "could not connect office: no permission");

    model.dismiss_message();
    assert_eq!(model.message(), None);

    model.apply(Update::Finished(
        Action::Disconnect,
        Ok(Response::Error {
            message: "again".to_owned(),
        }),
    ));
    model.start(Action::Disconnect);
    assert_eq!(model.message(), None);
}

#[test]
fn losing_the_daemon_during_a_request_ends_the_wait() {
    let mut model = Model::new();

    model.apply(polled(Vec::new(), None));
    model.start(Action::Disconnect);
    model.apply(Update::Finished(
        Action::Disconnect,
        Err(Daemon::NotRunning),
    ));

    assert_eq!(model.busy(), None);
    assert_eq!(model.daemon(), &Daemon::NotRunning);
}

#[test]
fn only_a_real_invite_is_sent_and_the_pasted_text_is_cleared() {
    let mut model = Model::new();

    model.apply(polled(Vec::new(), None));
    model.invite_text = "hello".to_owned();

    assert_eq!(model.join_text("hello"), None);
    assert!(
        model
            .message()
            .unwrap()
            .text
            .contains("not a usable invite")
    );
    assert_eq!(model.busy(), None);

    let text = invite_text();

    model.invite_text = text.clone();

    let Some(Action::Join(sent)) = model.join_text(&text) else {
        panic!("a valid invite was not sent");
    };

    assert!(Invite::from_text(&sent).is_ok());
    assert!(model.invite_text.is_empty());
    assert_eq!(model.headline().text, "Joining…");

    model.apply(Update::Finished(
        Action::Join(sent),
        Ok(Response::Done {
            network: Some("office".to_owned()),
        }),
    ));

    let message = model.message().unwrap();

    assert_eq!(message.tone, Tone::Good);
    assert!(message.text.contains("delete the invite file"));
}

#[test]
fn an_invite_file_is_read_and_a_wrong_file_is_explained() {
    let directory = std::env::temp_dir().join(format!("quantunnel-app-{}", std::process::id()));

    std::fs::create_dir_all(&directory).unwrap();

    let good = directory.join("laptop.invite");
    let large = directory.join("large.invite");

    std::fs::write(&good, invite_text()).unwrap();
    std::fs::write(&large, vec![b'a'; 70 * 1024]).unwrap();

    let mut model = Model::new();

    assert_eq!(model.join_file(&directory.join("absent.invite")), None);
    assert!(model.message().unwrap().text.contains("Could not read"));

    assert_eq!(model.join_file(&large), None);
    assert!(model.message().unwrap().text.contains("too large"));

    assert!(matches!(model.join_file(&good), Some(Action::Join(_))));

    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_removal_waiting_for_confirmation_is_dropped_when_the_network_is_gone() {
    let mut model = Model::new();

    model.apply(polled(
        vec![network("office", NetworkState::Disconnected)],
        None,
    ));
    model.confirming_leave = Some("office".to_owned());
    model.apply(polled(
        vec![network("office", NetworkState::Disconnected)],
        None,
    ));
    assert_eq!(model.confirming_leave.as_deref(), Some("office"));

    model.apply(polled(Vec::new(), None));
    assert_eq!(model.confirming_leave, None);
}

#[test]
fn an_action_never_prints_its_invite() {
    let printed = format!("{:?}", Action::Join("private_key = secret".to_owned()));

    assert!(!printed.contains("secret"), "{printed}");
}

#[test]
fn a_failed_or_unusable_network_says_why() {
    let mut failed = network("office", NetworkState::Failed);

    failed.error = Some("the interface disappeared".to_owned());

    let line = state_line(&failed);

    assert_eq!(line.tone, Tone::Bad);
    assert_eq!(line.text, "Could not connect: the interface disappeared");
    assert!(
        state_line(&network("office", NetworkState::Invalid))
            .text
            .contains("cannot be used")
    );
}

#[test]
fn figures_are_written_for_people() {
    assert_eq!(bytes(0), "0 B");
    assert_eq!(bytes(1023), "1023 B");
    assert_eq!(bytes(1024), "1.0 KiB");
    assert_eq!(bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    assert_eq!(bytes(u64::MAX), "16777216.0 TiB");
    assert_eq!(ago(0), "just now");
    assert_eq!(ago(45), "45 seconds ago");
    assert_eq!(ago(600), "10 minutes ago");
    assert_eq!(ago(3 * 3600), "3 hours ago");
}
