use std::io;

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::daemon::{DeviceInfo, InviteText, NetworkInfo, NetworkState, Response, ServerInfo};
use quantunnel::invite::Invite;
use quantunnel::runtime::StatusReport;
use quantunnel::runtime::status::{PeerReport, TrafficReport};

use super::{
    Action, Daemon, LIFETIMES, Model, Snapshot, Tone, Update, ago, bytes, device_facts,
    device_line, is_running, moment, server_line, state_line,
};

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
        renewal: None,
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

/// A look at a daemon with `networks`, where every running one's tunnel
/// reports `report`.
pub(crate) fn polled(networks: Vec<NetworkInfo>, report: Option<StatusReport>) -> Update {
    let reports = networks
        .iter()
        .filter(|network| is_running(network.state))
        .filter_map(|network| Some((network.name.clone(), report.clone()?)))
        .collect();

    Update::Polled(Ok(Snapshot {
        networks,
        reports,
        ..Snapshot::default()
    }))
}

/// A look at a daemon with `networks`, where the tunnels named in
/// `reports` report what is given for them.
pub(crate) fn polled_each(networks: Vec<NetworkInfo>, reports: &[(&str, StatusReport)]) -> Update {
    Update::Polled(Ok(Snapshot {
        networks,
        reports: reports
            .iter()
            .map(|(name, report)| ((*name).to_owned(), report.clone()))
            .collect(),
        ..Snapshot::default()
    }))
}

fn disconnect(name: &str) -> Action {
    Action::Disconnect(name.to_owned())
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

pub(crate) fn device(name: &str, connected: bool) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        addresses: vec!["10.210.0.2".to_owned(), "fd4c:91e2:7a10::2".to_owned()],
        connected,
        endpoint: connected.then(|| "198.51.100.7:40112".parse().unwrap()),
        seconds_since_received: connected.then_some(3),
        expires: None,
        expired: false,
    }
}

pub(crate) fn server(name: &str, running: bool, devices: Vec<DeviceInfo>) -> ServerInfo {
    ServerInfo {
        name: name.to_owned(),
        address: "10.210.0.1/24".to_owned(),
        address6: Some("fd4c:91e2:7a10::1/64".to_owned()),
        port: 51820,
        endpoint: Some("203.0.113.10:51820".parse().unwrap()),
        nat: true,
        running,
        devices,
    }
}

/// A look at a daemon on a computer that runs `servers` and has joined
/// nothing.
pub(crate) fn serving(servers: Vec<ServerInfo>) -> Update {
    Update::Polled(Ok(Snapshot {
        servers,
        ..Snapshot::default()
    }))
}

/// The daemon's answer to adding `device` to `server`.
pub(crate) fn invited(server: &str, device: &str) -> Result<Response, Daemon> {
    Ok(Response::Invited {
        server: server.to_owned(),
        device: self::device(device, false),
        invite: InviteText::new(invite_text()),
    })
}

pub(crate) fn invite_action(server: &str, device: &str) -> Action {
    Action::Invite {
        server: server.to_owned(),
        device: device.to_owned(),
        full_tunnel: false,
        expires_in: None,
    }
}

/// A model that has just added `phone` to `office` and holds its invite.
pub(crate) fn holding_an_invite() -> Model {
    let mut model = Model::new();

    model.apply(serving(vec![server("office", true, Vec::new())]));
    model.name_device("office");
    model.adding.as_mut().unwrap().name = "phone".to_owned();

    let action = model.add_device().unwrap();

    model.apply(Update::Finished(action, invited("office", "phone")));
    model.apply(serving(vec![server(
        "office",
        true,
        vec![device("phone", false)],
    )]));

    model
}

fn scratch(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "quantunnel-app-model-{name}-{}",
        std::process::id()
    ));

    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();

    path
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
    assert!(model.running().is_empty());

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
        Some(("Cancel", disconnect("office")))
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
        Some(("Disconnect", disconnect("office")))
    );
    assert_eq!(
        button(NetworkState::Connecting),
        Some(("Cancel", disconnect("office")))
    );
    assert_eq!(
        button(NetworkState::Reconnecting),
        Some(("Cancel", disconnect("office")))
    );
    assert_eq!(button(NetworkState::Invalid), None);
}

#[test]
fn any_network_can_be_acted_on_but_only_one_request_at_a_time() {
    let mut model = Model::new();
    let home = network("home", NetworkState::Disconnected);
    let office = network("office", NetworkState::Connected);

    model.apply(polled(vec![home.clone(), office.clone()], None));

    assert!(
        model.button_enabled(),
        "whether home may run beside office is for the service to say"
    );
    assert_eq!(
        model.button(&home),
        Some(("Connect", Action::Connect("home".to_owned())))
    );

    assert_eq!(
        model.start(disconnect("office")),
        Some(disconnect("office"))
    );
    assert_eq!(model.headline().text, "Disconnecting from office…");
    assert!(!model.button_enabled());
    assert_eq!(model.start(Action::Connect("home".to_owned())), None);

    // An answer to something else does not end the wait.
    model.apply(Update::Finished(Action::Leave("x".to_owned()), done()));
    assert!(model.busy().is_some());
    model.apply(Update::Finished(disconnect("home"), done()));
    assert!(model.busy().is_some());

    model.apply(Update::Finished(disconnect("office"), done()));
    assert_eq!(model.busy(), None);
    assert_eq!(model.message(), None);
}

#[test]
fn two_connected_networks_are_both_named_and_each_has_its_own_traffic_and_button() {
    let mut model = Model::new();
    let mut home = network("home", NetworkState::Connected);

    home.full_tunnel = false;

    let mut office = home.clone();

    office.name = "office".to_owned();

    model.apply(polled_each(
        vec![home.clone(), office.clone()],
        &[
            ("home", report(1024, 2048, Some(0))),
            ("office", report(3 * 1024, 4 * 1024, Some(0))),
        ],
    ));

    let headline = model.headline();

    assert_eq!(headline.text, "Connected to home and office");
    assert_eq!(headline.tone, Tone::Good);
    assert_eq!(
        model.running(),
        [&home, &office],
        "in the order they are listed"
    );
    assert_eq!(model.detail(), None, "no one line is true of both");
    assert_eq!(
        model.network_detail(&home).unwrap(),
        "1.0 KiB sent, 2.0 KiB received"
    );
    assert_eq!(
        model.network_detail(&office).unwrap(),
        "3.0 KiB sent, 4.0 KiB received"
    );
    assert_eq!(
        model.button(&home),
        Some(("Disconnect", disconnect("home")))
    );
    assert_eq!(
        model.button(&office),
        Some(("Disconnect", disconnect("office")))
    );

    // Beyond two, names would crowd the line.
    let mut lab = home.clone();

    lab.name = "lab".to_owned();
    model.apply(polled(vec![home, lab, office], None));
    assert_eq!(model.headline().text, "Connected to 3 networks");
}

#[test]
fn a_network_on_its_way_is_the_headline_while_another_is_connected() {
    let mut model = Model::new();
    let office = network("office", NetworkState::Connected);

    for (state, text, detail) in [
        (
            NetworkState::Connecting,
            "Connecting to home…",
            "Waiting for the server to answer. Traffic is blocked until it does.",
        ),
        (
            NetworkState::Reconnecting,
            "Reconnecting to home…",
            "The server has stopped answering. Traffic is blocked until it answers.",
        ),
    ] {
        let home = network("home", state);

        model.apply(polled_each(
            vec![home.clone(), office.clone()],
            &[("office", report(10, 20, Some(0)))],
        ));

        let headline = model.headline();

        assert_eq!(headline.text, text);
        assert_eq!(headline.tone, Tone::Busy);
        assert_eq!(model.detail(), None);
        assert_eq!(model.network_detail(&home).unwrap(), detail);
        assert_eq!(
            model.network_detail(&office).unwrap(),
            "10 B sent, 20 B received. All traffic goes through this network."
        );
        assert_eq!(model.button(&home), Some(("Cancel", disconnect("home"))));
    }

    // Of two on their way the first by name is named, however they are
    // listed.
    model.apply(polled(
        vec![
            network("office", NetworkState::Reconnecting),
            network("home", NetworkState::Connecting),
        ],
        None,
    ));
    assert_eq!(model.headline().text, "Connecting to home…");
}

#[test]
fn a_network_that_is_not_running_has_nothing_under_its_state() {
    let mut model = Model::new();
    let networks: Vec<_> = [
        NetworkState::Disconnected,
        NetworkState::Failed,
        NetworkState::Invalid,
    ]
    .into_iter()
    .map(|state| network("office", state))
    .collect();

    model.apply(polled(networks.clone(), None));

    for network in &networks {
        assert_eq!(model.network_detail(network), None);
    }

    // A connected one whose tunnel has not reported yet has nothing either.
    assert_eq!(
        model.network_detail(&network("office", NetworkState::Connected)),
        None
    );
}

#[test]
fn the_service_s_refusal_of_a_second_network_is_shown_in_its_words() {
    let mut model = Model::new();
    let refusal = "office is connected and takes all of this device's traffic; disconnect it \
                   before connecting home";

    model.apply(polled(
        vec![
            network("home", NetworkState::Disconnected),
            network("office", NetworkState::Connected),
        ],
        None,
    ));

    let connect = model.start(Action::Connect("home".to_owned())).unwrap();

    assert_eq!(model.headline().text, "Connecting to home…");
    model.apply(Update::Finished(
        connect,
        Ok(Response::Error {
            message: refusal.to_owned(),
        }),
    ));

    let message = model.message().unwrap();

    assert_eq!(message.tone, Tone::Bad);
    assert_eq!(message.text, refusal);
    assert_eq!(model.headline().text, "Connected to office");
    assert!(model.button_enabled(), "it can be tried again");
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
        disconnect("office"),
        Ok(Response::Error {
            message: "again".to_owned(),
        }),
    ));
    model.start(disconnect("office"));
    assert_eq!(model.message(), None);
}

#[test]
fn losing_the_daemon_during_a_request_ends_the_wait() {
    let mut model = Model::new();

    model.apply(polled(Vec::new(), None));
    model.start(disconnect("office"));
    model.apply(Update::Finished(
        disconnect("office"),
        Err(Daemon::NotRunning),
    ));

    assert_eq!(model.busy(), None);
    assert_eq!(model.daemon(), &Daemon::NotRunning);
    model.apply(polled(Vec::new(), None));
    let notice = model.message().unwrap();
    assert_eq!(notice.tone, Tone::Bad);
    assert!(notice.text.contains("office"));
}

#[test]
fn only_a_real_invite_is_sent_and_the_pasted_text_is_cleared() {
    let mut model = Model::new();

    model.apply(polled(Vec::new(), None));
    model.invite_text = InviteText::new("hello");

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

    model.invite_text = InviteText::new(text.clone());

    let Some(Action::Join(sent)) = model.join_text(&text) else {
        panic!("a valid invite was not sent");
    };

    assert!(Invite::from_text(sent.as_str()).is_ok());
    assert!(model.invite_text.as_str().is_empty());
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
fn neither_the_model_nor_an_action_prints_the_pasted_invite() {
    let mut model = Model::new();
    model.invite_text = InviteText::new("private_key = secret");
    assert!(!format!("{model:?}").contains("secret"));
    let action = Action::Join(std::mem::take(&mut model.invite_text));
    assert!(model.invite_text.as_str().is_empty());
    let printed = format!("{action:?}");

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

#[test]
fn a_device_is_named_then_added_and_its_invite_is_held() {
    let mut model = Model::new();

    model.apply(serving(vec![server("office", true, Vec::new())]));
    assert_eq!(model.add_device(), None, "nothing has been named");

    model.name_device("office");
    assert_eq!(model.add_device(), None, "a name is needed");

    let form = model.adding.as_mut().unwrap();

    form.name = "  phone ".to_owned();
    form.full_tunnel = true;

    let action = model.add_device().unwrap();

    assert_eq!(
        action,
        Action::Invite {
            server: "office".to_owned(),
            device: "phone".to_owned(),
            full_tunnel: true,
            expires_in: None,
        }
    );
    assert_eq!(model.headline().text, "Adding phone to office…");
    assert!(model.adding.is_some(), "the form stays until the answer");

    model.apply(Update::Finished(action, invited("office", "phone")));

    let unsaved = model.unsaved().unwrap();

    assert_eq!(
        (unsaved.server.as_str(), unsaved.device.as_str()),
        ("office", "phone")
    );
    assert_eq!(unsaved.file_name(), "phone.invite");
    assert_eq!(model.adding, None);
    assert_eq!(model.message(), None);
    assert!(
        !model.can_add_device(),
        "one invite at a time: the last one is not in a file yet"
    );
}

#[test]
fn a_refused_name_keeps_the_form_open() {
    let mut model = Model::new();

    model.apply(serving(vec![server(
        "office",
        true,
        vec![device("phone", true)],
    )]));
    model.name_device("office");
    model.adding.as_mut().unwrap().name = "phone".to_owned();

    let action = model.add_device().unwrap();

    model.apply(Update::Finished(
        action,
        Ok(Response::Error {
            message: "the server already has a peer called \"phone\"".to_owned(),
        }),
    ));

    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert_eq!(model.adding.as_ref().unwrap().name, "phone");
    assert_eq!(model.unsaved(), None);
    assert!(model.can_add_device());
}

#[test]
fn an_invite_is_saved_for_its_owner_alone_and_then_let_go() {
    use std::os::unix::fs::PermissionsExt;

    let directory = scratch("save");
    let path = directory.join("phone.invite");
    let mut model = holding_an_invite();

    let dialog = model.start_saving().unwrap();
    assert_eq!(dialog.file_name, "phone.invite");
    assert!(model.saving());
    assert!(
        model.start_saving().is_none(),
        "the desktop is already asking"
    );

    // The person closed the file window: nothing is lost.
    model.save_invite(dialog, None);
    assert!(!model.saving());
    assert!(model.unsaved().is_some());

    // A file of that name is replaced; the desktop asked about it.
    std::fs::write(&path, "something else").unwrap();
    let dialog = model.start_saving().unwrap();
    model.save_invite(dialog, Some(&path));

    let saved = std::fs::read_to_string(&path).unwrap();

    assert_eq!(Invite::from_text(&saved).unwrap().name, "laptop");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(model.unsaved(), None);
    assert!(!model.saving());

    let message = model.message().unwrap();

    assert_eq!(message.tone, Tone::Good);
    assert!(message.text.contains("phone.invite"), "{}", message.text);
    assert!(message.text.contains("private key"), "{}", message.text);
    assert!(model.can_add_device());

    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn invalid_invite_preserves_the_existing_file_and_can_be_retried() {
    let directory = scratch("invalid-replacement");
    let path = directory.join("phone.invite");
    std::fs::write(&path, "original").unwrap();
    let mut model = holding_an_invite();
    model.unsaved.as_mut().unwrap().text = InviteText::new("invalid");

    let dialog = model.start_saving().unwrap();
    model.save_invite(dialog, Some(&path));

    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert!(model.unsaved().is_some());
    assert!(!model.saving());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn failed_invite_publication_cleans_up_and_replacing_a_link_leaves_its_target_alone() {
    let directory = scratch("invite-publication");
    let path = directory.join("phone.invite");
    std::fs::create_dir(&path).unwrap();
    let mut model = holding_an_invite();
    let dialog = model.start_saving().unwrap();
    model.save_invite(dialog, Some(&path));
    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert!(model.unsaved().is_some());
    assert!(path.is_dir());
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);

    std::fs::remove_dir(&path).unwrap();
    let original = directory.join("original");
    std::fs::write(&original, "unchanged").unwrap();
    std::os::unix::fs::symlink(&original, &path).unwrap();
    let dialog = model.start_saving().unwrap();
    model.save_invite(dialog, Some(&path));
    assert!(model.unsaved().is_none());
    assert!(!path.is_symlink());
    assert_eq!(Invite::load(&path).unwrap().name, "laptop");
    assert_eq!(std::fs::read_to_string(original).unwrap(), "unchanged");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn an_invite_that_could_not_be_saved_is_kept() {
    let directory = scratch("unsaved");
    let mut model = holding_an_invite();

    let dialog = model.start_saving().unwrap();
    model.save_invite(dialog, Some(&directory.join("absent").join("phone.invite")));

    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert!(model.unsaved().is_some());
    assert!(!model.saving());

    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn an_invite_nobody_wants_takes_its_device_with_it() {
    let mut model = holding_an_invite();
    let action = model.discard_invite().unwrap();

    assert_eq!(
        action,
        Action::Revoke {
            server: "office".to_owned(),
            device: "phone".to_owned(),
        }
    );
    assert_eq!(model.headline().text, "Removing phone from office…");
    assert!(model.unsaved().is_some(), "until the device is really gone");

    model.apply(Update::Finished(action, done()));
    assert_eq!(model.unsaved(), None);
    assert_eq!(model.message(), None);
}

#[test]
fn what_is_waiting_follows_what_the_servers_have() {
    // Someone else removed the device: its invite opens nothing now.
    let mut model = holding_an_invite();

    model.confirming_revoke = Some(("office".to_owned(), "phone".to_owned()));
    model.apply(serving(vec![server("office", true, Vec::new())]));
    assert_eq!(model.unsaved(), None);
    assert_eq!(model.confirming_revoke, None);

    // A daemon that lists no servers for a moment says nothing about them.
    let mut model = holding_an_invite();

    model.apply(serving(Vec::new()));
    assert!(model.unsaved().is_some());

    // A form for a server that is gone has nothing to add to.
    let mut model = Model::new();

    model.apply(serving(vec![server("office", true, Vec::new())]));
    model.name_device("office");
    model.apply(serving(Vec::new()));
    assert_eq!(model.adding, None);
}

#[test]
fn a_removal_of_a_device_waits_for_a_second_click_and_any_request_ends_the_wait() {
    let mut model = Model::new();

    model.apply(serving(vec![server(
        "office",
        true,
        vec![device("phone", true)],
    )]));
    model.confirming_revoke = Some(("office".to_owned(), "phone".to_owned()));

    let action = model
        .start(Action::Revoke {
            server: "office".to_owned(),
            device: "phone".to_owned(),
        })
        .unwrap();

    assert_eq!(model.confirming_revoke, None);

    model.apply(Update::Finished(action, done()));
    assert_eq!(model.message(), None, "the list shows that it is gone");
}

#[test]
fn nothing_printed_holds_an_invite() {
    let text = invite_text();
    let secret = text.lines().find(|line| line.len() > 40).unwrap();
    let update = Update::Finished(
        invite_action("office", "phone"),
        Ok(Response::Invited {
            server: "office".to_owned(),
            device: device("phone", false),
            invite: InviteText::new(text.clone()),
        }),
    );

    assert!(!format!("{update:?}").contains(secret));

    let mut model = Model::new();

    model.apply(update);
    assert!(model.unsaved().is_some());
    assert!(!format!("{model:?}").contains(secret));
}

#[test]
fn servers_and_devices_are_described_in_words() {
    assert_eq!(
        server_line(&server("office", false, Vec::new())).text,
        "Not running"
    );
    assert_eq!(
        server_line(&server("office", true, Vec::new())).text,
        "Running"
    );
    assert_eq!(
        server_line(&server("office", true, vec![device("a", true)])).text,
        "Running · its device is connected"
    );
    assert_eq!(
        server_line(&server("office", true, vec![device("a", false)])).text,
        "Running · its device is not connected"
    );
    assert_eq!(
        server_line(&server(
            "office",
            true,
            vec![device("a", true), device("b", false), device("c", true)]
        ))
        .text,
        "Running · 2 of 3 devices connected"
    );

    let connected = device_line(&device("a", true));

    assert_eq!(
        (connected.tone, connected.text.as_str()),
        (Tone::Good, "Connected")
    );
    assert_eq!(device_line(&device("a", false)).text, "Not connected");

    let mut seen = device("a", false);

    seen.seconds_since_received = Some(600);
    assert_eq!(device_line(&seen).text, "Last heard 10 minutes ago");
}

#[test]
fn a_device_s_limit_is_shown_until_its_time_is_up() {
    let mut guest = device("guest", true);

    guest.expires = Some("2026-12-08T14:00:00Z".parse().unwrap());
    assert_eq!(moment(guest.expires.unwrap()), "2026-12-08 14:00 UTC");
    assert_eq!(
        device_facts(&guest),
        "10.210.0.2, fd4c:91e2:7a10::2 · until 2026-12-08 14:00 UTC"
    );
    assert_eq!(device_line(&guest).text, "Connected");

    guest.expired = true;
    guest.connected = false;
    assert_eq!(device_facts(&guest), "10.210.0.2, fd4c:91e2:7a10::2");
    assert_eq!(device_line(&guest).text, "Its time is up");

    assert_eq!(
        device_facts(&device("laptop", true)),
        "10.210.0.2, fd4c:91e2:7a10::2"
    );
}

#[test]
fn a_new_device_can_be_given_a_limited_time() {
    let mut model = Model::new();

    model.apply(serving(vec![server("office", true, Vec::new())]));
    model.name_device("office");

    let form = model.adding.as_mut().unwrap();

    assert_eq!(form.lifetime, None, "it stays unless the person says so");
    form.name = "guest".to_owned();
    form.lifetime = LIFETIMES[1].0;

    assert_eq!(
        model.add_device(),
        Some(Action::Invite {
            server: "office".to_owned(),
            device: "guest".to_owned(),
            full_tunnel: false,
            expires_in: Some(86_400),
        })
    );
}

#[test]
fn external_revocation_blocks_additions_until_the_save_dialog_returns() {
    let directory = scratch("revoked-dialog");
    let path = directory.join("phone.invite");
    std::fs::write(&path, "keep").unwrap();
    let mut model = holding_an_invite();
    let dialog = model.start_saving().unwrap();
    model.apply(serving(vec![server("office", true, Vec::new())]));
    assert!(model.unsaved().is_none());
    assert!(!model.can_add_device());
    model.save_invite(dialog, Some(&path));
    assert!(model.can_add_device());
    assert_eq!(std::fs::read_to_string(path).unwrap(), "keep");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn stale_dialog_cannot_save_or_cancel_a_reissued_invite_with_the_same_name() {
    let directory = scratch("stale-dialog");
    let path = directory.join("phone.invite");
    for choice in [None, Some(path.as_path())] {
        let mut model = holding_an_invite();
        let old = model.start_saving().unwrap();
        model.apply(serving(vec![server("office", true, Vec::new())]));
        model.apply(Update::Finished(
            invite_action("office", "phone"),
            invited("office", "phone"),
        ));
        let current = model.start_saving().unwrap();
        model.save_invite(old, choice);
        assert!(model.saving());
        assert!(model.unsaved().is_some());
        assert!(!path.exists());
        model.save_invite(current, None);
        assert!(!model.saving());
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn busy_join_ignores_later_drops_without_changing_the_notice() {
    let directory = scratch("busy-import");
    let good = directory.join("first.invite");
    std::fs::write(&good, invite_text()).unwrap();
    let mut model = Model::new();
    let action = model.join_file(&good).unwrap();
    assert!(model.join_file(&directory.join("missing")).is_none());
    assert!(model.message().is_none());
    assert_eq!(model.busy(), Some(&action));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn invite_import_rejects_special_files_without_waiting_for_a_writer() {
    use rustix::fs::{CWD, Mode, mkfifoat};
    let directory = scratch("special-import");
    let fifo = directory.join("pipe");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    let mut model = Model::new();
    for path in [
        fifo.as_path(),
        std::path::Path::new("/dev/zero"),
        &directory,
    ] {
        assert!(model.join_file(path).is_none());
        assert!(
            model
                .message()
                .unwrap()
                .text
                .contains("regular invite file")
        );
        assert!(model.busy().is_none());
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn invite_reader_accepts_the_limit_and_stops_after_one_extra_byte() {
    use super::{MAX_INVITE_LENGTH, read_invite_text};
    use std::io::Read;
    let exact = io::repeat(b'a').take(MAX_INVITE_LENGTH);
    assert_eq!(
        read_invite_text(exact).unwrap().len() as u64,
        MAX_INVITE_LENGTH
    );
    let mut growing = io::repeat(b'a').take(MAX_INVITE_LENGTH + 100);
    assert!(
        read_invite_text(&mut growing)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
    assert_eq!(growing.limit(), 99);
    assert!(read_invite_text(&[0xff][..]).is_err());
}

#[test]
fn suggested_invite_names_stay_in_the_selected_directory() {
    for device in ["", "..", "/tmp/device", "../phone", "name\n"] {
        let pending = super::Unsaved {
            server: "office".into(),
            device: device.into(),
            text: InviteText::default(),
        };
        assert_eq!(pending.file_name(), "device.invite");
    }
}
