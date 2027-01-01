use std::fs;
use std::future::pending;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

use super::control::{group_id_in, is_member_in};
use super::{
    ControlSocket, InviteText, Launcher, Manager, NetworkInfo, NetworkState, Request, Response,
    ServerInfo, group_id, request,
};
use crate::config::Config;
use crate::crypto::identity::PrivateIdentity;
use crate::invite::Invite;
use crate::runtime::key_files::write_identity;
use crate::runtime::status::{PeerReport, StatusReport, TrafficReport};

/// A directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);

        let path = std::env::temp_dir().join(format!(
            "quantunnel-daemon-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));

        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();

        Self(path)
    }

    fn networks(&self) -> PathBuf {
        self.0.join("networks")
    }

    fn runtime(&self) -> PathBuf {
        self.0.join("run")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the tunnels a test starts do instead of touching the host.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Runs until asked to stop, or until the test ends it with an error.
    Runs,
    /// Ends with an error before it has done anything.
    FailsAtOnce,
    /// Runs and answers on its status socket with its peer in this state.
    Reports(&'static str),
    /// Runs until asked to stop, and then ends with an error.
    StopsBadly,
}

/// The test's side of the tunnels a [`Manager`] starts.
#[derive(Clone)]
struct Tunnels {
    behaviour: Arc<Mutex<Behaviour>>,
    launched: Arc<Mutex<Vec<Config>>>,
    /// Ends a tunnel with this error: one for each tunnel that was told to
    /// run, with the name of its network, the most recent last.
    fail: Arc<Mutex<Vec<Failing>>>,
}

/// The name of a network, and what ends its tunnel with an error.
type Failing = (String, oneshot::Sender<String>);

/// The network a tunnel was started for, which its status socket is named
/// after.
fn network_of(config: &Config) -> String {
    config
        .interface
        .status_socket
        .as_deref()
        .and_then(Path::file_stem)
        .and_then(|stem| stem.to_str())
        .expect("no status socket")
        .to_owned()
}

fn report(state: &str) -> StatusReport {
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
            state: state.to_owned(),
            endpoint: Some("203.0.113.10:51820".parse().unwrap()),
            traffic: TrafficReport::default(),
        }],
        server: None,
    }
}

impl Tunnels {
    fn new() -> Self {
        Self {
            behaviour: Arc::new(Mutex::new(Behaviour::Runs)),
            launched: Arc::new(Mutex::new(Vec::new())),
            fail: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn behave(&self, behaviour: Behaviour) {
        *self.behaviour.lock().unwrap() = behaviour;
    }

    fn launched(&self) -> usize {
        self.launched.lock().unwrap().len()
    }

    /// Ends the most recent tunnel.
    fn fail_running(&self, reason: &str) {
        let (_, sender) = self.fail.lock().unwrap().pop().expect("nothing is running");

        sender.send(reason.to_owned()).unwrap();
    }

    /// Ends the most recent tunnel of `network`.
    fn fail_network(&self, network: &str, reason: &str) {
        let mut running = self.fail.lock().unwrap();
        let position = running
            .iter()
            .rposition(|(name, _)| name == network)
            .expect("the network is not running");
        let (_, sender) = running.remove(position);

        sender.send(reason.to_owned()).unwrap();
    }

    /// The interface each tunnel was told to create, in the order they
    /// were started.
    fn interfaces(&self) -> Vec<String> {
        self.launched
            .lock()
            .unwrap()
            .iter()
            .map(|config| config.interface.name.clone())
            .collect()
    }

    fn launcher(&self) -> Launcher {
        let tunnels = self.clone();

        Box::new(move |config, stop| {
            let behaviour = *tunnels.behaviour.lock().unwrap();

            tunnels.launched.lock().unwrap().push(config.clone());

            match behaviour {
                Behaviour::FailsAtOnce => {
                    tokio::spawn(async { Err("could not create the interface".to_owned()) })
                }
                Behaviour::StopsBadly => tokio::spawn(async move {
                    let _ = stop.await;

                    Err("could not remove its routes".to_owned())
                }),
                Behaviour::Runs => {
                    let (fail, failed) = oneshot::channel();

                    tunnels
                        .fail
                        .lock()
                        .unwrap()
                        .push((network_of(&config), fail));

                    tokio::spawn(async move {
                        let failed = async {
                            match failed.await {
                                Ok(reason) => reason,
                                Err(_) => pending().await,
                            }
                        };

                        tokio::select! {
                            _ = stop => Ok(()),
                            reason = failed => Err(reason),
                        }
                    })
                }
                Behaviour::Reports(state) => tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;

                    // What a tunnel's status socket does: one report per
                    // connection.
                    let path = config.interface.status_socket.expect("no status socket");
                    let listener =
                        tokio::net::UnixListener::bind(&path).map_err(|error| error.to_string())?;
                    let answering = async {
                        loop {
                            let (mut stream, _) = listener.accept().await.unwrap();

                            stream
                                .write_all(report(state).to_json().as_bytes())
                                .await
                                .unwrap();
                            stream.shutdown().await.unwrap();
                        }
                    };

                    tokio::select! {
                        _ = stop => Ok(()),
                        () = answering => Ok(()),
                    }
                }),
            }
        })
    }
}

fn manager(directory: &TempDir, tunnels: &Tunnels) -> Manager {
    Manager::new(
        &directory.networks(),
        &directory.runtime(),
        tunnels.launcher(),
    )
}

/// The text of an invite to a network called `network`, which takes all of
/// the device's traffic.
fn invite_text(network: &str) -> InviteText {
    invite_for(network, "10.210.0.2/24", &["0.0.0.0/0"], true)
}

/// The text of an invite to `network` that gives the device `address` and
/// reaches `allowed_ips`; with `full_tunnel` it takes all traffic and has a
/// kill switch.
fn invite_for(network: &str, address: &str, allowed_ips: &[&str], full_tunnel: bool) -> InviteText {
    let invite = Invite {
        network: network.to_owned(),
        name: "laptop".to_owned(),
        address: address.parse().unwrap(),
        address6: None,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        allowed_ips: allowed_ips
            .iter()
            .map(|network| network.parse().unwrap())
            .collect(),
        full_tunnel,
        dns: Vec::new(),
        kill_switch: full_tunnel,
        server: PrivateIdentity::generate().unwrap().public().clone(),
        identity: PrivateIdentity::generate().unwrap(),
    };

    invite.to_text().into()
}

/// Joins `network` as one that carries only its own traffic: the device is
/// `10.<number>.0.2` in `10.<number>.0.0/24`.
async fn join_split(manager: &mut Manager, network: &str, number: u8) {
    let invite = invite_for(
        network,
        &format!("10.{number}.0.2/24"),
        &[&format!("10.{number}.0.0/24")],
        false,
    );

    assert_eq!(
        manager.handle(Request::Join { invite }).await,
        done(network)
    );
}

fn disconnect(network: &str) -> Request {
    Request::Disconnect {
        network: Some(network.to_owned()),
    }
}

async fn status(manager: &mut Manager, network: Option<&str>) -> Response {
    manager
        .handle(Request::Status {
            network: network.map(str::to_owned),
        })
        .await
}

async fn join(manager: &mut Manager, network: &str) {
    let response = manager
        .handle(Request::Join {
            invite: invite_text(network),
        })
        .await;

    assert_eq!(done(network), response);
}

fn done(network: &str) -> Response {
    Response::Done {
        network: Some(network.to_owned()),
    }
}

fn connect(network: &str) -> Request {
    Request::Connect {
        network: network.to_owned(),
    }
}

async fn networks(manager: &mut Manager) -> Vec<NetworkInfo> {
    match manager.handle(Request::Networks).await {
        Response::Networks { networks } => networks,
        other => panic!("expected the networks, got {other:?}"),
    }
}

async fn states(manager: &mut Manager) -> Vec<(String, NetworkState)> {
    networks(manager)
        .await
        .into_iter()
        .map(|network| (network.name, network.state))
        .collect()
}

fn refusal(response: Response) -> String {
    match response {
        Response::Error { message } => message,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[test]
fn requests_and_responses_have_the_documented_shape() {
    let parsed: Request =
        serde_json::from_str(r#"{"command":"connect","network":"office"}"#).unwrap();

    assert_eq!(parsed, connect("office"));
    assert_eq!(
        serde_json::to_string(&Request::Networks).unwrap(),
        r#"{"command":"networks"}"#
    );
    assert_eq!(
        serde_json::to_string(&Response::Done { network: None }).unwrap(),
        r#"{"result":"done"}"#
    );
    assert_eq!(
        serde_json::to_string(&Response::Error {
            message: "no".to_owned()
        })
        .unwrap(),
        r#"{"result":"error","message":"no"}"#
    );
    assert_eq!(
        serde_json::to_string(&NetworkState::Reconnecting).unwrap(),
        r#""reconnecting""#
    );

    // Nothing is guessed at.
    assert!(serde_json::from_str::<Request>(r#"{"command":"reboot"}"#).is_err());
    assert!(serde_json::from_str::<Request>(r#"{"command":"connect"}"#).is_err());
}

#[test]
fn join_keeps_the_existing_json_string_format() {
    let wire = r#"{"command":"join","invite":"sample"}"#;
    let request: Request = serde_json::from_str(wire).unwrap();
    assert_eq!(
        request,
        Request::Join {
            invite: InviteText::new("sample")
        }
    );
    assert_eq!(serde_json::to_string(&request).unwrap(), wire);
}

#[test]
fn a_request_never_prints_its_invite() {
    let printed = format!(
        "{:?}",
        Request::Join {
            invite: InviteText::new("private_key = \"secret\"")
        }
    );

    assert!(!printed.contains("secret"), "{printed}");
}

#[tokio::test]
async fn joined_networks_are_listed_by_name_and_servers_are_not() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    assert!(networks(&mut manager).await.is_empty());

    join(&mut manager, "office").await;
    join(&mut manager, "home").await;

    // A server's configuration in the same directory is not a network this
    // device joined, and a file that does not parse is shown as such.
    let server = PrivateIdentity::generate().unwrap();

    write_identity(
        &server,
        &directory.networks().join("server.key"),
        &directory.networks().join("server.pub"),
    )
    .unwrap();
    fs::write(
        directory.networks().join("hub.toml"),
        "[interface]\nrole = \"server\"\naddress = \"10.9.0.1/24\"\n\
         private_key = \"server.key\"\nlisten = \"0.0.0.0:51820\"\n",
    )
    .unwrap();
    fs::write(
        directory.networks().join("broken.toml"),
        "not toml at all [",
    )
    .unwrap();

    let listed = networks(&mut manager).await;
    let names: Vec<&str> = listed.iter().map(|network| network.name.as_str()).collect();

    assert_eq!(names, ["broken", "home", "office"]);
    assert_eq!(listed[0].state, NetworkState::Invalid);
    assert!(listed[0].error.is_some());

    let office = &listed[2];

    assert_eq!(office.state, NetworkState::Disconnected);
    assert_eq!(office.address.as_deref(), Some("10.210.0.2/24"));
    assert_eq!(office.endpoint, Some("203.0.113.10:51820".parse().unwrap()));
    assert!(office.full_tunnel && office.kill_switch);
    assert_eq!(office.error, None);
}

#[tokio::test]
async fn a_network_that_takes_all_traffic_connects_alone_and_disconnects_cleanly() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;
    join(&mut manager, "home").await;

    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(manager.active(), ["office"]);
    assert_eq!(
        states(&mut manager).await,
        [
            ("home".to_owned(), NetworkState::Disconnected),
            ("office".to_owned(), NetworkState::Connecting),
        ]
    );

    // Asking again changes nothing; asking for another is refused.
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(tunnels.launched(), 1);
    assert!(refusal(manager.handle(connect("home")).await).contains("office is connected"));

    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        done("office")
    );
    assert!(manager.active().is_empty());
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );

    assert_eq!(manager.handle(connect("home")).await, done("home"));
    manager.shutdown().await;
    assert!(manager.active().is_empty());
}

#[tokio::test]
async fn a_tunnel_is_given_a_status_socket_in_the_runtime_directory() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;

    let launched = tunnels.launched.lock().unwrap()[0].clone();

    assert_eq!(
        launched.interface.status_socket,
        Some(directory.runtime().join("office.status"))
    );
    manager.shutdown().await;
}

#[tokio::test]
async fn a_tunnel_that_cannot_start_is_an_error_with_its_reason() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;
    tunnels.behave(Behaviour::FailsAtOnce);

    let message = refusal(manager.handle(connect("office")).await);

    assert!(
        message.contains("could not create the interface"),
        "{message}"
    );
    assert!(manager.active().is_empty());

    let listed = networks(&mut manager).await;

    assert_eq!(listed[0].state, NetworkState::Failed);
    assert_eq!(
        listed[0].error.as_deref(),
        Some("could not create the interface")
    );

    // The next attempt starts clean.
    tunnels.behave(Behaviour::Runs);
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(networks(&mut manager).await[0].error, None);
    manager.shutdown().await;
}

#[tokio::test]
async fn a_tunnel_that_dies_later_is_noticed() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tokio::task::yield_now().await;

    let listed = networks(&mut manager).await;

    // It was connected and nobody disconnected it, so it is not "failed":
    // it is on its way back, and says why it went.
    assert_eq!(listed[0].state, NetworkState::Reconnecting);
    assert_eq!(
        listed[0].error.as_deref(),
        Some("the interface disappeared")
    );
    assert!(manager.active().is_empty());
    assert_eq!(manager.retrying(), ["office"]);

    let Response::Status {
        network: Some(network),
        report: None,
    } = manager.handle(Request::Status { network: None }).await
    else {
        panic!("expected the network that is being reconnected");
    };

    assert_eq!(network.name, "office");
    assert_eq!(network.state, NetworkState::Reconnecting);
}

#[tokio::test]
async fn the_state_comes_from_what_the_tunnel_reports() {
    for (reported, expected) in [
        ("established", NetworkState::Connected),
        ("reconnecting", NetworkState::Reconnecting),
        ("handshaking", NetworkState::Connecting),
    ] {
        let directory = TempDir::new();
        let tunnels = Tunnels::new();
        let mut manager = manager(&directory, &tunnels);

        join(&mut manager, "office").await;
        tunnels.behave(Behaviour::Reports(reported));
        manager.handle(connect("office")).await;

        assert_eq!(
            states(&mut manager).await,
            [("office".to_owned(), expected)]
        );

        let Response::Status { network, report } =
            manager.handle(Request::Status { network: None }).await
        else {
            panic!("expected a status");
        };

        assert_eq!(network.unwrap().state, expected);
        assert_eq!(report.unwrap().peers[0].state, reported);
        manager.shutdown().await;
    }
}

#[tokio::test]
async fn leaving_needs_a_disconnect_first_and_then_removes_the_network() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let leave = || Request::Leave {
        network: "office".to_owned(),
    };

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;

    assert!(refusal(manager.handle(leave()).await).contains("disconnect it before"));
    manager.handle(Request::Disconnect { network: None }).await;
    assert_eq!(manager.handle(leave()).await, done("office"));
    assert!(networks(&mut manager).await.is_empty());
    assert!(!directory.networks().join("office.key").exists());
    assert!(refusal(manager.handle(leave()).await).contains("has not joined"));
}

#[tokio::test]
async fn what_cannot_be_done_is_refused_and_starts_nothing() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;

    // Joining twice never overwrites.
    let again = manager
        .handle(Request::Join {
            invite: invite_text("office"),
        })
        .await;

    assert!(refusal(again).contains("already"));

    let garbage = manager
        .handle(Request::Join {
            invite: InviteText::new("hello"),
        })
        .await;

    assert!(refusal(garbage).contains("not a usable invite"));

    // A name is never a path.
    for name in ["../office", "/etc/passwd", "", ".hidden", "a/b"] {
        refusal(manager.handle(connect(name)).await);
        refusal(
            manager
                .handle(Request::Leave {
                    network: name.to_owned(),
                })
                .await,
        );
    }

    assert!(refusal(manager.handle(connect("nowhere")).await).contains("has not joined"));

    // A key that went missing is found before anything is started.
    fs::remove_file(directory.networks().join("office.key")).unwrap();
    refusal(manager.handle(connect("office")).await);
    assert_eq!(tunnels.launched(), 0);
    assert!(directory.networks().join("office.toml").exists());
}

fn ask(socket: &Path, what: Request) -> tokio::task::JoinHandle<std::io::Result<Response>> {
    let socket = socket.to_owned();

    tokio::task::spawn_blocking(move || request(&socket, &what))
}

#[tokio::test]
async fn the_socket_carries_requests_and_survives_bad_clients() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let path = directory.0.join("control.sock");
    let socket = ControlSocket::bind(&path, None).unwrap();

    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let serving = tokio::spawn(async move {
        socket.serve(&mut manager).await;
    });

    let joined = ask(
        &path,
        Request::Join {
            invite: invite_text("office"),
        },
    );

    assert_eq!(joined.await.unwrap().unwrap(), done("office"));
    assert_eq!(
        ask(&path, connect("office")).await.unwrap().unwrap(),
        done("office")
    );

    // Something that is not a request gets an answer that says so, and the
    // text is not repeated back.
    let mut stream = UnixStream::connect(&path).await.unwrap();
    let mut answer = String::new();

    stream.write_all(b"private_key = secret\n").await.unwrap();
    stream.read_to_string(&mut answer).await.unwrap();
    assert!(answer.contains("not a request"), "{answer}");
    assert!(!answer.contains("secret"), "{answer}");

    // A request without end is cut off.
    let mut stream = UnixStream::connect(&path).await.unwrap();
    let mut answer = String::new();

    let _ = stream.write_all(&vec![b'a'; 70 * 1024]).await;
    let _ = stream.read_to_string(&mut answer).await;
    assert!(answer.is_empty() || answer.contains("too long"), "{answer}");

    // A client that connects and leaves does not stop the next one.
    drop(UnixStream::connect(&path).await.unwrap());

    let Response::Networks { networks } = ask(&path, Request::Networks).await.unwrap().unwrap()
    else {
        panic!("expected the networks");
    };

    assert_eq!(networks[0].state, NetworkState::Connecting);

    serving.abort();
    let _ = serving.await;
    assert!(!path.exists(), "the socket file was left behind");
}

#[tokio::test]
async fn a_socket_for_a_group_admits_by_user_not_by_file_mode() {
    let directory = TempDir::new();
    let path = directory.0.join("control.sock");
    let group = fs::metadata(&directory.0).unwrap().gid();
    let socket = ControlSocket::bind(&path, Some(group)).unwrap();
    let metadata = fs::metadata(socket.path()).unwrap();

    // Anyone may connect; who is answered is decided per connection.
    assert_eq!(metadata.permissions().mode() & 0o777, 0o666);

    // Binding again replaces a stale socket, but never another file.
    drop(socket);
    drop(ControlSocket::bind(&path, None).unwrap());

    let file = directory.0.join("file");

    fs::write(&file, "kept").unwrap();
    assert!(ControlSocket::bind(&file, None).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "kept");
}

#[tokio::test]
async fn a_user_who_is_not_admitted_is_told_so_and_changes_nothing() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let path = directory.0.join("control.sock");
    let asked = Arc::new(Mutex::new(Vec::new()));
    let socket = ControlSocket::bind_strict(&path, {
        let asked = Arc::clone(&asked);

        move |user| {
            asked.lock().unwrap().push(user);
            false
        }
    })
    .unwrap();
    let serving = tokio::spawn(async move {
        socket.serve(&mut manager).await;
    });

    for request in [
        Request::Networks,
        Request::Join {
            invite: invite_text("office"),
        },
        connect("office"),
    ] {
        let Response::Forbidden { message } = ask(&path, request).await.unwrap().unwrap() else {
            panic!("a user who is not admitted was answered");
        };

        assert!(message.contains("not allowed"), "{message}");
    }

    // The kernel said who was asking, and nothing they sent was acted on.
    let own = fs::metadata(&directory.0).unwrap().uid();

    assert_eq!(*asked.lock().unwrap(), [own, own, own]);
    assert!(!directory.networks().join("office.toml").exists());
    assert_eq!(tunnels.launched(), 0);

    serving.abort();
    let _ = serving.await;
}

#[tokio::test]
async fn the_owner_of_a_checked_socket_is_always_admitted() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let path = directory.0.join("control.sock");
    let socket = ControlSocket::bind_checked(&path, |_| false).unwrap();
    let serving = tokio::spawn(async move {
        socket.serve(&mut manager).await;
    });

    assert_eq!(
        ask(&path, Request::Networks).await.unwrap().unwrap(),
        Response::Networks {
            networks: Vec::new()
        }
    );

    serving.abort();
    let _ = serving.await;
}

#[test]
fn membership_is_the_primary_group_or_a_listing_in_the_group_file() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                  bob:x:1001:984::/home/bob:/bin/sh\n\
                  carol:x:1002:1002::/home/carol:/bin/sh\n\
                  al:x:1003:1003::/home/al:/bin/sh\n\
                  broken line\n";
    let groups = "root:x:0:\n\
                  quantunnel:x:984:alice, dave\n\
                  alice:x:1000:\n\
                  others:x:985:carol,al\n\
                  short:x\n";

    assert!(is_member_in(passwd, groups, 1000, 984), "listed by name");
    assert!(is_member_in(passwd, groups, 1001, 984), "primary group");
    assert!(!is_member_in(passwd, groups, 1002, 984), "in another group");
    // A name that is the start of a member's name is not that member.
    assert!(!is_member_in(passwd, groups, 1003, 984));
    assert!(is_member_in(passwd, groups, 1003, 985));
    // Listed in the group, but no such account: nobody is admitted for it.
    assert!(!is_member_in(passwd, groups, 1004, 984));
    assert!(!is_member_in(passwd, groups, 0, 984));
    assert!(!is_member_in("", "", 1000, 984));
}

#[test]
fn a_group_is_a_number_or_a_name() {
    let file = "root:x:0:\nquantunnel:x:984:alice,bob\nbroken\nusers:x:100:\n";

    assert_eq!(group_id_in(file, "quantunnel"), Some(984));
    assert_eq!(group_id_in(file, "root"), Some(0));
    assert_eq!(group_id_in(file, "quant"), None);
    assert_eq!(group_id_in(file, "broken"), None);
    assert_eq!(group_id("1234").unwrap(), 1234);
    assert!(group_id("no-such-group-here").is_err());
}

#[test]
fn nobody_is_listening_is_an_error_not_a_response() {
    let directory = TempDir::new();

    assert!(
        request(
            &directory.0.join("absent.sock"),
            &Request::Status { network: None }
        )
        .is_err()
    );
}

/// A manager that remembers in the test's directory, as a restart would
/// find it.
fn remembering(directory: &TempDir, tunnels: &Tunnels) -> Manager {
    manager(directory, tunnels).remembering(&directory.0.join("state/daemon.json"))
}

#[tokio::test]
async fn a_connection_is_restored_after_a_restart_until_it_is_disconnected() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = remembering(&directory, &tunnels);

    // Nothing to restore the first time.
    assert!(first.restore().await.is_empty());

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    // The daemon stops, as at a reboot: not the person's wish to disconnect.
    first.shutdown().await;
    drop(first);

    let mut second = remembering(&directory, &tunnels);

    assert_eq!(second.restore().await, ["office"]);
    assert_eq!(second.active(), ["office"]);
    assert_eq!(tunnels.launched(), 2);

    // Disconnecting is the person's wish, and it holds across restarts.
    assert_eq!(
        second.handle(Request::Disconnect { network: None }).await,
        done("office")
    );
    drop(second);

    let mut third = remembering(&directory, &tunnels);

    assert!(third.restore().await.is_empty());
    assert!(third.active().is_empty());
    assert_eq!(tunnels.launched(), 2);
}

#[tokio::test]
async fn a_tunnel_that_died_is_still_restored() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = remembering(&directory, &tunnels);

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tokio::task::yield_now().await;
    assert_eq!(states(&mut first).await[0].1, NetworkState::Reconnecting);
    drop(first);

    let mut second = remembering(&directory, &tunnels);

    assert_eq!(second.restore().await, ["office"]);
    second.shutdown().await;
}

#[tokio::test]
async fn what_cannot_be_restored_is_reported_and_never_stops_the_start() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = remembering(&directory, &tunnels);

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    first.shutdown().await;
    drop(first);

    // The tunnel cannot start this time.
    tunnels.behave(Behaviour::FailsAtOnce);

    let mut second = remembering(&directory, &tunnels);

    assert!(second.restore().await.is_empty());

    let listed = networks(&mut second).await;

    // Not given up on: it is tried again while this daemon runs, too.
    assert_eq!(listed[0].state, NetworkState::Reconnecting);
    assert!(listed[0].error.is_some());
    assert_eq!(second.retrying(), ["office"]);
    drop(second);

    // It is tried again at the next start, and works.
    tunnels.behave(Behaviour::Runs);

    let mut third = remembering(&directory, &tunnels);

    assert_eq!(third.restore().await, ["office"]);
    third.handle(Request::Disconnect { network: None }).await;

    // A record that is rubbish, or names something that is not a network,
    // is ignored.
    let state = directory.0.join("state/daemon.json");

    for record in [
        "not json",
        r#"{"connected":"../office"}"#,
        r#"{"connected":"gone"}"#,
        "{}",
    ] {
        fs::write(&state, record).unwrap();

        let mut manager = remembering(&directory, &tunnels);

        assert!(manager.restore().await.is_empty(), "{record}");
        assert!(manager.active().is_empty());
    }
}

#[tokio::test]
async fn leaving_a_remembered_network_forgets_it() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = remembering(&directory, &tunnels);

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    first.shutdown().await;
    first
        .handle(Request::Leave {
            network: "office".to_owned(),
        })
        .await;
    drop(first);

    let launched = tunnels.launched();
    let mut second = remembering(&directory, &tunnels);

    assert!(second.restore().await.is_empty());
    assert_eq!(tunnels.launched(), launched);
    assert_eq!(
        fs::read_to_string(directory.0.join("state/daemon.json")).unwrap(),
        "{}"
    );
}

#[tokio::test]
async fn a_manager_that_does_not_remember_starts_idle() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = manager(&directory, &tunnels);

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    first.shutdown().await;
    drop(first);

    let mut second = manager(&directory, &tunnels);

    assert!(second.restore().await.is_empty());
    assert!(!directory.0.join("state").exists());
}

/// Lets the manager do what it does between requests, once.
async fn tend(manager: &mut Manager) {
    manager.attention().await;
    manager.tend().await;
}

/// How long the manager waits before its next attempt.
async fn pause_before_next_attempt(manager: &mut Manager) -> Duration {
    let before = tokio::time::Instant::now();

    tend(manager).await;

    before.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_ends_by_itself_is_started_again() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = remembering(&directory, &tunnels);

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");

    // Noticed without a request having to arrive.
    tend(&mut manager).await;
    assert!(manager.active().is_empty());
    assert_eq!(manager.retrying(), ["office"]);
    assert_eq!(tunnels.launched(), 1);

    // And started again after the first pause.
    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        Duration::from_secs(1) + super::STARTUP_WAIT
    );
    assert_eq!(manager.active(), ["office"]);
    assert!(manager.retrying().is_empty());
    assert_eq!(tunnels.launched(), 2);

    let listed = networks(&mut manager).await;

    assert_eq!(listed[0].state, NetworkState::Connecting);
    assert_eq!(listed[0].error, None);

    // It is still the remembered network.
    assert_eq!(
        fs::read_to_string(directory.0.join("state/daemon.json")).unwrap(),
        r#"{"connected":["office"]}"#
    );
    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn the_pause_doubles_with_each_failure_up_to_the_longest() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels)
        .with_retry_pauses(Duration::from_secs(2), Duration::from_secs(10));

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    tunnels.behave(Behaviour::FailsAtOnce);
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;

    for expected in [2, 4, 8, 10, 10, 10] {
        assert_eq!(
            pause_before_next_attempt(&mut manager).await,
            Duration::from_secs(expected)
        );
        assert_eq!(manager.retrying(), ["office"]);

        let listed = networks(&mut manager).await;

        assert_eq!(listed[0].state, NetworkState::Reconnecting);
        assert!(
            listed[0]
                .error
                .as_deref()
                .is_some_and(|error| error.contains("could not create the interface")),
            "{:?}",
            listed[0].error
        );
    }

    assert_eq!(tunnels.launched(), 7);

    // A tunnel that starts and soon ends again does not start the pauses
    // over: only one that held does.
    tunnels.behave(Behaviour::Runs);
    tend(&mut manager).await;
    assert_eq!(manager.active(), ["office"]);
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        Duration::from_secs(10) + super::STARTUP_WAIT
    );

    tokio::time::advance(Duration::from_secs(10)).await;
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        Duration::from_secs(2) + super::STARTUP_WAIT
    );
    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn disconnecting_ends_the_attempts() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = remembering(&directory, &tunnels);

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["office"]);

    // The same answer as for a tunnel that was running.
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        done("office")
    );
    assert!(manager.retrying().is_empty());
    assert_eq!(
        states(&mut manager).await,
        [("office".to_owned(), NetworkState::Disconnected)]
    );
    assert_eq!(
        fs::read_to_string(directory.0.join("state/daemon.json")).unwrap(),
        "{}"
    );

    // Nothing is waiting any more.
    let waited = tokio::time::timeout(Duration::from_secs(3600), manager.attention()).await;

    assert!(waited.is_err(), "the manager still had something to do");
    assert_eq!(tunnels.launched(), 1);
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );
}

#[tokio::test(start_paused = true)]
async fn a_network_being_reconnected_is_still_the_one_in_use() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "office").await;
    join(&mut manager, "home").await;
    manager.handle(connect("office")).await;
    tunnels.behave(Behaviour::FailsAtOnce);
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;

    let message = refusal(manager.handle(connect("home")).await);

    assert!(message.contains("office is being reconnected"), "{message}");

    let message = refusal(
        manager
            .handle(Request::Leave {
                network: "office".to_owned(),
            })
            .await,
    );

    assert!(message.contains("office is being reconnected"), "{message}");
    assert_eq!(tunnels.launched(), 1);

    // Asking for it is asking for the next attempt now. One that fails is
    // an error, and the attempts go on.
    let message = refusal(manager.handle(connect("office")).await);

    assert!(
        message.contains("could not create the interface"),
        "{message}"
    );
    assert_eq!(tunnels.launched(), 2);
    assert_eq!(manager.retrying(), ["office"]);
    assert_eq!(
        states(&mut manager).await[1],
        ("office".to_owned(), NetworkState::Reconnecting)
    );

    // One that works ends them.
    tunnels.behave(Behaviour::Runs);
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert!(manager.retrying().is_empty());
    assert_eq!(manager.active(), ["office"]);
    assert_eq!(tunnels.launched(), 3);
    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_network_that_is_gone_is_given_up_and_forgotten() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = remembering(&directory, &tunnels);

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;

    // Removed behind the daemon's back, as `quantunnel leave` would.
    crate::invite::leave(&directory.networks(), "office").unwrap();
    tend(&mut manager).await;

    assert!(manager.retrying().is_empty());
    assert!(manager.active().is_empty());
    assert_eq!(tunnels.launched(), 1);
    assert_eq!(
        fs::read_to_string(directory.0.join("state/daemon.json")).unwrap(),
        "{}"
    );
}

#[tokio::test(start_paused = true)]
async fn stopping_the_manager_ends_the_attempts_and_keeps_the_wish() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut first = remembering(&directory, &tunnels);

    join(&mut first, "office").await;
    first.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tend(&mut first).await;
    first.shutdown().await;
    assert!(first.retrying().is_empty());
    drop(first);

    let mut second = remembering(&directory, &tunnels);

    assert_eq!(second.restore().await, ["office"]);
    second.shutdown().await;
}

#[tokio::test]
async fn a_served_manager_reconnects_without_being_asked() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels)
        .with_retry_pauses(Duration::from_millis(20), Duration::from_millis(20));
    let path = directory.0.join("control.sock");
    let socket = ControlSocket::bind(&path, None).unwrap();

    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;

    let serving = tokio::spawn(async move {
        socket.serve(&mut manager).await;
    });

    tunnels.fail_running("the interface disappeared");

    for _ in 0..200 {
        if tunnels.launched() == 2 {
            break;
        }

        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(tunnels.launched(), 2, "the tunnel was not started again");

    // Requests are answered all the while.
    let Response::Networks { networks } = ask(&path, Request::Networks).await.unwrap().unwrap()
    else {
        panic!("expected the networks");
    };

    assert_eq!(networks[0].state, NetworkState::Connecting);

    serving.abort();
    let _ = serving.await;
}

#[tokio::test(start_paused = true)]
async fn what_a_failed_tunnel_left_is_undone_once_it_is_no_longer_wanted() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let released = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&released);
    let mut manager = manager(&directory, &tunnels).with_release(Box::new(move || {
        count.fetch_add(1, Ordering::Relaxed);

        Ok(true)
    }));
    let released = || released.load(Ordering::Relaxed);

    join(&mut manager, "office").await;

    // A connection that works and is ended on request leaves nothing.
    manager.handle(connect("office")).await;
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        done("office")
    );
    assert_eq!(released(), 0);

    // While the manager tries again, the host stays closed.
    manager.handle(connect("office")).await;
    tunnels.behave(Behaviour::FailsAtOnce);
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;
    tend(&mut manager).await;
    refusal(manager.handle(connect("office")).await);
    assert_eq!(manager.retrying(), ["office"]);
    assert_eq!(released(), 0);

    // Until the person disconnects.
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        done("office")
    );
    assert_eq!(released(), 1);

    // A connection that was asked for and never started is not wanted
    // either.
    refusal(manager.handle(connect("office")).await);
    assert!(manager.retrying().is_empty());
    assert_eq!(released(), 2);

    // A network that disappears while it is being reconnected.
    tunnels.behave(Behaviour::Runs);
    manager.handle(connect("office")).await;
    tunnels.fail_running("the interface disappeared");
    tend(&mut manager).await;
    crate::invite::leave(&directory.networks(), "office").unwrap();
    tend(&mut manager).await;
    assert_eq!(released(), 3);

    // Stopping the manager is not a disconnect.
    manager.shutdown().await;
    assert_eq!(released(), 3);
}

/// Sets up a server called `hub` in the manager's directory, with both
/// kinds of address and a status socket in the test's runtime directory.
fn hub(directory: &TempDir) -> PathBuf {
    let socket = directory.runtime().join("hub.sock");

    fs::create_dir_all(directory.runtime()).unwrap();
    crate::setup::create_server(&crate::setup::ServerSetup {
        directory: directory.networks(),
        name: "hub".to_owned(),
        address: "10.210.0.1/24".parse().unwrap(),
        address6: Some("fd00:210::1/64".parse().unwrap()),
        port: 51820,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        nat: true,
        status_socket: Some(socket.clone()),
    })
    .unwrap();

    socket
}

async fn servers(manager: &mut Manager) -> Vec<ServerInfo> {
    match manager.handle(Request::Servers).await {
        Response::Servers { servers } => servers,
        other => panic!("expected the servers, got {other:?}"),
    }
}

fn invite_to(server: &str, device: &str, full_tunnel: bool) -> Request {
    Request::Invite {
        server: server.to_owned(),
        device: device.to_owned(),
        full_tunnel,
        dns: Vec::new(),
        kill_switch: false,
        expires_in: None,
    }
}

fn revoke_from(server: &str, device: &str) -> Request {
    Request::Revoke {
        server: server.to_owned(),
        device: device.to_owned(),
    }
}

#[test]
fn server_requests_have_the_documented_shape_and_hide_the_invite() {
    let parsed: Request =
        serde_json::from_str(r#"{"command":"invite","server":"hub","device":"laptop"}"#).unwrap();

    // What is left out is off.
    assert_eq!(parsed, invite_to("hub", "laptop", false));
    assert_eq!(
        serde_json::to_string(&Request::Servers).unwrap(),
        r#"{"command":"servers"}"#
    );
    assert_eq!(
        serde_json::to_string(&revoke_from("hub", "laptop")).unwrap(),
        r#"{"command":"revoke","server":"hub","device":"laptop"}"#
    );
    assert!(serde_json::from_str::<Request>(r#"{"command":"invite","server":"hub"}"#).is_err());

    let invited = Response::Invited {
        server: "hub".to_owned(),
        device: super::DeviceInfo {
            name: "laptop".to_owned(),
            addresses: vec!["10.210.0.2".to_owned()],
            connected: false,
            endpoint: None,
            seconds_since_received: None,
            expires: None,
            expired: false,
        },
        invite: InviteText::new("private_key = \"secret\""),
    };
    let text = serde_json::to_string(&invited).unwrap();

    // The invite travels as plain text, and is never printed.
    assert!(text.starts_with(r#"{"result":"invited","server":"hub","device":{"name":"laptop""#));
    assert!(
        text.ends_with(r#""invite":"private_key = \"secret\""}"#),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<Response>(&text).unwrap(), invited);

    let printed = format!("{invited:?}");

    assert!(!printed.contains("secret"), "{printed}");
    assert!(printed.contains("<hidden>"), "{printed}");
}

#[tokio::test]
async fn a_device_is_added_to_a_server_and_removed_through_the_daemon() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    assert!(servers(&mut manager).await.is_empty());

    hub(&directory);
    join(&mut manager, "office").await;

    // The server is listed as one, and the joined network is not.
    let listed = servers(&mut manager).await;

    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "hub");
    assert_eq!(listed[0].address, "10.210.0.1/24");
    assert_eq!(listed[0].address6.as_deref(), Some("fd00:210::1/64"));
    assert_eq!(listed[0].port, 51820);
    assert_eq!(
        listed[0].endpoint,
        Some("203.0.113.10:51820".parse().unwrap())
    );
    assert!(listed[0].nat);
    assert!(!listed[0].running);
    assert!(listed[0].devices.is_empty());
    assert_eq!(
        states(&mut manager).await,
        [("office".to_owned(), NetworkState::Disconnected)]
    );

    let (device, invite) = match manager.handle(invite_to("hub", "laptop", true)).await {
        Response::Invited {
            server,
            device,
            invite,
        } => {
            assert_eq!(server, "hub");
            (device, invite)
        }
        other => panic!("expected an invite, got {other:?}"),
    };

    assert_eq!(device.name, "laptop");
    assert_eq!(device.addresses, ["10.210.0.2", "fd00:210::2"]);
    assert!(!device.connected);

    // The answer is an invite a device can join with.
    let read = Invite::from_text(invite.as_str()).unwrap();

    assert_eq!(read.network, "hub");
    assert_eq!(read.name, "laptop");
    assert_eq!(read.address.to_string(), "10.210.0.2/24");
    assert_eq!(read.endpoint.to_string(), "203.0.113.10:51820");
    assert!(read.full_tunnel);
    assert_eq!(read.allowed_ips.len(), 2);

    // And the server's file knows the device, which is all a running
    // server needs.
    let config = directory.networks().join("hub.toml");

    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("name        = \"laptop\"")
    );
    assert!(directory.networks().join("peers/laptop.pub").exists());
    assert_eq!(servers(&mut manager).await[0].devices, [device]);

    assert_eq!(
        manager.handle(revoke_from("hub", "laptop")).await,
        done("hub")
    );
    assert!(servers(&mut manager).await[0].devices.is_empty());
    assert!(!directory.networks().join("peers/laptop.pub").exists());
    assert!(!fs::read_to_string(&config).unwrap().contains("laptop"));
}

#[tokio::test]
async fn a_running_server_says_which_of_its_devices_are_connected() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let socket = hub(&directory);

    for device in ["laptop", "phone"] {
        assert!(matches!(
            manager.handle(invite_to("hub", device, false)).await,
            Response::Invited { .. }
        ));
    }

    // The server as it would report itself: one device with a session,
    // one that has not been heard from.
    let peer = |name: &str, state: &str, endpoint: Option<&str>, received| PeerReport {
        name: name.to_owned(),
        identity: "01".repeat(32),
        state: state.to_owned(),
        endpoint: endpoint.map(|endpoint| endpoint.parse().unwrap()),
        traffic: TrafficReport {
            seconds_since_received: received,
            ..TrafficReport::default()
        },
    };
    let running = StatusReport {
        role: "server".to_owned(),
        peers: vec![
            peer("laptop", "established", Some("198.51.100.7:40000"), Some(3)),
            peer("phone", "handshaking", None, None),
        ],
        ..report("established")
    };
    // What a server's status socket does: one report per connection.
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let serving = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;

        loop {
            let (mut stream, _) = listener.accept().await.unwrap();

            stream
                .write_all(running.to_json().as_bytes())
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    let listed = servers(&mut manager).await;
    let devices = &listed[0].devices;

    assert!(listed[0].running);
    assert_eq!(devices[0].name, "laptop");
    assert!(devices[0].connected);
    assert_eq!(
        devices[0].endpoint,
        Some("198.51.100.7:40000".parse().unwrap())
    );
    assert_eq!(devices[0].seconds_since_received, Some(3));
    assert_eq!(devices[1].name, "phone");
    assert!(!devices[1].connected);
    assert_eq!(devices[1].endpoint, None);

    // A server that has stopped is listed as before, with nobody connected.
    serving.abort();
    let _ = serving.await;
    let _ = fs::remove_file(&socket);

    let listed = servers(&mut manager).await;

    assert!(!listed[0].running);
    assert_eq!(listed[0].devices.len(), 2);
    assert!(listed[0].devices.iter().all(|device| !device.connected));
}

#[tokio::test]
async fn what_is_not_a_server_or_not_a_device_is_refused_and_changes_nothing() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    hub(&directory);
    join(&mut manager, "office").await;

    let before = fs::read_to_string(directory.networks().join("hub.toml")).unwrap();
    let office = fs::read_to_string(directory.networks().join("office.toml")).unwrap();

    // A network this device joined is not a server to manage.
    assert!(
        refusal(manager.handle(invite_to("office", "laptop", false)).await)
            .contains("not a server this machine runs")
    );
    assert!(
        refusal(manager.handle(revoke_from("office", "server")).await)
            .contains("not a server this machine runs")
    );
    assert!(
        refusal(manager.handle(invite_to("nowhere", "laptop", false)).await)
            .contains("runs no server called")
    );

    // Names are file names: nothing reaches outside the directory.
    for (server, device) in [("../hub", "laptop"), ("hub", "../laptop"), ("hub", "")] {
        let reason = refusal(manager.handle(invite_to(server, device, false)).await);

        assert!(
            reason.contains("may contain only") || reason.contains("must be 1 to"),
            "{reason}"
        );
        refusal(manager.handle(revoke_from(server, device)).await);
    }

    assert!(
        refusal(manager.handle(revoke_from("hub", "laptop")).await)
            .contains("no peer called \"laptop\"")
    );

    // A kill switch needs a full tunnel, and the device is not half added.
    let reason = refusal(
        manager
            .handle(Request::Invite {
                server: "hub".to_owned(),
                device: "laptop".to_owned(),
                full_tunnel: false,
                dns: Vec::new(),
                kill_switch: true,
                expires_in: None,
            })
            .await,
    );

    assert!(reason.contains("full_tunnel"), "{reason}");
    assert_eq!(
        fs::read_to_string(directory.networks().join("hub.toml")).unwrap(),
        before
    );
    assert_eq!(
        fs::read_to_string(directory.networks().join("office.toml")).unwrap(),
        office
    );
    assert!(!directory.networks().join("peers/laptop.pub").exists());

    // The same name twice is refused the second time.
    assert!(matches!(
        manager.handle(invite_to("hub", "laptop", false)).await,
        Response::Invited { .. }
    ));
    assert!(
        refusal(manager.handle(invite_to("hub", "laptop", false)).await)
            .contains("already has a peer called")
    );
    assert_eq!(servers(&mut manager).await[0].devices.len(), 1);
}

#[tokio::test]
async fn a_device_can_be_added_for_a_limited_time() {
    use std::time::SystemTime;

    use crate::config::Expiry;

    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    hub(&directory);

    let mut request = invite_to("hub", "guest", false);

    if let Request::Invite { expires_in, .. } = &mut request {
        *expires_in = Some(3_600);
    }

    // The limit is counted from the daemon's own clock.
    let earliest = Expiry::after(SystemTime::now(), Duration::from_secs(3_600));
    let Response::Invited { device, .. } = manager.handle(request).await else {
        panic!("the device was not added");
    };
    let latest = Expiry::after(SystemTime::now(), Duration::from_secs(3_600));
    let expiry = device.expires.expect("the device has no limit");

    assert!(earliest <= expiry && expiry <= latest, "{expiry}");
    assert!(!device.expired);

    let listed = servers(&mut manager).await;

    assert_eq!(listed[0].devices[0], device);
    assert_eq!(listed[0].devices[0].expires, Some(expiry));
    assert!(!listed[0].devices[0].expired);

    // A device without a limit says nothing about one.
    manager.handle(invite_to("hub", "laptop", false)).await;

    let listed = servers(&mut manager).await;
    let laptop = &listed[0].devices[1];

    assert_eq!((laptop.expires, laptop.expired), (None, false));
    assert!(!serde_json::to_string(laptop).unwrap().contains("expires"));

    // Once the moment has come the device is still listed, and marked.
    let config = directory.networks().join("hub.toml");
    let text = fs::read_to_string(&config).unwrap();
    let written = format!("expires     = {expiry}");

    assert!(text.contains(&written), "{text}");
    fs::write(
        &config,
        text.replace(&written, "expires     = 2020-01-01T00:00:00Z"),
    )
    .unwrap();

    let listed = servers(&mut manager).await;
    let guest = &listed[0].devices[0];

    assert_eq!(guest.name, "guest");
    assert_eq!(guest.expires, Some("2020-01-01T00:00:00Z".parse().unwrap()));
    assert!(guest.expired);

    let json = serde_json::to_string(guest).unwrap();

    assert!(
        json.contains(r#""expires":"2020-01-01T00:00:00Z","expired":true"#),
        "{json}"
    );
}

#[tokio::test]
async fn a_limit_of_no_time_is_refused_and_the_member_is_optional() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    hub(&directory);

    let request: Request = serde_json::from_str(
        r#"{"command":"invite","server":"hub","device":"guest","expires_in":0}"#,
    )
    .unwrap();
    let reason = refusal(manager.handle(request).await);

    assert!(reason.contains("no time at all"), "{reason}");
    assert!(servers(&mut manager).await[0].devices.is_empty());

    let plain: Request =
        serde_json::from_str(r#"{"command":"invite","server":"hub","device":"guest"}"#).unwrap();

    assert_eq!(plain, invite_to("hub", "guest", false));
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("expires_in")
    );

    let limited: Request = serde_json::from_str(
        r#"{"command":"invite","server":"hub","device":"guest","expires_in":86400}"#,
    )
    .unwrap();

    assert!(matches!(
        limited,
        Request::Invite {
            expires_in: Some(86_400),
            ..
        }
    ));
}

#[tokio::test]
async fn networks_that_do_not_overlap_connect_together_each_on_its_own_interface() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    join_split(&mut manager, "cafe", 3).await;

    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(manager.handle(connect("home")).await, done("home"));
    assert_eq!(manager.active(), ["home", "office"]);
    assert_eq!(
        states(&mut manager).await,
        [
            ("cafe".to_owned(), NetworkState::Disconnected),
            ("home".to_owned(), NetworkState::Connecting),
            ("office".to_owned(), NetworkState::Connecting),
        ]
    );

    // Asking again for either changes nothing.
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(manager.handle(connect("home")).await, done("home"));
    assert_eq!(tunnels.launched(), 2);

    // Every joined network names the same interface; the second tunnel
    // was given the next one, and each has a status socket of its own.
    assert_eq!(tunnels.interfaces(), ["qtun0", "qtun1"]);

    let sockets: Vec<String> = tunnels
        .launched
        .lock()
        .unwrap()
        .iter()
        .map(network_of)
        .collect();

    assert_eq!(sockets, ["office", "home"]);

    // A name that has come free is used again, and one in use is not.
    assert_eq!(manager.handle(disconnect("office")).await, done("office"));
    assert_eq!(manager.handle(connect("cafe")).await, done("cafe"));
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(
        tunnels.interfaces(),
        ["qtun0", "qtun1", "qtun0", "qtun2"],
        "home still has qtun1"
    );
    assert_eq!(manager.active(), ["cafe", "home", "office"]);

    manager.shutdown().await;
    assert!(manager.active().is_empty());
}

#[tokio::test]
async fn each_connected_network_has_its_own_state_and_status() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    join_split(&mut manager, "cafe", 3).await;

    tunnels.behave(Behaviour::Reports("handshaking"));
    assert_eq!(manager.handle(connect("home")).await, done("home"));
    tunnels.behave(Behaviour::Reports("established"));
    assert_eq!(manager.handle(connect("office")).await, done("office"));

    assert_eq!(
        states(&mut manager).await,
        [
            ("cafe".to_owned(), NetworkState::Disconnected),
            ("home".to_owned(), NetworkState::Connecting),
            ("office".to_owned(), NetworkState::Connected),
        ]
    );

    // By name, each network answers with what its own tunnel reports.
    for (name, state, reported) in [
        ("home", NetworkState::Connecting, "handshaking"),
        ("office", NetworkState::Connected, "established"),
    ] {
        let Response::Status {
            network: Some(network),
            report: Some(report),
        } = status(&mut manager, Some(name)).await
        else {
            panic!("expected the status of {name}");
        };

        assert_eq!((network.name.as_str(), network.state), (name, state));
        assert_eq!(report.peers[0].state, reported);
    }

    // With no name it is the first by name.
    assert_eq!(
        status(&mut manager, None).await,
        status(&mut manager, Some("home")).await
    );

    // A network that is not connected is described, and has no report.
    let Response::Status {
        network: Some(network),
        report: None,
    } = status(&mut manager, Some("cafe")).await
    else {
        panic!("expected cafe without a report");
    };

    assert_eq!(
        (network.name.as_str(), network.state),
        ("cafe", NetworkState::Disconnected)
    );

    // One that this device has not joined is nothing at all, and a name
    // is never a path.
    assert_eq!(
        status(&mut manager, Some("nowhere")).await,
        Response::Status {
            network: None,
            report: None
        }
    );
    refusal(status(&mut manager, Some("../home")).await);

    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn status_of_a_network_being_reconnected_has_no_report() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;
    tunnels.fail_network("home", "the interface disappeared");
    tend(&mut manager).await;

    let Response::Status {
        network: Some(network),
        report: None,
    } = status(&mut manager, Some("home")).await
    else {
        panic!("expected home without a report");
    };

    assert_eq!(network.state, NetworkState::Reconnecting);
    assert_eq!(network.error.as_deref(), Some("the interface disappeared"));

    // With no name, a network that is running comes before one that is
    // not, whatever their names.
    let Response::Status {
        network: Some(network),
        ..
    } = status(&mut manager, None).await
    else {
        panic!("expected the network that is running");
    };

    assert_eq!(network.name, "office");
    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_network_that_takes_all_traffic_and_another_refuse_each_other() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join(&mut manager, "vpn").await;
    join(&mut manager, "other-vpn").await;
    join_split(&mut manager, "home", 1).await;

    assert_eq!(manager.handle(connect("vpn")).await, done("vpn"));
    assert_eq!(
        refusal(manager.handle(connect("home")).await),
        "vpn is connected and takes all of this device's traffic; disconnect it before \
         connecting home"
    );
    assert_eq!(
        refusal(manager.handle(connect("other-vpn")).await),
        "vpn is connected and takes all of this device's traffic; disconnect it before \
         connecting other-vpn"
    );
    assert_eq!(manager.active(), ["vpn"]);
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        done("vpn")
    );

    // The other way round.
    assert_eq!(manager.handle(connect("home")).await, done("home"));
    assert_eq!(
        refusal(manager.handle(connect("vpn")).await),
        "vpn takes all of this device's traffic and home is connected; disconnect it before \
         connecting vpn"
    );
    assert_eq!(manager.active(), ["home"]);

    // A network that is on its way back is as much in the way.
    tunnels.fail_network("home", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home"]);
    assert_eq!(
        refusal(manager.handle(connect("vpn")).await),
        "vpn takes all of this device's traffic and home is being reconnected; disconnect it \
         before connecting vpn"
    );
    assert_eq!(manager.handle(disconnect("home")).await, done("home"));

    assert_eq!(manager.handle(connect("vpn")).await, done("vpn"));
    tunnels.fail_network("vpn", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(
        refusal(manager.handle(connect("home")).await),
        "vpn is being reconnected and takes all of this device's traffic; disconnect it \
         before connecting home"
    );

    // Nothing was started for a refusal.
    assert_eq!(tunnels.launched(), 3);
    manager.shutdown().await;
}

#[tokio::test]
async fn networks_that_use_the_same_addresses_are_not_connected_together() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let join = |network: &str, address: &str, allowed_ips: &[&str]| Request::Join {
        invite: invite_for(network, address, allowed_ips, false),
    };

    join_split(&mut manager, "home", 1).await;
    // The same network under another name.
    join_split(&mut manager, "twin", 1).await;
    // A network of its own, whose server also sends from part of home's.
    assert_eq!(
        manager
            .handle(join(
                "lab",
                "10.9.0.2/24",
                &["10.9.0.0/24", "10.1.0.128/25"]
            ))
            .await,
        done("lab")
    );
    // One whose server sends from a network that home's lies inside.
    assert_eq!(
        manager
            .handle(join("wide", "10.8.0.2/24", &["10.8.0.0/24", "10.0.0.0/14"]))
            .await,
        done("wide")
    );
    join_split(&mut manager, "office", 2).await;

    assert_eq!(manager.handle(connect("home")).await, done("home"));

    for (network, shared) in [
        ("twin", "10.1.0.0/24"),
        ("lab", "10.1.0.128/25"),
        ("wide", "10.1.0.0/24"),
    ] {
        assert_eq!(
            refusal(manager.handle(connect(network)).await),
            format!(
                "home is connected and uses {shared} too; disconnect it before connecting \
                 {network}"
            )
        );
    }

    assert_eq!(tunnels.launched(), 1);

    // It is the addresses that matter, not the order of asking.
    assert_eq!(manager.handle(disconnect("home")).await, done("home"));
    assert_eq!(manager.handle(connect("lab")).await, done("lab"));
    assert_eq!(
        refusal(manager.handle(connect("home")).await),
        "lab is connected and uses 10.1.0.128/25 too; disconnect it before connecting home"
    );
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    assert_eq!(manager.active(), ["lab", "office"]);
    manager.shutdown().await;
}

#[tokio::test]
async fn disconnecting_by_name_leaves_the_others_and_without_one_stops_them_all() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    for (network, number) in [("home", 1), ("office", 2), ("cafe", 3)] {
        join_split(&mut manager, network, number).await;
        assert_eq!(manager.handle(connect(network)).await, done(network));
    }

    assert_eq!(manager.handle(disconnect("office")).await, done("office"));
    assert_eq!(manager.active(), ["cafe", "home"]);
    assert_eq!(
        states(&mut manager).await,
        [
            ("cafe".to_owned(), NetworkState::Connecting),
            ("home".to_owned(), NetworkState::Connecting),
            ("office".to_owned(), NetworkState::Disconnected),
        ]
    );

    // A network that is not connected, or is not one at all, is nothing to
    // disconnect; a name is never a path.
    for network in ["office", "nowhere"] {
        assert_eq!(
            manager.handle(disconnect(network)).await,
            Response::Done { network: None }
        );
    }

    refusal(manager.handle(disconnect("../home")).await);
    assert_eq!(manager.active(), ["cafe", "home"]);

    // Without a name every network is disconnected, and no one name is
    // the answer.
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );
    assert!(manager.active().is_empty());
    assert!(
        states(&mut manager)
            .await
            .iter()
            .all(|(_, state)| *state == NetworkState::Disconnected)
    );
}

#[tokio::test(start_paused = true)]
async fn disconnecting_everything_includes_a_network_that_is_being_reconnected() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;

    tunnels.fail_network("home", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home"]);
    assert_eq!(manager.active(), ["office"]);

    // One was waiting and one was running: both are disconnected.
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );
    assert!(manager.active().is_empty() && manager.retrying().is_empty());

    let waited = tokio::time::timeout(Duration::from_secs(3600), manager.attention()).await;

    assert!(waited.is_err(), "the manager still had something to do");
    assert_eq!(tunnels.launched(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_ends_by_itself_is_retried_while_the_others_run() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    let second = Duration::from_secs(1);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;

    // Nothing to do while both run.
    let waited = tokio::time::timeout(Duration::from_secs(30), manager.attention()).await;

    assert!(waited.is_err(), "the manager had something to do");

    // The manager wakes for the second tunnel as for the first.
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.active(), ["home"]);
    assert_eq!(manager.retrying(), ["office"]);
    assert_eq!(
        states(&mut manager).await,
        [
            ("home".to_owned(), NetworkState::Connecting),
            ("office".to_owned(), NetworkState::Reconnecting),
        ]
    );

    // It is started again after its pause, with home's tunnel untouched,
    // and takes the interface home does not have.
    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        second + super::STARTUP_WAIT
    );
    assert_eq!(manager.active(), ["home", "office"]);
    assert!(manager.retrying().is_empty());
    assert_eq!(tunnels.launched(), 3);
    assert_eq!(tunnels.interfaces(), ["qtun0", "qtun1", "qtun1"]);

    // And for the first tunnel as for the second.
    tunnels.fail_network("home", "the route was removed");
    tend(&mut manager).await;
    assert_eq!(manager.active(), ["office"]);
    assert_eq!(manager.retrying(), ["home"]);

    // Two networks may be waiting at once, each for its own moment: the
    // manager wakes for the earlier one, and starts only that one.
    tokio::time::advance(Duration::from_millis(400)).await;
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;
    assert!(manager.active().is_empty());
    assert_eq!(manager.retrying(), ["home", "office"]);

    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        Duration::from_millis(600) + super::STARTUP_WAIT
    );
    assert_eq!(manager.active(), ["home"]);
    assert_eq!(manager.retrying(), ["office"]);

    // Office has now failed twice in a row, so its pause is two seconds
    // from when it ended; starting home took up some of that.
    assert_eq!(
        pause_before_next_attempt(&mut manager).await,
        2 * second - Duration::from_millis(600)
    );
    assert_eq!(manager.active(), ["home", "office"]);
    assert_eq!(tunnels.launched(), 5);
    assert_eq!(
        tunnels.interfaces(),
        ["qtun0", "qtun1", "qtun1", "qtun0", "qtun1"]
    );
    manager.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn retries_that_are_due_together_are_all_started() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;

    // Both end before the manager looks, and one look finds both.
    tunnels.fail_network("home", "the route was removed");
    tunnels.fail_network("office", "the interface disappeared");
    tokio::task::yield_now().await;
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home", "office"]);

    let listed = networks(&mut manager).await;

    assert_eq!(listed[0].error.as_deref(), Some("the route was removed"));
    assert_eq!(
        listed[1].error.as_deref(),
        Some("the interface disappeared")
    );

    // One that cannot start does not hold up the other.
    fs::remove_file(directory.networks().join("home.key")).unwrap();
    tend(&mut manager).await;
    assert_eq!(manager.active(), ["office"]);
    assert_eq!(manager.retrying(), ["home"]);
    assert_eq!(tunnels.launched(), 3);
    manager.shutdown().await;
}

#[tokio::test]
async fn every_connected_network_is_remembered_and_restored() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let state = directory.0.join("state/daemon.json");
    let recorded = || fs::read_to_string(&state).unwrap();
    let mut first = remembering(&directory, &tunnels);

    join_split(&mut first, "home", 1).await;
    join_split(&mut first, "office", 2).await;
    join(&mut first, "vpn").await;
    first.handle(connect("office")).await;
    assert_eq!(recorded(), r#"{"connected":["office"]}"#);
    first.handle(connect("home")).await;
    assert_eq!(recorded(), r#"{"connected":["home","office"]}"#);

    // A network that was refused is not remembered.
    refusal(first.handle(connect("vpn")).await);
    assert_eq!(recorded(), r#"{"connected":["home","office"]}"#);

    // The daemon stops, as at a reboot: nothing is forgotten.
    first.shutdown().await;
    assert_eq!(recorded(), r#"{"connected":["home","office"]}"#);
    drop(first);

    let mut second = remembering(&directory, &tunnels);

    assert_eq!(second.restore().await, ["home", "office"]);
    assert_eq!(second.active(), ["home", "office"]);
    assert_eq!(tunnels.launched(), 4);
    assert_eq!(tunnels.interfaces()[2..], ["qtun0", "qtun1"]);

    // Disconnecting one forgets that one.
    assert_eq!(second.handle(disconnect("office")).await, done("office"));
    assert_eq!(recorded(), r#"{"connected":["home"]}"#);
    second.shutdown().await;
    drop(second);

    let mut third = remembering(&directory, &tunnels);

    assert_eq!(third.restore().await, ["home"]);
    third.handle(connect("office")).await;
    assert_eq!(
        third.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );
    assert_eq!(recorded(), "{}");
    drop(third);

    // What a daemon that connected one network at a time wrote is read.
    fs::write(&state, r#"{"connected":"office"}"#).unwrap();

    let mut fourth = remembering(&directory, &tunnels);

    assert_eq!(fourth.restore().await, ["office"]);
    assert_eq!(fourth.active(), ["office"]);

    // And is kept in the new form from the next change on.
    fourth.handle(connect("home")).await;
    assert_eq!(recorded(), r#"{"connected":["home","office"]}"#);
    fourth.shutdown().await;
}

#[tokio::test]
async fn what_is_restored_is_only_what_can_still_be_connected_together() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let state = directory.0.join("state/daemon.json");
    let mut first = remembering(&directory, &tunnels);

    join_split(&mut first, "home", 1).await;
    join_split(&mut first, "office", 2).await;
    join(&mut first, "vpn").await;
    drop(first);

    // A record no daemon would write: names that are not networks, one
    // that is gone, and a network that takes all traffic beside others.
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    fs::write(
        &state,
        r#"{"connected":["../home","gone","home","office","vpn"]}"#,
    )
    .unwrap();

    let mut second = remembering(&directory, &tunnels);

    assert_eq!(second.restore().await, ["home", "office"]);
    assert_eq!(second.active(), ["home", "office"]);
    assert_eq!(
        fs::read_to_string(&state).unwrap(),
        r#"{"connected":["home","office"]}"#
    );

    // One that cannot start does not stop the next from being restored.
    second.shutdown().await;
    drop(second);
    fs::remove_file(directory.networks().join("home.key")).unwrap();

    let mut third = remembering(&directory, &tunnels);

    assert_eq!(third.restore().await, ["office"]);
    assert_eq!(third.active(), ["office"]);
    assert_eq!(third.retrying(), ["home"]);
    assert_eq!(
        fs::read_to_string(&state).unwrap(),
        r#"{"connected":["home","office"]}"#
    );
    third.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn nothing_is_undone_for_one_network_while_another_is_still_wanted() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let released = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&released);
    let mut manager = manager(&directory, &tunnels).with_release(Box::new(move || {
        count.fetch_add(1, Ordering::Relaxed);

        Ok(true)
    }));
    let released = || released.load(Ordering::Relaxed);

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;

    // Office fails and is given up while home runs: what is on the host
    // is home's, and stays.
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.handle(disconnect("office")).await, done("office"));
    assert_eq!(released(), 0);

    // A connection that could not start, beside one that runs.
    tunnels.behave(Behaviour::FailsAtOnce);
    refusal(manager.handle(connect("office")).await);
    assert_eq!(released(), 0);

    // The same while home is only waiting to be tried again.
    tunnels.fail_network("home", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home"]);
    refusal(manager.handle(connect("office")).await);
    assert_eq!(released(), 0);

    // A network that disappears while another is being reconnected.
    tunnels.behave(Behaviour::Runs);
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home", "office"]);
    crate::invite::leave(&directory.networks(), "office").unwrap();
    tokio::time::advance(Duration::from_secs(120)).await;
    tunnels.behave(Behaviour::FailsAtOnce);
    tend(&mut manager).await;
    assert_eq!(manager.retrying(), ["home"]);
    assert_eq!(released(), 0);

    // Once the last one is given up, the host is opened.
    assert_eq!(manager.handle(disconnect("home")).await, done("home"));
    assert_eq!(released(), 1);
}

#[tokio::test(start_paused = true)]
async fn disconnecting_everything_undoes_what_a_failed_tunnel_left() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let released = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&released);
    let mut manager = manager(&directory, &tunnels).with_release(Box::new(move || {
        count.fetch_add(1, Ordering::Relaxed);

        Ok(true)
    }));

    join_split(&mut manager, "home", 1).await;
    join_split(&mut manager, "office", 2).await;
    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;

    // Nothing is wanted afterwards, and one of them had failed: once.
    assert_eq!(
        manager.handle(Request::Disconnect { network: None }).await,
        Response::Done { network: None }
    );
    assert_eq!(released.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn leaving_is_refused_for_each_network_in_use_and_no_other() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = remembering(&directory, &tunnels);
    let leave = |network: &str| Request::Leave {
        network: network.to_owned(),
    };

    for (network, number) in [("home", 1), ("office", 2), ("cafe", 3)] {
        join_split(&mut manager, network, number).await;
    }

    manager.handle(connect("home")).await;
    manager.handle(connect("office")).await;
    tunnels.fail_network("office", "the interface disappeared");
    tend(&mut manager).await;

    assert_eq!(
        refusal(manager.handle(leave("home")).await),
        "home is connected; disconnect it before leaving it"
    );
    assert_eq!(
        refusal(manager.handle(leave("office")).await),
        "office is being reconnected; disconnect it before leaving it"
    );
    assert_eq!(manager.handle(leave("cafe")).await, done("cafe"));
    assert!(directory.networks().join("home.toml").exists());
    assert!(directory.networks().join("office.toml").exists());

    // Disconnected by name, a network can be left while the other runs.
    manager.handle(disconnect("office")).await;
    assert_eq!(manager.handle(leave("office")).await, done("office"));
    assert_eq!(manager.active(), ["home"]);
    assert_eq!(
        fs::read_to_string(directory.0.join("state/daemon.json")).unwrap(),
        r#"{"connected":["home"]}"#
    );
    manager.shutdown().await;
}

#[tokio::test]
async fn a_tunnel_that_stops_badly_is_reported_once_every_tunnel_is_stopped() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let released = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&released);
    let mut manager = manager(&directory, &tunnels).with_release(Box::new(move || {
        count.fetch_add(1, Ordering::Relaxed);

        Ok(true)
    }));
    let released = || released.load(Ordering::Relaxed);

    for (network, number, behaviour) in [
        ("cafe", 3, Behaviour::StopsBadly),
        ("home", 1, Behaviour::StopsBadly),
        ("office", 2, Behaviour::Runs),
    ] {
        join_split(&mut manager, network, number).await;
        tunnels.behave(behaviour);
        assert_eq!(manager.handle(connect(network)).await, done(network));
    }

    // By name: it is disconnected all the same, and what the others have
    // on the host is left alone.
    assert_eq!(
        refusal(manager.handle(disconnect("home")).await),
        "home is disconnected, but stopping it reported: could not remove its routes"
    );
    assert_eq!(manager.active(), ["cafe", "office"]);
    assert_eq!(released(), 0);

    // All of them: the one that stops cleanly is stopped too, and then
    // nothing is wanted any more.
    assert_eq!(
        refusal(manager.handle(Request::Disconnect { network: None }).await),
        "cafe is disconnected, but stopping it reported: could not remove its routes"
    );
    assert!(manager.active().is_empty());
    assert_eq!(released(), 1);
}

#[tokio::test]
async fn a_partial_request_does_not_delay_a_complete_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let directory = TempDir::new();
    let mut manager = manager(&directory, &Tunnels::new());
    let path = directory.0.join("control.sock");
    let socket = ControlSocket::bind(&path, None).unwrap();
    let serving = tokio::spawn(async move { socket.serve(&mut manager).await });

    let mut partial = UnixStream::connect(&path).await.unwrap();
    partial.write_all(b"{").await.unwrap();

    let answer = tokio::time::timeout(Duration::from_secs(1), ask(&path, Request::Networks))
        .await
        .expect("a complete request should not wait for the partial one")
        .unwrap()
        .unwrap();
    assert!(matches!(answer, Response::Networks { .. }));

    partial
        .write_all(b"\"command\":\"networks\"}\n")
        .await
        .unwrap();
    let mut response = String::new();
    partial.read_to_string(&mut response).await.unwrap();
    assert!(matches!(
        serde_json::from_str::<Response>(&response).unwrap(),
        Response::Networks { .. }
    ));
    serving.abort();
}

#[tokio::test]
async fn remembered_networks_are_private_and_ignore_an_existing_temporary_file() {
    let directory = TempDir::new();
    let state = directory.0.join("state/daemon.json");
    let stale = directory.0.join("state/daemon.json.tmp");
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    fs::write(&stale, "unrelated").unwrap();
    let tunnels = Tunnels::new();
    let mut manager = remembering(&directory, &tunnels);
    join(&mut manager, "office").await;
    manager.handle(connect("office")).await;
    assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::read_to_string(stale).unwrap(), "unrelated");
    assert!(super::recall(&state).contains("office"));
    manager.shutdown().await;
}

#[tokio::test]
async fn dropping_control_preserves_a_replacement_socket() {
    let directory = TempDir::new();
    let path = directory.0.join("control.sock");
    let first = ControlSocket::bind_checked(&path, |_| false).unwrap();
    fs::remove_file(&path).unwrap();
    let second = ControlSocket::bind(&path, None).unwrap();
    drop(first);
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
    drop(second);
    assert!(!path.exists());
}

#[test]
fn free_interface_skips_unavailable_names() {
    let unavailable = ["qtun0".to_owned(), "qtun1".to_owned()]
        .into_iter()
        .collect();
    assert_eq!(super::free_interface(&unavailable), "qtun2");
}

#[tokio::test]
async fn local_renewal_paths_reach_the_daemon_launcher() {
    let directory = TempDir::new();
    let tunnels = Tunnels::new();
    let mut manager = manager(&directory, &tunnels);
    join(&mut manager, "office").await;

    let file = directory.networks().join("office.toml");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains("renewal"));
    fs::write(
        &file,
        format!(
            r#"{text}
[client.renewal]
primary = {{ interface = "eth0", up = 1452, down = 1452 }}
auxiliary = {{ interface = "eth1", up = 1452, down = 1452 }}
"#
        ),
    )
    .unwrap();
    assert_eq!(manager.handle(connect("office")).await, done("office"));
    let launched = tunnels.launched.lock().unwrap()[0].clone();
    let crate::config::RoleConfig::Client(client) = launched.role else {
        panic!("expected client")
    };
    let paths = client.renewal.unwrap();
    assert_eq!(paths.primary.interface, "eth0");
    assert_eq!(paths.auxiliary.interface, "eth1");
    assert!(client.kill_switch);
    manager.shutdown().await;
}
