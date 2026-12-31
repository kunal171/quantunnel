//! The application's model and worker against a real daemon: a `Manager`
//! on a real control socket, with tunnels that only pretend, so no
//! privileges are needed.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::daemon::{ControlSocket, Launcher, Manager, NetworkState};
use quantunnel::invite::Invite;
use quantunnel::setup::{ServerSetup, create_server};
use quantunnel_app::model::{Action, Daemon, Model, Tone};
use quantunnel_app::worker::{Socket, Worker};

/// A directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("quantunnel-app-{name}-{}", std::process::id()));

        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();

        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Tunnels that run until they are asked to stop.
fn pretend_tunnels() -> Launcher {
    Box::new(|_, stop| {
        tokio::spawn(async move {
            let _ = stop.await;

            Ok(())
        })
    })
}

/// Runs a daemon on `socket` until the returned runtime is dropped.
fn start_daemon(directory: &Path, socket: &Path) -> tokio::runtime::Runtime {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut manager = Manager::new(&directory.join("networks"), directory, pretend_tunnels());
    let socket = {
        let _inside = runtime.enter();

        ControlSocket::bind(socket, None).unwrap()
    };

    runtime.spawn(async move {
        socket.serve(&mut manager).await;
    });

    runtime
}

fn invite_file(directory: &Path) -> PathBuf {
    let invite = Invite {
        network: "office".to_owned(),
        name: "laptop".to_owned(),
        address: "10.210.0.2/24".parse().unwrap(),
        address6: None,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        full_tunnel: true,
        dns: Vec::new(),
        kill_switch: true,
        server: PrivateIdentity::generate().unwrap().public().clone(),
        identity: PrivateIdentity::generate().unwrap(),
    };
    let path = directory.join("laptop.invite");

    invite.save(&path).unwrap();

    path
}

/// What the window does every frame, until `done` or ten seconds.
fn settle(model: &mut Model, worker: &Worker, what: &str, done: impl Fn(&Model) -> bool) {
    let started = Instant::now();

    loop {
        for update in worker.updates() {
            model.apply(update);
        }

        if done(model) {
            return;
        }

        assert!(
            started.elapsed() < Duration::from_secs(10),
            "never happened: {what}; the window says {:?} and {:?}",
            model.headline(),
            model.message()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn perform(model: &mut Model, worker: &Worker, action: Option<Action>) {
    worker.send(action.expect("the model refused to start the action"));
    settle(model, worker, "the request was answered", |model| {
        model.busy().is_none()
    });
}

#[test]
fn the_application_follows_a_network_from_invite_to_removal() {
    let directory = TempDir::new("flow");
    let socket = directory.0.join("control.sock");
    let mut model = Model::new();
    let worker = Worker::start(Socket::new(&socket), || {});

    // Before the daemon exists the window says so, and recovers by itself.
    settle(&mut model, &worker, "the daemon is missed", |model| {
        model.daemon() == &Daemon::NotRunning
    });

    let daemon = start_daemon(&directory.0, &socket);

    settle(&mut model, &worker, "the daemon is found", |model| {
        model.daemon() == &Daemon::Ready
    });
    assert_eq!(model.headline().text, "Not connected");
    assert!(model.networks().is_empty());

    let invite = invite_file(&directory.0);
    let join = model.join_file(&invite);

    perform(&mut model, &worker, join);
    assert_eq!(model.message().unwrap().tone, Tone::Good);
    settle(&mut model, &worker, "the network is listed", |model| {
        model.networks().len() == 1
    });

    let office = model.networks()[0].clone();

    assert_eq!(office.name, "office");
    assert_eq!(office.state, NetworkState::Disconnected);
    assert!(office.full_tunnel && office.kill_switch);

    // Joining the same network twice is refused in the daemon's own words.
    let again = model.join_file(&invite);

    perform(&mut model, &worker, again);
    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert!(model.message().unwrap().text.contains("already"));

    let (label, connect) = model.button(&office).unwrap();

    assert_eq!(label, "Connect");

    let connect = model.start(connect);

    perform(&mut model, &worker, connect);
    settle(&mut model, &worker, "the network is running", |model| {
        !model.running().is_empty()
    });
    // A pretend tunnel never finishes a handshake.
    assert_eq!(model.headline().text, "Connecting to office…");
    assert_eq!(
        model.detail().unwrap(),
        "Waiting for the server to answer. Traffic is blocked until it does."
    );

    let running = model.running()[0].clone();
    let (label, cancel) = model.button(&running).unwrap();

    assert_eq!(label, "Cancel");

    let cancel = model.start(cancel);

    perform(&mut model, &worker, cancel);
    settle(&mut model, &worker, "nothing is running", |model| {
        model.running().is_empty()
    });
    assert_eq!(model.headline().text, "Not connected");

    let leave = model.start(Action::Leave("office".to_owned()));

    perform(&mut model, &worker, leave);
    settle(&mut model, &worker, "the network is gone", |model| {
        model.networks().is_empty()
    });
    assert_eq!(model.message(), None);

    // The daemon goes away: the window notices instead of showing stale news.
    drop(daemon);
    settle(&mut model, &worker, "the daemon is missed again", |model| {
        model.daemon() == &Daemon::NotRunning
    });
}

#[test]
fn the_application_adds_a_device_to_a_server_and_removes_it() {
    let directory = TempDir::new("server");
    let socket = directory.0.join("control.sock");

    create_server(&ServerSetup {
        directory: directory.0.join("networks"),
        name: "hub".to_owned(),
        address: "10.210.0.1/24".parse().unwrap(),
        address6: Some("fd00:210::1/64".parse().unwrap()),
        port: 51820,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        nat: true,
        status_socket: Some(directory.0.join("hub.sock")),
    })
    .unwrap();

    let _daemon = start_daemon(&directory.0, &socket);
    let mut model = Model::new();
    let worker = Worker::start(Socket::new(&socket), || {});

    settle(&mut model, &worker, "the server is listed", |model| {
        model.servers().len() == 1
    });

    let hub = model.servers()[0].clone();

    assert_eq!(hub.name, "hub");
    assert!(!hub.running, "nothing answers on its status socket");
    assert!(hub.nat);
    assert!(hub.devices.is_empty());
    assert!(
        model.networks().is_empty(),
        "a server is not a network to connect"
    );

    model.name_device("hub");
    model.adding.as_mut().unwrap().name = "phone".to_owned();
    model.adding.as_mut().unwrap().full_tunnel = true;

    let add = model.add_device();

    perform(&mut model, &worker, add);
    assert_eq!(model.message(), None);
    settle(&mut model, &worker, "the device is listed", |model| {
        model.servers()[0].devices.len() == 1
    });

    let phone = model.servers()[0].devices[0].clone();

    assert_eq!(phone.name, "phone");
    assert_eq!(phone.addresses, ["10.210.0.2", "fd00:210::2"]);
    assert!(!phone.connected);

    // The invite exists only in the window until it is saved.
    let dialog = model.start_saving().unwrap();
    let file = directory.0.join(&dialog.file_name);

    model.save_invite(dialog, Some(&file));
    assert_eq!(model.message().unwrap().tone, Tone::Good);
    assert_eq!(model.unsaved(), None);

    let invite = Invite::load(&file).unwrap();

    assert_eq!(invite.network, "hub");
    assert_eq!(invite.name, "phone");
    assert!(invite.full_tunnel);
    assert_eq!(invite.endpoint.to_string(), "203.0.113.10:51820");

    // The same name again is refused in the daemon's own words, and the
    // form stays for another.
    model.name_device("hub");
    model.adding.as_mut().unwrap().name = "phone".to_owned();

    let again = model.add_device();

    perform(&mut model, &worker, again);
    assert_eq!(model.message().unwrap().tone, Tone::Bad);
    assert!(model.message().unwrap().text.contains("already"));
    assert!(model.adding.is_some());
    assert_eq!(model.unsaved(), None);

    let remove = model.start(Action::Revoke {
        server: "hub".to_owned(),
        device: "phone".to_owned(),
    });

    perform(&mut model, &worker, remove);
    assert_eq!(model.message(), None);
    settle(&mut model, &worker, "the device is gone", |model| {
        model.servers()[0].devices.is_empty()
    });
}
