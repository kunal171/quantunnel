//! The thread that talks to the daemon.
//!
//! A request to the daemon is a blocking round trip, and disconnecting can
//! take seconds. The window must never wait for one, so every request is
//! made here and its answer is sent back as an [`Update`].

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use quantunnel::daemon::{self, NetworkState, Request, Response};

use crate::model::{Action, Daemon, Snapshot, Update, is_running};

/// How often the daemon is asked how things are.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The same while a network is connecting, so the window follows closely.
const EAGER_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// A way to put one request to a daemon.
pub trait Transport: Send + 'static {
    /// Sends `request` and returns the answer; an error means the daemon
    /// could not be reached.
    fn request(&self, request: &Request) -> io::Result<Response>;
}

/// The daemon's Unix socket.
#[derive(Debug, Clone)]
pub struct Socket(PathBuf);

impl Socket {
    /// The daemon listening at `path`.
    pub fn new(path: &Path) -> Self {
        Self(path.to_owned())
    }
}

impl Transport for Socket {
    fn request(&self, request: &Request) -> io::Result<Response> {
        daemon::request(&self.0, request)
    }
}

/// The window's end of the worker thread. Dropping it ends the thread.
#[derive(Debug)]
pub struct Worker {
    actions: Sender<Action>,
    updates: Receiver<Update>,
}

impl Worker {
    /// Starts a worker that talks through `transport` and calls `wake`
    /// whenever there is news, which is how the window knows to redraw.
    pub fn start(transport: impl Transport, wake: impl Fn() + Send + 'static) -> Self {
        let (actions, requested) = mpsc::channel();
        let (send, updates) = mpsc::channel();

        thread::Builder::new()
            .name("daemon".to_owned())
            .spawn(move || run(&transport, &requested, &send, &wake))
            .expect("the system can start a thread");

        Self { actions, updates }
    }

    /// Hands an action to the worker.
    pub fn send(&self, action: Action) {
        // The thread only ends when this value is dropped.
        let _ = self.actions.send(action);
    }

    /// The news that has arrived since the last call, oldest first.
    pub fn updates(&self) -> impl Iterator<Item = Update> + '_ {
        self.updates.try_iter()
    }
}

/// One round trip. A daemon that does not admit this user is as much out
/// of reach as one that is not running.
fn ask(transport: &impl Transport, request: &Request) -> Result<Response, Daemon> {
    match transport.request(request) {
        Ok(Response::Forbidden { .. }) => Err(Daemon::Forbidden),
        Ok(response) => Ok(response),
        Err(error) => Err(Daemon::from_error(&error)),
    }
}

fn as_request(action: &Action) -> Request {
    match action {
        Action::Connect(network) => Request::Connect {
            network: network.clone(),
        },
        Action::Disconnect(network) => Request::Disconnect {
            network: Some(network.clone()),
        },
        Action::Join(invite) => Request::Join {
            invite: invite.clone(),
        },
        Action::Leave(network) => Request::Leave {
            network: network.clone(),
        },
        Action::Invite {
            server,
            device,
            full_tunnel,
            expires_in,
        } => Request::Invite {
            server: server.clone(),
            device: device.clone(),
            full_tunnel: *full_tunnel,
            dns: Vec::new(),
            kill_switch: false,
            expires_in: *expires_in,
        },
        Action::Revoke { server, device } => Request::Revoke {
            server: server.clone(),
            device: device.clone(),
        },
    }
}

/// Asks the daemon for everything the window shows.
pub fn poll(transport: &impl Transport) -> Result<Snapshot, Daemon> {
    let unexpected = |response: Response| {
        Daemon::Unreachable(format!("it answered something unexpected: {response:?}"))
    };
    let networks = match ask(transport, &Request::Networks)? {
        Response::Networks { networks } => networks,
        other => return Err(unexpected(other)),
    };

    let servers = match ask(transport, &Request::Servers)? {
        Response::Servers { servers } => servers,
        // A service older than this window does not know the question.
        _ => Vec::new(),
    };

    // A report costs a round trip, so only the networks that run are asked
    // about, each by name.
    let mut reports = BTreeMap::new();

    for network in networks.iter().filter(|it| is_running(it.state)) {
        let request = Request::Status {
            network: Some(network.name.clone()),
        };

        match ask(transport, &request)? {
            Response::Status {
                report: Some(report),
                ..
            } => {
                reports.insert(network.name.clone(), *report);
            }
            // The tunnel is not far enough along to answer, or the network
            // stopped between the two questions; the next look sorts it out.
            Response::Status { report: None, .. } | Response::Error { .. } => {}
            other => return Err(unexpected(other)),
        }
    }

    Ok(Snapshot {
        networks,
        servers,
        reports,
    })
}

fn run(
    transport: &impl Transport,
    actions: &Receiver<Action>,
    updates: &Sender<Update>,
    wake: &impl Fn(),
) {
    let mut interval = Duration::ZERO;

    loop {
        match actions.recv_timeout(interval) {
            Ok(action) => {
                let result = ask(transport, &as_request(&action));

                if updates.send(Update::Finished(action, result)).is_err() {
                    return;
                }
                wake();
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }

        // After an action too, so the window shows its effect at once.
        let snapshot = poll(transport);

        interval = match &snapshot {
            Ok(snapshot)
                if snapshot
                    .networks
                    .iter()
                    .any(|network| network.state == NetworkState::Connecting) =>
            {
                EAGER_POLL_INTERVAL
            }
            _ => POLL_INTERVAL,
        };

        if updates.send(Update::Polled(snapshot)).is_err() {
            return;
        }

        wake();
    }
}

#[cfg(test)]
mod tests;
