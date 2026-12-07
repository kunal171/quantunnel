use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quantunnel::daemon::{NetworkState, Request, Response};

use super::{Transport, Worker, poll};
use crate::model::tests::{device, network, report, server};
use crate::model::{Action, Daemon, Update};

/// A daemon that answers from a script and remembers what it was asked.
#[derive(Clone, Default)]
struct Scripted {
    asked: Arc<Mutex<Vec<String>>>,
    state: Arc<Mutex<Option<NetworkState>>>,
    down: Arc<Mutex<Option<io::ErrorKind>>>,
    /// Whether this daemon knows about servers; one from before does not.
    serves: Arc<Mutex<bool>>,
}

impl Scripted {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Transport for Scripted {
    fn request(&self, request: &Request) -> io::Result<Response> {
        if let Some(kind) = *self.down.lock().unwrap() {
            return Err(io::Error::from(kind));
        }

        self.asked.lock().unwrap().push(format!("{request:?}"));

        let state = *self.state.lock().unwrap();

        Ok(match request {
            Request::Networks => Response::Networks {
                networks: state
                    .map(|state| network("office", state))
                    .into_iter()
                    .collect(),
            },
            Request::Servers if *self.serves.lock().unwrap() => Response::Servers {
                servers: vec![server("office", true, vec![device("phone", true)])],
            },
            Request::Revoke { server, .. } if *self.serves.lock().unwrap() => Response::Done {
                network: Some(server.clone()),
            },
            Request::Status { network: None } => Response::Status {
                network: None,
                report: Some(Box::new(report(10, 20, None))),
            },
            Request::Connect { network } => {
                *self.state.lock().unwrap() = Some(NetworkState::Connected);

                Response::Done {
                    network: Some(network.clone()),
                }
            }
            _ => Response::Error {
                message: "refused".to_owned(),
            },
        })
    }
}

#[test]
fn a_poll_asks_for_the_report_only_while_something_runs() {
    let daemon = Scripted::default();

    assert!(poll(&daemon).unwrap().networks.is_empty());
    assert_eq!(daemon.asked(), ["Networks", "Servers"]);

    *daemon.state.lock().unwrap() = Some(NetworkState::Disconnected);
    assert_eq!(poll(&daemon).unwrap().report, None);

    *daemon.state.lock().unwrap() = Some(NetworkState::Connected);

    let snapshot = poll(&daemon).unwrap();

    assert_eq!(snapshot.networks[0].state, NetworkState::Connected);
    assert_eq!(snapshot.report.unwrap().peers[0].traffic.bytes_sent, 10);
    assert_eq!(daemon.asked().last().unwrap(), "Status");
}

#[test]
fn a_poll_brings_the_servers_and_a_daemon_from_before_them_has_none() {
    let daemon = Scripted::default();

    // An older daemon answers the question with an error; the window
    // carries on without servers.
    let snapshot = poll(&daemon).unwrap();

    assert!(snapshot.servers.is_empty());

    *daemon.serves.lock().unwrap() = true;

    let snapshot = poll(&daemon).unwrap();

    assert_eq!(snapshot.servers.len(), 1);
    assert_eq!(snapshot.servers[0].devices[0].name, "phone");
}

#[test]
fn devices_are_added_and_removed_in_the_daemon_s_words() {
    let daemon = Scripted::default();
    let worker = Worker::start(daemon.clone(), || {});

    *daemon.serves.lock().unwrap() = true;
    worker.send(Action::Invite {
        server: "office".to_owned(),
        device: "tablet".to_owned(),
        full_tunnel: true,
        expires_in: None,
    });
    wait_for(&worker, |update| matches!(update, Update::Finished(..)));
    worker.send(Action::Revoke {
        server: "office".to_owned(),
        device: "phone".to_owned(),
    });
    assert!(matches!(
        wait_for(&worker, |update| matches!(update, Update::Finished(..))),
        Update::Finished(Action::Revoke { .. }, Ok(Response::Done { .. }))
    ));

    let asked = daemon.asked();

    assert!(
        asked.contains(&"Invite { server: \"office\", device: \"tablet\" }".to_owned()),
        "{asked:?}"
    );
    assert!(
        asked.contains(&"Revoke { server: \"office\", device: \"phone\" }".to_owned()),
        "{asked:?}"
    );
}

#[test]
fn a_poll_says_why_the_daemon_cannot_be_reached() {
    let daemon = Scripted::default();

    *daemon.down.lock().unwrap() = Some(io::ErrorKind::PermissionDenied);
    assert_eq!(poll(&daemon).unwrap_err(), Daemon::Forbidden);

    *daemon.down.lock().unwrap() = Some(io::ErrorKind::NotFound);
    assert_eq!(poll(&daemon).unwrap_err(), Daemon::NotRunning);
}

/// Waits for an update that `wanted` accepts.
fn wait_for(worker: &Worker, mut wanted: impl FnMut(&Update) -> bool) -> Update {
    let started = Instant::now();

    loop {
        if let Some(update) = worker.updates().find(|update| wanted(update)) {
            return update;
        }

        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the worker did not report in time"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_worker_polls_at_once_carries_out_actions_and_wakes_the_window() {
    let daemon = Scripted::default();
    let woken = Arc::new(Mutex::new(0_u32));
    let worker = Worker::start(daemon.clone(), {
        let woken = Arc::clone(&woken);

        move || *woken.lock().unwrap() += 1
    });

    *daemon.state.lock().unwrap() = Some(NetworkState::Disconnected);
    wait_for(&worker, |update| matches!(update, Update::Polled(Ok(_))));
    assert!(*woken.lock().unwrap() >= 1);

    worker.send(Action::Connect("office".to_owned()));

    let finished = wait_for(&worker, |update| matches!(update, Update::Finished(..)));

    assert!(matches!(
        finished,
        Update::Finished(Action::Connect(_), Ok(Response::Done { .. }))
    ));

    // The effect is visible without waiting for the next regular poll.
    let polled = wait_for(&worker, |update| matches!(update, Update::Polled(Ok(_))));
    let Update::Polled(Ok(snapshot)) = polled else {
        unreachable!();
    };

    assert_eq!(snapshot.networks[0].state, NetworkState::Connected);
    assert!(snapshot.report.is_some());

    // A refusal is an answer; a daemon that is gone is not.
    worker.send(Action::Disconnect);
    assert!(matches!(
        wait_for(&worker, |update| matches!(update, Update::Finished(..))),
        Update::Finished(Action::Disconnect, Ok(Response::Error { .. }))
    ));

    *daemon.down.lock().unwrap() = Some(io::ErrorKind::ConnectionRefused);
    worker.send(Action::Disconnect);
    assert!(matches!(
        wait_for(&worker, |update| matches!(update, Update::Finished(..))),
        Update::Finished(Action::Disconnect, Err(Daemon::NotRunning))
    ));
}

/// A daemon that admits nobody.
struct Closed;

impl Transport for Closed {
    fn request(&self, _: &Request) -> io::Result<Response> {
        Ok(Response::Forbidden {
            message: "only members of the quantunnel group".to_owned(),
        })
    }
}

#[test]
fn a_daemon_that_does_not_admit_the_user_is_out_of_reach_not_an_answer() {
    assert_eq!(poll(&Closed).unwrap_err(), Daemon::Forbidden);

    let worker = Worker::start(Closed, || {});

    worker.send(Action::Disconnect);
    assert!(matches!(
        wait_for(&worker, |update| matches!(update, Update::Finished(..))),
        Update::Finished(Action::Disconnect, Err(Daemon::Forbidden))
    ));
}
