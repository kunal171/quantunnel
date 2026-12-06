use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use super::{Claim, claim, listen};

/// A socket path of this test's own.
fn path(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("quantunnel-instance-{}-{name}", std::process::id()));

    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    directory.join("app.sock")
}

fn first(path: &std::path::Path) -> UnixListener {
    match claim(path).unwrap() {
        Claim::First(listener) => listener,
        Claim::AlreadyOpen => panic!("nothing was listening"),
    }
}

#[test]
fn the_first_start_is_the_window_and_a_later_one_asks_it_to_show() {
    let path = path("show");
    let (shown, shows) = mpsc::channel();

    listen(first(&path), move || shown.send(()).unwrap());

    assert!(matches!(claim(&path).unwrap(), Claim::AlreadyOpen));
    shows.recv_timeout(Duration::from_secs(5)).unwrap();

    // And again: the window keeps listening.
    assert!(matches!(claim(&path).unwrap(), Claim::AlreadyOpen));
    shows.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn a_socket_left_by_a_window_that_is_gone_is_taken_over() {
    let path = path("stale");

    drop(first(&path));
    assert!(path.exists());

    drop(first(&path));
}

#[test]
fn something_else_at_the_socket_is_not_taken_for_a_window() {
    let path = path("other");
    let listener = UnixListener::bind(&path).unwrap();

    // It accepts and says nothing a window would say.
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();

        drop(stream);
    });

    drop(first(&path));
}

#[test]
fn a_caller_that_says_nothing_does_not_show_the_window() {
    let path = path("silent");
    let (shown, shows) = mpsc::channel();

    listen(first(&path), move || shown.send(()).unwrap());

    drop(std::os::unix::net::UnixStream::connect(&path).unwrap());
    assert!(shows.recv_timeout(Duration::from_millis(200)).is_err());

    // The window still answers the next one.
    assert!(matches!(claim(&path).unwrap(), Claim::AlreadyOpen));
    shows.recv_timeout(Duration::from_secs(5)).unwrap();
}
