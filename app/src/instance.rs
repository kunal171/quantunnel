//! One window per session.
//!
//! The icon in the panel opens the window by starting the program, and so
//! does the applications menu. A second start should bring the window that
//! is open to the front, not put another beside it. The first window
//! listens on a socket in the session's runtime directory; a later start
//! finds it there, says so, and ends.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// The socket's name in the runtime directory.
const SOCKET_NAME: &str = "quantunnel-app.sock";

/// What a later start sends, and what the window answers.
const SHOW: &[u8] = b"show\n";

/// How long a later start waits for the window to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// The directory the session keeps for its programs' sockets and locks,
/// when it has one.
pub fn runtime_directory() -> Option<PathBuf> {
    let directory = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);

    directory.is_absolute().then_some(directory)
}

/// Where the window listens for later starts, when the session has a place
/// for it.
pub fn socket_path() -> Option<PathBuf> {
    runtime_directory().map(|directory| directory.join(SOCKET_NAME))
}

/// How claiming the session's window ended.
#[derive(Debug)]
pub enum Claim {
    /// This is the window. Pass the listener to [`listen`] once there is a
    /// window to bring to the front.
    First(UnixListener),
    /// A window is already open and has been asked to come to the front.
    AlreadyOpen,
}

/// Asks the window listening at `path` to show itself. `false` when
/// nothing answers there.
fn ask(path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    let mut answer = [0; SHOW.len()];

    stream.set_read_timeout(Some(ANSWER_TIMEOUT)).is_ok()
        && stream.set_write_timeout(Some(ANSWER_TIMEOUT)).is_ok()
        && stream.write_all(SHOW).is_ok()
        && stream.read_exact(&mut answer).is_ok()
        && answer == SHOW
}

/// Claims the window at `path`: either this process is the one window, or
/// the one that is has been told to show itself.
pub fn claim(path: &Path) -> io::Result<Claim> {
    if ask(path) {
        return Ok(Claim::AlreadyOpen);
    }

    // Nothing answers, so a file that is there was left by a window that
    // is gone.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    UnixListener::bind(path).map(Claim::First)
}

/// Calls `show` each time a later start asks for the window, on a thread
/// of its own, for as long as the program runs.
pub fn listen(listener: UnixListener, show: impl Fn() + Send + 'static) {
    let serve = move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut asked = [0; SHOW.len()];

            // One that says nothing must not hold up the next.
            if stream.set_read_timeout(Some(ANSWER_TIMEOUT)).is_ok()
                && stream.set_write_timeout(Some(ANSWER_TIMEOUT)).is_ok()
                && stream.read_exact(&mut asked).is_ok()
                && asked == SHOW
            {
                show();

                let _ = stream.write_all(SHOW);
            }
        }
    };

    // Without the thread a later start opens a second window: a nuisance,
    // and nothing worse.
    let _ = thread::Builder::new()
        .name("instance".to_owned())
        .spawn(serve);
}

#[cfg(test)]
mod tests;
