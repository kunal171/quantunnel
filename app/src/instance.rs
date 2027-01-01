//! One window per session.
//!
//! The icon in the panel opens the window by starting the program, and so
//! does the applications menu. A second start should bring the window that
//! is open to the front, not put another beside it. The first window
//! listens on a socket in the session's runtime directory; a later start
//! finds it there, says so, and ends.

use nix::unistd::Uid;
use rustix::fs::OFlags;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

    private_directory(&directory).then_some(directory)
}

fn private_directory(directory: &Path) -> bool {
    directory.is_absolute()
        && fs::symlink_metadata(directory).is_ok_and(|meta| {
            meta.is_dir() && meta.uid() == Uid::current().as_raw() && meta.mode() & 0o777 == 0o700
        })
}

/// Open a private lock in the session directory without following links.
pub(crate) fn lock_file(path: &Path) -> io::Result<File> {
    if !path.parent().is_some_and(private_directory) {
        return Err(io::Error::other("expected a private runtime directory"));
    }
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != Uid::current().as_raw() || meta.nlink() != 1 {
        return Err(io::Error::other("invalid session lock"));
    }
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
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

/// Claims the window at `path`. Only a refused connection to an existing
/// socket means it is stale. A busy listener may still be starting up.
pub fn claim(path: &Path) -> io::Result<Claim> {
    let lock = lock_file(&path.with_extension("lock"))?;
    lock.lock()?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != Uid::current().as_raw() {
                return Err(io::Error::other("unexpected file at the window socket"));
            }
            match UnixStream::connect(path) {
                Ok(mut stream) => {
                    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
                    stream.set_write_timeout(Some(ANSWER_TIMEOUT))?;
                    stream.write_all(SHOW)?;
                    let mut answer = [0; SHOW.len()];
                    stream.read_exact(&mut answer)?;
                    if answer != SHOW {
                        return Err(io::Error::other("unexpected window response"));
                    }
                    return Ok(Claim::AlreadyOpen);
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(Claim::First(listener))
}

/// Calls `show` each time a later start asks for the window, on a thread
/// of its own, for as long as the program runs.
pub fn listen(listener: UnixListener, show: impl Fn() + Send + 'static) {
    // Two workers let a second request through while a silent caller waits
    // for its timeout. Keep the number of threads and streams bounded.
    let listener = std::sync::Arc::new(listener);
    let show = std::sync::Arc::new(std::sync::Mutex::new(show));
    for _ in 0..2 {
        let listener = listener.clone();
        let show = show.clone();
        let _ = thread::Builder::new()
            .name("instance".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let mut asked = [0; SHOW.len()];
                    if stream.set_read_timeout(Some(ANSWER_TIMEOUT)).is_ok()
                        && stream.set_write_timeout(Some(ANSWER_TIMEOUT)).is_ok()
                        && stream.read_exact(&mut asked).is_ok()
                        && asked == SHOW
                    {
                        let Ok(callback) = show.lock() else { return };
                        callback();
                        drop(callback);
                        let _ = stream.write_all(SHOW);
                    }
                }
            });
    }
}

#[cfg(test)]
mod tests;
