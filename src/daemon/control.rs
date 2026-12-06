//! The daemon's Unix socket, its client, and the service as a whole.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, fs};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use super::{Manager, Request, Response};
use crate::runtime::notify::watchdog_interval;
use crate::runtime::status::bind_listener;
use crate::runtime::{Notifier, RunError};

/// The longest request line accepted. An invite, which is the largest
/// thing a request carries, is about 8 KiB.
const MAX_REQUEST_LENGTH: usize = 64 * 1024;

/// The longest response a client reads.
const MAX_RESPONSE_LENGTH: u64 = 16 * 1024 * 1024;

/// How long a client may take to send its request, and to take its answer,
/// before the socket moves on to the next client.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a client waits for an answer. Disconnecting waits for the
/// tunnel to undo its changes, which is the slowest thing asked for.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// The socket a [`Manager`] takes requests on.
///
/// The protocol is one exchange per connection: the client sends one line
/// of JSON, a [`Request`], and receives one line of JSON, a [`Response`];
/// then the daemon closes the connection. Requests are carried out one at a
/// time, in the order they arrive.
///
/// Dropping the value removes the socket file.
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl fmt::Debug for ControlSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlSocket")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl ControlSocket {
    /// Binds `path`, replacing a stale socket but never any other kind of
    /// file.
    ///
    /// With no `group` only the socket's owner can connect (mode `0600`).
    /// With a group ID the socket belongs to that group and its members can
    /// connect too (mode `0660`). Everyone who can connect can choose where
    /// this device's traffic goes, so the group is a grant of trust.
    ///
    /// Must be called inside a `tokio` runtime.
    pub fn bind(path: &Path, group: Option<u32>) -> io::Result<Self> {
        let mode = if group.is_some() { 0o660 } else { 0o600 };

        Ok(Self {
            listener: bind_listener(path, mode, group)?,
            path: path.to_owned(),
        })
    }

    /// Where the socket is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Answers requests with `manager` for as long as it is polled.
    ///
    /// A client that sends nothing, sends something that is not a request,
    /// or does not take its answer is dropped, and the next is served.
    /// Dropping this future between requests loses nothing; dropped during
    /// one, the manager still knows about any tunnel it started.
    pub async fn serve(&self, manager: &mut Manager) {
        loop {
            let mut stream = match self.listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    log::debug!("control socket: could not accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };

            if let Err(error) = answer(&mut stream, manager).await {
                log::debug!("control socket: {error}");
            }
        }
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Reads one line, without its newline. The buffer is erased when dropped,
/// because the line may hold an invite.
async fn read_line(stream: &mut UnixStream) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(256));
    let mut chunk = Zeroizing::new([0_u8; 4096]);

    loop {
        let length = stream.read(&mut chunk[..]).await?;

        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the client closed the connection before finishing its request",
            ));
        }

        let received = &chunk[..length];

        if let Some(end) = received.iter().position(|&byte| byte == b'\n') {
            line.extend_from_slice(&received[..end]);

            return Ok(line);
        }

        line.extend_from_slice(received);

        if line.len() > MAX_REQUEST_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the request is too long",
            ));
        }
    }
}

async fn answer(stream: &mut UnixStream, manager: &mut Manager) -> io::Result<()> {
    let reading = tokio::time::timeout(TRANSFER_TIMEOUT, read_line(stream)).await;
    let response = match reading {
        Err(_) => return Err(io::Error::other("a client did not send its request")),
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => Response::Error {
            message: error.to_string(),
        },
        Ok(Err(error)) => return Err(error),
        Ok(Ok(line)) => match serde_json::from_slice::<Request>(&line) {
            Ok(request) => {
                if !matches!(request, Request::Networks | Request::Status) {
                    let user = match stream.peer_cred() {
                        Ok(credentials) => credentials.uid().to_string(),
                        Err(_) => "unknown".to_owned(),
                    };

                    log::info!("user {user} asked: {request:?}");
                }

                manager.handle(request).await
            }
            Err(error) => Response::Error {
                // The error's position, never the text: it may be an invite.
                message: format!(
                    "not a request: line {}, column {}: {:?}",
                    error.line(),
                    error.column(),
                    error.classify()
                ),
            },
        },
    };
    let mut document = serde_json::to_string(&response).expect("a response always serialises");

    document.push('\n');

    let sending = async {
        stream.write_all(document.as_bytes()).await?;
        stream.shutdown().await
    };

    tokio::time::timeout(TRANSFER_TIMEOUT, sending)
        .await
        .map_err(|_| io::Error::other("a client did not take its answer"))?
}

/// Sends one request to the daemon listening on `socket` and returns its
/// answer.
///
/// Blocks for the round trip. An error means the daemon could not be
/// reached or did not answer; a request the daemon refused is an
/// `Ok(Response::Error { .. })`.
pub fn request(socket: &Path, request: &Request) -> io::Result<Response> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    let mut line =
        Zeroizing::new(serde_json::to_string(request).expect("a request always serialises"));

    line.push('\n');
    stream.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    stream.write_all(line.as_bytes())?;

    let mut text = String::new();

    stream.take(MAX_RESPONSE_LENGTH).read_to_string(&mut text)?;

    serde_json::from_str(&text).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the daemon sent something other than an answer: {error}"),
        )
    })
}

/// Resolves a group given as a number or as a name in `/etc/group`.
///
/// Groups that exist only in a directory service are not found by name;
/// give their number.
pub fn group_id(group: &str) -> io::Result<u32> {
    if let Ok(id) = group.parse() {
        return Ok(id);
    }

    group_id_in(&fs::read_to_string("/etc/group")?, group).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("there is no group called {group:?} in /etc/group"),
        )
    })
}

/// Finds `group` in the text of a group file: `name:password:id:members`.
pub(super) fn group_id_in(file: &str, group: &str) -> Option<u32> {
    file.lines().find_map(|line| {
        let mut fields = line.split(':');

        if fields.next()? != group {
            return None;
        }

        fields.nth(1)?.trim().parse().ok()
    })
}

/// What [`run`] needs to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Where this device's networks are; see `DEFAULT_DIRECTORY`.
    pub directory: PathBuf,
    /// Where to listen; see `DEFAULT_SOCKET`. Tunnels put their status
    /// sockets in the same directory, which is created if it is missing.
    pub socket: PathBuf,
    /// A group whose members may use the socket besides its owner.
    pub group: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            directory: PathBuf::from(super::DEFAULT_DIRECTORY),
            socket: PathBuf::from(super::DEFAULT_SOCKET),
            group: None,
        }
    }
}

/// Runs the daemon until `shutdown` completes, then disconnects whatever is
/// connected and returns.
///
/// Under `systemd` it reports readiness once the socket accepts requests,
/// feeds the watchdog if one is configured, and reports that it is
/// stopping. The tunnels it runs report nothing themselves.
///
/// Must be called from inside a `tokio` runtime, and needs `CAP_NET_ADMIN`
/// to connect anything.
pub async fn run(options: &Options, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    let runtime_directory = options
        .socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(runtime_directory)
        .map_err(|error| format!("could not create {}: {error}", runtime_directory.display()))?;

    let mut manager = Manager::linux(&options.directory, runtime_directory);
    let socket = ControlSocket::bind(&options.socket, options.group).map_err(|error| {
        format!(
            "could not bind the control socket {}: {error}",
            options.socket.display()
        )
    })?;
    let notifier = match Notifier::from_environment() {
        Ok(notifier) => notifier,
        Err(error) => {
            log::warn!("not reporting to the service manager: {error}");
            None
        }
    };
    let report = |what: &str, result: io::Result<()>| {
        if let Err(error) = result {
            log::debug!("could not report {what} to the service manager: {error}");
        }
    };

    log::info!(
        "managing the networks in {}; taking requests on {}",
        options.directory.display(),
        socket.path().display()
    );

    if let Some(notifier) = &notifier {
        report("readiness", notifier.ready());
    }

    {
        // A day when there is no watchdog: the tick then does nothing.
        let interval = watchdog_interval()
            .filter(|_| notifier.is_some())
            .map_or(Duration::from_secs(86_400), |interval| interval / 2);
        let mut ticks = tokio::time::interval(interval);
        let serving = socket.serve(&mut manager);

        tokio::pin!(serving);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                () = &mut shutdown => break,
                () = &mut serving => unreachable!("the control socket never stops serving"),
                _ = ticks.tick() => {
                    if let Some(notifier) = &notifier {
                        report("liveness", notifier.watchdog());
                    }
                }
            }
        }
    }

    if let Some(notifier) = &notifier {
        report("stopping", notifier.stopping());
    }

    manager.shutdown().await;

    Ok(())
}
