//! The daemon's Unix socket, its client, and the service as a whole.

use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, fs};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use super::{Manager, Request, Response};
use crate::runtime::notify::watchdog_interval;
use crate::runtime::status::bind_listener;
use crate::runtime::{Notifier, RunError};

/// The longest request line accepted. An invite, which is the largest
/// thing a request carries, is about 8 KiB.
const MAX_REQUEST_LENGTH: usize = 64 * 1024;

/// Maximum number of connections transferring requests or replies.
const MAX_TRANSFERS: usize = 16;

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
/// then the daemon closes the connection. Complete requests are carried out
/// one at a time, while other connections can transfer data.
///
/// Dropping the value removes the socket file.
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    /// Asked about every connection's user when the socket's mode lets
    /// anyone connect; `None` when the mode alone decides.
    admit: Option<Admit>,
    /// What a user who is not admitted is told.
    refusal: String,
}

/// Decides whether a user, by ID, may use a socket.
type Admit = Box<dyn Fn(u32) -> bool + Send + Sync>;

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
    /// With no `group` only the socket's owner can connect: its mode is
    /// `0600`. With a group ID, the owner, root, and the members of that
    /// group may use it. Membership is read from `/etc/passwd` and
    /// `/etc/group` for every connection, so a user who has just been added
    /// to the group is let in at once, without logging in again; see
    /// [`is_member`].
    ///
    /// Everyone who is let in can choose where this device's traffic goes,
    /// so the group is a grant of trust.
    ///
    /// Must be called inside a `tokio` runtime.
    pub fn bind(path: &Path, group: Option<u32>) -> io::Result<Self> {
        let Some(group) = group else {
            return Ok(Self {
                listener: bind_listener(path, 0o600, None)?,
                path: path.to_owned(),
                admit: None,
                refusal: String::new(),
            });
        };
        let name = group_name(group).unwrap_or_else(|| group.to_string());
        let mut socket = Self::bind_checked(path, move |user| match is_member(user, group) {
            Ok(member) => member,
            Err(error) => {
                log::warn!("could not look up user {user}: {error}; refusing");
                false
            }
        })?;

        socket.refusal = format!(
            "only members of the {name} group may use Quantunnel on this computer; an \
             administrator can add you with: sudo usermod -aG {name} <your user name>"
        );

        Ok(socket)
    }

    /// Binds `path` so that anyone can connect, and asks `admit` about the
    /// user behind every connection before reading a word from it. Root and
    /// the user the socket belongs to are always admitted.
    ///
    /// The user ID comes from the kernel (`SO_PEERCRED`), not from the
    /// client. A user who is not admitted is answered with
    /// [`Response::Forbidden`] and nothing they sent is looked at.
    pub fn bind_checked(
        path: &Path,
        admit: impl Fn(u32) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let listener = bind_listener(path, 0o666, None)?;
        let owner = fs::metadata(path)?.uid();

        Ok(Self {
            listener,
            path: path.to_owned(),
            admit: Some(Box::new(move |user| {
                user == 0 || user == owner || admit(user)
            })),
            refusal: "you are not allowed to use Quantunnel on this computer".to_owned(),
        })
    }

    /// Like [`ControlSocket::bind_checked`], but `admit` decides alone: not
    /// even the socket's owner is admitted without it.
    #[cfg(test)]
    pub(super) fn bind_strict(
        path: &Path,
        admit: impl Fn(u32) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Ok(Self {
            listener: bind_listener(path, 0o666, None)?,
            path: path.to_owned(),
            admit: Some(Box::new(admit)),
            refusal: "you are not allowed to use Quantunnel on this computer".to_owned(),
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
        let mut transfers = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept(), if transfers.len() < MAX_TRANSFERS => {
                    match accepted {
                        Ok((mut stream, _)) if self.admits(&stream) => {
                            transfers.spawn(async move {
                                let reading = tokio::time::timeout(
                                    TRANSFER_TIMEOUT, read_line(&mut stream)
                                ).await;
                                Some((stream, reading))
                            });
                        }
                        Ok((mut stream, _)) => {
                            let refusal = self.refusal.clone();
                            transfers.spawn(async move {
                                if let Err(error) = refuse(&mut stream, &refusal).await {
                                    log::debug!("control socket: {error}");
                                }
                                None
                            });
                        }
                        Err(error) => {
                            log::debug!("control socket: could not accept a connection: {error}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
                Some(finished) = transfers.join_next(), if !transfers.is_empty() => {
                    match finished {
                        Ok(Some((mut stream, reading))) => match answer(&stream, manager, reading).await {
                            Ok(response) => {
                                transfers.spawn(async move {
                                    if let Err(error) = send(&mut stream, &response).await {
                                        log::debug!("control socket: {error}");
                                    }
                                    None
                                });
                            }
                            Err(error) => log::debug!("control socket: {error}"),
                        },
                        Ok(None) => {}
                        Err(error) => log::debug!("control socket transfer: {error}"),
                    }
                }
                () = manager.attention() => manager.tend().await,
            }
        }
    }
}

impl ControlSocket {
    /// Whether the user at the other end of `stream` may make requests.
    fn admits(&self, stream: &UnixStream) -> bool {
        let Some(admit) = &self.admit else {
            // The socket's mode has already decided.
            return true;
        };

        match stream.peer_cred() {
            Ok(credentials) => {
                let user = credentials.uid();
                let admitted = admit(user);

                if !admitted {
                    log::info!("refused user {user}, who is not allowed to use the daemon");
                }

                admitted
            }
            Err(error) => {
                log::warn!("could not tell who connected: {error}; refusing");
                false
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

        let end = received.iter().position(|&byte| byte == b'\n');
        let count = end.unwrap_or(received.len());

        if line.len() + count > MAX_REQUEST_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the request is too long",
            ));
        }
        line.extend_from_slice(&received[..count]);
        if end.is_some() {
            return Ok(line);
        }
    }
}

async fn send(stream: &mut UnixStream, response: &Response) -> io::Result<()> {
    let mut document =
        Zeroizing::new(serde_json::to_string(response).expect("a response always serialises"));

    document.push('\n');

    let sending = async {
        stream.write_all(document.as_bytes()).await?;
        stream.shutdown().await
    };

    tokio::time::timeout(TRANSFER_TIMEOUT, sending)
        .await
        .map_err(|_| io::Error::other("a client did not take its answer"))?
}

/// Tells a user who is not admitted so. Their request is taken off the
/// socket, so that the answer reaches them, and dropped unread.
async fn refuse(stream: &mut UnixStream, refusal: &str) -> io::Result<()> {
    let _ = tokio::time::timeout(TRANSFER_TIMEOUT, read_line(stream)).await;

    send(
        stream,
        &Response::Forbidden {
            message: refusal.to_owned(),
        },
    )
    .await
}

async fn answer(
    stream: &UnixStream,
    manager: &mut Manager,
    reading: Result<io::Result<Zeroizing<Vec<u8>>>, tokio::time::error::Elapsed>,
) -> io::Result<Response> {
    let response = match reading {
        Err(_) => return Err(io::Error::other("a client did not send its request")),
        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => Response::Error {
            message: error.to_string(),
        },
        Ok(Err(error)) => return Err(error),
        Ok(Ok(line)) => match serde_json::from_slice::<Request>(&line) {
            Ok(request) => {
                if !matches!(
                    request,
                    Request::Networks | Request::Status { .. } | Request::Servers
                ) {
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
    Ok(response)
}

/// Sends one request to the daemon listening on `socket` and returns its
/// answer.
///
/// Blocks for the round trip. An error means the daemon could not be
/// reached or did not answer; a request the daemon refused is an
/// `Ok(Response::Error { .. })`, and a user the daemon does not admit gets
/// `Ok(Response::Forbidden { .. })`.
pub fn request(socket: &Path, request: &Request) -> io::Result<Response> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    let mut line =
        Zeroizing::new(serde_json::to_string(request).expect("a request always serialises"));

    line.push('\n');
    stream.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    stream.write_all(line.as_bytes())?;

    let mut text = Zeroizing::new(String::new());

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

/// The name of the group with this ID in `/etc/group`.
fn group_name(group: u32) -> Option<String> {
    let file = fs::read_to_string("/etc/group").ok()?;

    file.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;

        (fields.nth(1)?.trim().parse() == Ok(group)).then(|| name.to_owned())
    })
}

/// Whether the user with ID `user` is a member of the group with ID
/// `group`, according to `/etc/passwd` and `/etc/group` as they are now.
///
/// The files are read on every call, so a membership that was just granted
/// counts at once and one that was just removed stops counting. Users and
/// groups that exist only in a directory service are not found.
pub fn is_member(user: u32, group: u32) -> io::Result<bool> {
    Ok(is_member_in(
        &fs::read_to_string("/etc/passwd")?,
        &fs::read_to_string("/etc/group")?,
        user,
        group,
    ))
}

/// [`is_member`] on the text of the two files.
pub(super) fn is_member_in(passwd: &str, groups: &str, user: u32, group: u32) -> bool {
    // Every name the user ID goes by, with that account's primary group.
    let accounts: Vec<(&str, Option<u32>)> = passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;

            if name.is_empty() || fields.nth(1)?.trim().parse() != Ok(user) {
                return None;
            }

            Some((name, fields.next().and_then(|id| id.trim().parse().ok())))
        })
        .collect();

    if accounts.iter().any(|(_, primary)| *primary == Some(group)) {
        return true;
    }

    groups.lines().any(|line| {
        let mut fields = line.split(':');
        let (Some(_), Some(_), Some(id), Some(members)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return false;
        };

        id.trim().parse() == Ok(group)
            && members
                .split(',')
                .any(|member| accounts.iter().any(|(name, _)| *name == member.trim()))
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
    /// Where to remember the connected network, so that it is connected
    /// again when the daemon next starts; see `DEFAULT_STATE`. `None`
    /// starts idle every time.
    pub state: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            directory: PathBuf::from(super::DEFAULT_DIRECTORY),
            socket: PathBuf::from(super::DEFAULT_SOCKET),
            group: None,
            state: Some(PathBuf::from(super::DEFAULT_STATE)),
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

    if let Some(state) = &options.state {
        manager = manager.remembering(state);
    }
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

    // Before the first request, so nobody sees an idle daemon that is
    // about to connect. It returns once the tunnel has started, not when it
    // is connected, so an unreachable server does not hold up readiness.
    manager.restore().await;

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
