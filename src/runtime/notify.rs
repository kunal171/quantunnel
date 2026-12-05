//! Telling a service manager that the tunnel is ready, what it is doing, and
//! that it is stopping.
//!
//! `systemd` starts a `Type=notify` service with the `NOTIFY_SOCKET`
//! environment variable set to a Unix datagram socket, and treats the service
//! as started only when it receives `READY=1` there. The protocol is plain
//! text, one `KEY=value` line per assignment, so it needs no library: this
//! module is the whole of it.
//!
//! Everything here is optional. A process that was not started by a service
//! manager has no socket, [`Notifier::from_environment`] returns `None`, and
//! the tunnel runs exactly as before.

use std::env;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// The environment variable that names the service manager's socket.
pub const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

/// A connection to the service manager's notification socket.
///
/// Each method sends one datagram. Sending can fail if the manager has gone
/// away; the tunnel treats that as something to log, never as a reason to
/// stop.
#[derive(Debug)]
pub struct Notifier {
    socket: UnixDatagram,
}

impl Notifier {
    /// Connects to the socket named by `NOTIFY_SOCKET`.
    ///
    /// Returns `Ok(None)` when the variable is unset or empty, which is the
    /// case for every process a service manager did not start with
    /// `Type=notify`.
    pub fn from_environment() -> io::Result<Option<Self>> {
        match env::var_os(NOTIFY_SOCKET) {
            Some(address) if !address.is_empty() => Self::connect(&address).map(Some),
            _ => Ok(None),
        }
    }

    /// Connects to a notification socket by its address.
    ///
    /// The address is a filesystem path, or on Linux an abstract socket name
    /// written with a leading `@`, which is how `systemd` writes it in
    /// `NOTIFY_SOCKET`.
    pub fn connect(address: &OsStr) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()?;

        match address.as_bytes().strip_prefix(b"@") {
            Some(name) => connect_abstract(&socket, name)?,
            None => socket.connect(Path::new(address))?,
        }

        Ok(Self { socket })
    }

    /// Tells the manager that the service has finished starting.
    ///
    /// For a `Type=notify` unit this is what lets `systemctl start` return
    /// and dependent units proceed.
    pub fn ready(&self) -> io::Result<()> {
        self.send("READY=1\n")
    }

    /// Tells the manager that the service is about to stop, so a stop that
    /// takes a moment is not mistaken for a hang.
    pub fn stopping(&self) -> io::Result<()> {
        self.send("STOPPING=1\n")
    }

    /// Gives the manager one line of human-readable status, shown by
    /// `systemctl status`.
    ///
    /// Line breaks in `text` would start further assignments, so they are
    /// replaced by spaces.
    pub fn status(&self, text: &str) -> io::Result<()> {
        self.send(&status_message(text))
    }

    fn send(&self, message: &str) -> io::Result<()> {
        let sent = self.socket.send(message.as_bytes())?;

        if sent == message.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the notification was truncated",
            ))
        }
    }
}

/// Builds the `STATUS=` assignment for `text`, with every line break made
/// harmless.
fn status_message(text: &str) -> String {
    let text = text.replace(['\r', '\n'], " ");

    format!("STATUS={text}\n")
}

#[cfg(target_os = "linux")]
fn connect_abstract(socket: &UnixDatagram, name: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;

    socket.connect_addr(&SocketAddr::from_abstract_name(name)?)
}

#[cfg(not(target_os = "linux"))]
fn connect_abstract(_socket: &UnixDatagram, _name: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract socket names exist only on Linux",
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{Notifier, status_message};

    /// A socket path that is unique in this process and removed afterwards.
    struct SocketPath(PathBuf);

    impl SocketPath {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);

            // Unix socket paths are short (about 100 bytes), so this stays
            // out of deep temporary directories.
            Self(std::env::temp_dir().join(format!(
                "qtun-notify-{}-{}.sock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for SocketPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Binds a manager's socket and connects a notifier to it.
    fn pair() -> (SocketPath, UnixDatagram, Notifier) {
        let path = SocketPath::new();
        let manager = UnixDatagram::bind(&path.0).unwrap();
        let notifier = Notifier::connect(path.0.as_os_str()).unwrap();

        (path, manager, notifier)
    }

    fn receive(manager: &UnixDatagram) -> String {
        let mut buffer = [0_u8; 256];
        let length = manager.recv(&mut buffer).unwrap();

        String::from_utf8(buffer[..length].to_vec()).unwrap()
    }

    #[test]
    fn each_notification_is_one_datagram_in_the_sd_notify_format() {
        let (_path, manager, notifier) = pair();

        notifier.ready().unwrap();
        notifier.status("connected to 203.0.113.10:51820").unwrap();
        notifier.stopping().unwrap();

        assert_eq!(receive(&manager), "READY=1\n");
        assert_eq!(
            receive(&manager),
            "STATUS=connected to 203.0.113.10:51820\n"
        );
        assert_eq!(receive(&manager), "STOPPING=1\n");
    }

    #[test]
    fn status_text_cannot_smuggle_further_assignments() {
        assert_eq!(
            status_message("first line\nREADY=1\r\nmore"),
            "STATUS=first line READY=1  more\n"
        );
    }

    #[test]
    fn connecting_to_a_socket_nobody_listens_on_fails() {
        let path = SocketPath::new();

        assert!(Notifier::connect(path.0.as_os_str()).is_err());
    }

    #[test]
    fn sending_fails_once_the_manager_has_gone() {
        let (path, manager, notifier) = pair();

        drop(manager);
        std::fs::remove_file(&path.0).unwrap();

        assert!(notifier.ready().is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn abstract_names_are_refused_where_they_do_not_exist() {
        let error = Notifier::connect(OsStr::new("@quantunnel")).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_names_connect_on_linux() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        let name = format!("qtun-notify-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let manager = UnixDatagram::bind_addr(&address).unwrap();
        let notifier = Notifier::connect(OsStr::new(&format!("@{name}"))).unwrap();

        notifier.ready().unwrap();

        assert_eq!(receive(&manager), "READY=1\n");
    }
}
