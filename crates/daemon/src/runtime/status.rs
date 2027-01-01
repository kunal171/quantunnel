//! What a running tunnel says about itself, and the socket it says it on.
//!
//! A [`StatusReport`] is a plain value: one JSON document that names the
//! role, the identity, and every peer with its state and address. The
//! tunnel offers it on a Unix stream socket with the simplest protocol that
//! works: connect, read the document, the tunnel closes. No request is
//! parsed, so nothing a client sends can affect the tunnel, and any language
//! or `nc -U` can read it.
//!
//! `quantunnel status` reads the socket a configuration names and prints
//! the report. A program that embeds the runtime can bind a [`StatusSocket`]
//! itself, or build reports and show them its own way.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fmt, fs};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::listener::{BoundListener, bind_listener};
use crate::tunnel::{Traffic, TunnelState};

/// The largest report a reader accepts; a server with thousands of peers
/// stays far below it.
const MAX_REPORT_LENGTH: u64 = 16 * 1024 * 1024;

/// Mode of the socket file: only its owner may connect.
const SOCKET_MODE: u32 = 0o600;

/// How long one reader may take to accept its report before the socket moves
/// on to the next. A local reader takes milliseconds.
const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// A snapshot of one running tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// The version of the program that produced the report.
    pub version: String,
    /// `"client"` or `"server"`.
    pub role: String,
    /// The tunnel interface's name.
    pub interface: String,
    /// This host's identity ID.
    pub identity: String,
    /// The local UDP address the tunnel uses.
    pub listen: SocketAddr,
    /// Seconds since the tunnel process started running.
    pub uptime_seconds: u64,
    /// Every configured peer. A client has one, its server.
    pub peers: Vec<PeerReport>,
    /// Figures only a server has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerReport>,
    /// Present only on clients configured for selective renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal: Option<RenewalReport>,
}

/// Per-run selective renewal totals. Path names describe the configured plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalReport {
    /// Interface used by data and fresh fallback attempts.
    pub primary: String,
    /// Interface authorized for handshake traffic only.
    pub auxiliary: String,
    /// Planned interface for hello messages including cookie retries.
    pub hello: String,
    /// Planned interface for authentication messages.
    pub auth: String,
    /// UDP payload bytes accepted for sending on the auxiliary socket.
    pub auxiliary_sent: u64,
    /// UDP payload bytes read on the auxiliary, including rejected inputs.
    pub auxiliary_received: u64,
    /// Failed auxiliary send calls.
    pub send_errors: u64,
    /// Auxiliary receive failed and disabled this path for the run.
    pub auxiliary_disabled: bool,
    /// Assisted attempts that timed out.
    pub fallbacks: u64,
    /// Confirmed rekeys across both paths.
    pub rekeys: u64,
}

impl RenewalReport {
    pub(super) fn new(paths: &crate::config::RenewalConfig, stats: super::RenewalStats) -> Self {
        use crate::tunnel::renewal::Path;
        use quantunnel_tunnel::wire::header::MessageType;
        let interface = |kind| match stats.plan.outbound(kind) {
            Path::Primary => paths.primary.interface.clone(),
            Path::Auxiliary => paths.auxiliary.interface.clone(),
        };
        Self {
            primary: paths.primary.interface.clone(),
            auxiliary: paths.auxiliary.interface.clone(),
            hello: interface(MessageType::ClientHello),
            auth: interface(MessageType::ClientAuth),
            auxiliary_sent: stats.auxiliary_sent,
            auxiliary_received: stats.auxiliary_received,
            send_errors: stats.send_errors,
            auxiliary_disabled: stats.auxiliary_disabled,
            fallbacks: stats.fallbacks,
            rekeys: stats.rekeys,
        }
    }
}

/// One peer as the tunnel sees it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerReport {
    /// The configured name; `"server"` for a client's peer.
    pub name: String,
    /// The peer's identity ID.
    pub identity: String,
    /// `"handshaking"`, `"established"`, `"reconnecting"`, or `"stopped"`;
    /// see [`state_label`].
    pub state: String,
    /// Where the peer is: a client's configured server address, or the
    /// address a server last heard a peer from. `None` until a server has
    /// heard from the peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    /// What has been carried for the peer so far.
    #[serde(default)]
    pub traffic: TrafficReport,
}

/// A peer's [`Traffic`] as a report: totals, and times as seconds ago.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficReport {
    /// Inner packets sent to the peer.
    pub packets_sent: u64,
    /// Their total length in bytes.
    pub bytes_sent: u64,
    /// Inner packets received from the peer and delivered.
    pub packets_received: u64,
    /// Their total length in bytes.
    pub bytes_received: u64,
    /// Traffic frames for a live session that did not authenticate.
    pub frames_rejected: u64,
    /// Sessions replaced without interrupting traffic.
    pub rekeys: u64,
    /// Seconds since the most recent session was installed; absent before
    /// the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_since_handshake: Option<u64>,
    /// Seconds since the newest authenticated frame; absent before the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_since_received: Option<u64>,
}

impl TrafficReport {
    /// Turns a peer's counters into a report as of `now`.
    pub fn new(traffic: &Traffic, now: Instant) -> Self {
        let ago =
            |then: Option<Instant>| then.map(|then| now.saturating_duration_since(then).as_secs());

        Self {
            packets_sent: traffic.packets_sent,
            bytes_sent: traffic.bytes_sent,
            packets_received: traffic.packets_received,
            bytes_received: traffic.bytes_received,
            frames_rejected: traffic.frames_rejected,
            rekeys: traffic.rekeys,
            seconds_since_handshake: ago(traffic.last_handshake),
            seconds_since_received: ago(traffic.last_received),
        }
    }
}

impl fmt::Display for TrafficReport {
    /// One line: what was sent and received, rekeys, and how long ago the
    /// peer was last heard.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "sent {} ({}), received {} ({}), {}",
            count(self.packets_sent, "packet"),
            bytes(self.bytes_sent),
            count(self.packets_received, "packet"),
            bytes(self.bytes_received),
            count(self.rekeys, "rekey"),
        )?;

        if self.frames_rejected > 0 {
            write!(
                formatter,
                ", {} rejected",
                count(self.frames_rejected, "frame")
            )?;
        }

        match self.seconds_since_handshake {
            Some(seconds) => write!(formatter, ", handshake {} ago", uptime(seconds))?,
            None => write!(formatter, ", no handshake yet")?,
        }

        if let Some(seconds) = self.seconds_since_received {
            write!(formatter, ", heard {} ago", uptime(seconds))?;
        }

        Ok(())
    }
}

/// `1 packet`, `2 packets`.
fn count(value: u64, noun: &str) -> String {
    if value == 1 {
        format!("1 {noun}")
    } else {
        format!("{value} {noun}s")
    }
}

/// Bytes with a decimal unit: `512 B`, `1.5 kB`, `2.0 GB`.
fn bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["kB", "MB", "GB", "TB", "PB"];

    if value < 1_000 {
        return format!("{value} B");
    }

    let mut scaled = value as f64 / 1_000.0;
    let mut unit = UNITS[0];

    for next in &UNITS[1..] {
        if scaled < 1_000.0 {
            break;
        }

        scaled /= 1_000.0;
        unit = next;
    }

    format!("{scaled:.1} {unit}")
}

/// What a server knows beyond its peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerReport {
    /// Handshakes waiting for a client to continue.
    pub pending_handshakes: usize,
    /// Whether new clients currently have to present a cookie.
    pub under_load: bool,
    /// Datagrams that have arrived since the server started, from anyone.
    /// Absent from servers older than this field, which read as zero.
    #[serde(default)]
    pub datagrams_received: u64,
}

/// The word a report uses for a [`TunnelState`].
pub const fn state_label(state: TunnelState) -> &'static str {
    match state {
        TunnelState::Handshaking => "handshaking",
        TunnelState::Established => "established",
        TunnelState::Reconnecting => "reconnecting",
        TunnelState::Stopped => "stopped",
    }
}

/// Formats seconds as `1d 2h 3m 4s`, leaving out leading zero parts.
pub(crate) fn uptime(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (hours, rest) = (rest / 3_600, rest % 3_600);
    let (minutes, seconds) = (rest / 60, rest % 60);
    let parts = [(days, "d"), (hours, "h"), (minutes, "m"), (seconds, "s")];
    let words: Vec<String> = parts
        .iter()
        .skip_while(|(value, unit)| *value == 0 && *unit != "s")
        .map(|(value, unit)| format!("{value}{unit}"))
        .collect();

    words.join(" ")
}

impl StatusReport {
    /// The report as one line of JSON, which is what the socket sends.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a status report always serialises")
    }

    /// The report as indented JSON, for people and for `--json`.
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("a status report always serialises")
    }

    /// Parses what the socket sent.
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Connects to a tunnel's status socket and reads its report.
    ///
    /// Blocks for the round trip, which is local and immediate. The error
    /// says whether nothing was listening, which usually means the tunnel is
    /// not running, or the report could not be read.
    pub fn read(path: &Path) -> io::Result<Self> {
        let mut stream = std::os::unix::net::UnixStream::connect(path)?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 8192];

        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(left))?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(length) if bytes.len() + length <= MAX_REPORT_LENGTH as usize => {
                    bytes.extend_from_slice(&chunk[..length]);
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "status report is too large",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(error) => return Err(error),
            }
        }
        let text = String::from_utf8(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        Self::from_json(&text).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the status socket sent something other than a report: {error}"),
            )
        })
    }
}

impl fmt::Display for StatusReport {
    /// The human-readable form `quantunnel status` prints.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "role       {}", self.role)?;
        writeln!(
            formatter,
            "interface  {}, UDP {}",
            self.interface, self.listen
        )?;
        writeln!(formatter, "identity   {}", self.identity)?;
        writeln!(
            formatter,
            "uptime     {} (version {})",
            uptime(self.uptime_seconds),
            self.version
        )?;

        if let Some(r) = &self.renewal {
            writeln!(
                formatter,
                "renewal    primary {}, planned hello {}, auth {}, {}, {}",
                r.primary,
                r.hello,
                r.auth,
                count(r.rekeys, "rekey"),
                count(r.fallbacks, "fallback")
            )?;
            writeln!(
                formatter,
                "auxiliary  {}{} UDP bytes sent {}, received {}, send errors {}",
                r.auxiliary,
                if r.auxiliary_disabled {
                    " (disabled)"
                } else {
                    ""
                },
                r.auxiliary_sent,
                r.auxiliary_received,
                r.send_errors
            )?;
        }

        if let Some(server) = &self.server {
            writeln!(
                formatter,
                "handshakes {} pending{}",
                server.pending_handshakes,
                if server.under_load {
                    ", under load: new clients need a cookie"
                } else {
                    ""
                }
            )?;
            writeln!(
                formatter,
                "arrived    {} datagrams since it started",
                server.datagrams_received
            )?;
        }

        for peer in &self.peers {
            let endpoint = match peer.endpoint {
                Some(endpoint) => format!(" at {endpoint}"),
                None => String::new(),
            };

            writeln!(
                formatter,
                "peer       {} {}, {}{endpoint}",
                peer.name, peer.identity, peer.state
            )?;
            writeln!(formatter, "           {}", peer.traffic)?;
        }

        Ok(())
    }
}

/// The Unix socket a tunnel answers status requests on.
///
/// Binding removes a socket file a previous process left behind. Dropping
/// the value removes the file again. The file is created with mode `0600`
/// whatever the process's umask is, so only its owner can read the report;
/// a program that wants to share it can change the mode afterwards.
#[derive(Debug)]
pub struct StatusSocket {
    listener: BoundListener,
    path: PathBuf,
}

impl StatusSocket {
    /// Binds `path`, replacing a stale socket but never any other kind of
    /// file. The directory is created if it is missing, as `/run/quantunnel`
    /// is when the tunnel is started by hand instead of as a service.
    ///
    /// Must be called inside a `tokio` runtime.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }

        let listener = bind_listener(path, SOCKET_MODE)?;

        Ok(Self {
            listener,
            path: path.to_owned(),
        })
    }

    /// Where the socket is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Answers every connection with a fresh report from `report`, for as
    /// long as it is polled.
    ///
    /// `report` returning `None` means there is no tunnel to ask any more;
    /// the connection is then closed without a document. A connection that
    /// fails, or whose reader does not take the report within two seconds,
    /// is logged and dropped, and the next one is accepted.
    pub async fn serve(&self, report: impl AsyncFnMut() -> Option<StatusReport>) {
        self.serve_with_timeout(report, SEND_TIMEOUT).await;
    }

    async fn serve_with_timeout(
        &self,
        mut report: impl AsyncFnMut() -> Option<StatusReport>,
        send_timeout: Duration,
    ) {
        // Bound memory and open streams even when many readers stall.
        const MAX_WRITERS: usize = 8;
        let mut writers = tokio::task::JoinSet::new();
        loop {
            while writers.try_join_next().is_some() {}
            if writers.len() >= MAX_WRITERS {
                writers.join_next().await;
            }
            let mut stream = match self.listener.socket.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    log::debug!("status socket: could not accept a connection: {error}");
                    // Not a tight loop on an error that repeats, such as
                    // running out of file descriptors.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };

            if let Some(report) = report().await {
                let mut document = report.to_json();

                document.push('\n');

                // A reader that connects and never reads must not keep
                // every later reader waiting.
                let sending = async move {
                    stream.write_all(document.as_bytes()).await?;
                    stream.shutdown().await
                };

                writers.spawn(async move {
                    match tokio::time::timeout(send_timeout, sending).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            log::debug!("status socket: could not send the report: {error}");
                        }
                        Err(_) => log::debug!("status socket: a reader did not take its report"),
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use std::time::Instant;

    use super::{
        PeerReport, ServerReport, StatusReport, StatusSocket, TrafficReport, bytes, state_label,
        uptime,
    };
    use crate::tunnel::{Traffic, TunnelState};

    /// A socket path that is unique in this process and removed afterwards.
    struct SocketPath(PathBuf);

    impl SocketPath {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);

            Self(std::env::temp_dir().join(format!(
                "qtun-status-{}-{}.sock",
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

    fn report() -> StatusReport {
        StatusReport {
            renewal: None,
            version: "0.3.0".to_owned(),
            role: "server".to_owned(),
            interface: "qtun0".to_owned(),
            identity: "ab".repeat(32),
            listen: "0.0.0.0:51820".parse().unwrap(),
            uptime_seconds: 90_061,
            peers: vec![
                PeerReport {
                    name: "laptop".to_owned(),
                    identity: "01".repeat(32),
                    state: state_label(TunnelState::Established).to_owned(),
                    endpoint: Some("198.51.100.7:40000".parse().unwrap()),
                    traffic: TrafficReport {
                        packets_sent: 8_421,
                        bytes_sent: 12_345_678,
                        packets_received: 1,
                        bytes_received: 24,
                        frames_rejected: 2,
                        rekeys: 3,
                        seconds_since_handshake: Some(42),
                        seconds_since_received: Some(1),
                    },
                },
                PeerReport {
                    name: "phone".to_owned(),
                    identity: "02".repeat(32),
                    state: state_label(TunnelState::Handshaking).to_owned(),
                    endpoint: None,
                    traffic: TrafficReport::default(),
                },
            ],
            server: Some(ServerReport {
                pending_handshakes: 1,
                under_load: false,
                datagrams_received: 12,
            }),
        }
    }

    #[test]
    fn json_round_trips_and_leaves_out_what_is_absent() {
        let report = report();
        let json = report.to_json();

        assert_eq!(StatusReport::from_json(&json).unwrap(), report);
        // The phone has no endpoint yet, so the key is simply not there.
        assert!(json.contains(r#""name":"phone","identity":"0202"#));
        assert!(!json.contains(r#""endpoint":null"#));

        let client = StatusReport {
            role: "client".to_owned(),
            server: None,
            ..report
        };

        assert!(!client.to_json().contains("server"));
        assert_eq!(StatusReport::from_json(&client.to_json()).unwrap(), client);
    }

    #[test]
    fn the_printed_form_has_one_line_per_fact() {
        let text = report().to_string();
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines[0], "role       server");
        assert_eq!(lines[1], "interface  qtun0, UDP 0.0.0.0:51820");
        assert_eq!(lines[2], format!("identity   {}", "ab".repeat(32)));
        assert_eq!(lines[3], "uptime     1d 1h 1m 1s (version 0.3.0)");
        assert_eq!(lines[4], "handshakes 1 pending");
        assert_eq!(lines[5], "arrived    12 datagrams since it started");
        assert_eq!(
            lines[6],
            format!(
                "peer       laptop {}, established at 198.51.100.7:40000",
                "01".repeat(32)
            )
        );
        assert_eq!(
            lines[7],
            "           sent 8421 packets (12.3 MB), received 1 packet (24 B), 3 rekeys, \
             2 frames rejected, handshake 42s ago, heard 1s ago"
        );
        assert_eq!(
            lines[8],
            format!("peer       phone {}, handshaking", "02".repeat(32))
        );
        assert_eq!(
            lines[9],
            "           sent 0 packets (0 B), received 0 packets (0 B), 0 rekeys, no handshake yet"
        );
        assert_eq!(lines.len(), 10);
    }

    #[test]
    fn traffic_report_turns_instants_into_seconds_ago() {
        let now = Instant::now();
        let traffic = Traffic {
            packets_sent: 5,
            bytes_sent: 500,
            last_handshake: Some(now - std::time::Duration::from_secs(90)),
            last_received: None,
            ..Traffic::default()
        };
        let report = TrafficReport::new(&traffic, now);

        assert_eq!(report.packets_sent, 5);
        assert_eq!(report.seconds_since_handshake, Some(90));
        assert_eq!(report.seconds_since_received, None);
        // A time in the future, from a clock that moved, is "now", not a panic.
        assert_eq!(
            TrafficReport::new(&traffic, now - std::time::Duration::from_secs(1_000))
                .seconds_since_handshake,
            Some(0)
        );
    }

    #[test]
    fn byte_counts_get_a_decimal_unit() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_000), "1.0 kB");
        assert_eq!(bytes(1_536), "1.5 kB");
        assert_eq!(bytes(12_345_678), "12.3 MB");
        assert_eq!(bytes(2_000_000_000), "2.0 GB");
        assert_eq!(bytes(7_000_000_000_000_000), "7.0 PB");
    }

    #[test]
    fn uptime_leaves_out_leading_zero_parts() {
        assert_eq!(uptime(0), "0s");
        assert_eq!(uptime(59), "59s");
        assert_eq!(uptime(60), "1m 0s");
        assert_eq!(uptime(3_600), "1h 0m 0s");
        assert_eq!(uptime(90_061), "1d 1h 1m 1s");
    }

    #[tokio::test]
    async fn the_socket_answers_each_connection_with_the_current_report() {
        let path = SocketPath::new();
        let socket = StatusSocket::bind(&path.0).unwrap();
        let expected = report();
        let serving = {
            let expected = expected.clone();

            async move { socket.serve(async || Some(expected.clone())).await }
        };
        let reading = tokio::task::spawn_blocking({
            let path = path.0.clone();

            move || {
                (
                    StatusReport::read(&path).unwrap(),
                    StatusReport::read(&path).unwrap(),
                )
            }
        });

        let (first, second) = tokio::select! {
            () = serving => unreachable!("serve never returns"),
            read = reading => read.unwrap(),
        };

        assert_eq!(first, expected);
        assert_eq!(second, expected);
    }

    #[tokio::test]
    async fn the_socket_file_is_private_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;

        let path = SocketPath::new();
        let _socket = StatusSocket::bind(&path.0).unwrap();
        let mode = std::fs::metadata(&path.0).unwrap().permissions().mode();

        assert_eq!(mode & 0o777, 0o600);

        // Nothing is left of the temporary name it was bound under.
        let directory = path.0.parent().unwrap();
        let prefix = path.0.file_name().unwrap().to_str().unwrap().to_owned();
        let leftovers = std::fs::read_dir(directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();

                name.starts_with(&prefix) && name.ends_with(".tmp")
            })
            .count();

        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn a_reader_that_never_reads_does_not_block_the_next() {
        let path = SocketPath::new();
        let socket = StatusSocket::bind(&path.0).unwrap();

        // Far larger than a socket buffer, so sending waits for the reader.
        let mut expected = report();
        let peer = expected.peers[0].clone();

        expected.peers = vec![peer; 20_000];

        let serving = {
            let expected = expected.clone();

            async move {
                socket
                    .serve_with_timeout(async || Some(expected.clone()), Duration::from_millis(100))
                    .await;
            }
        };
        let reading = tokio::task::spawn_blocking({
            let path = path.0.clone();

            move || {
                // Connects first and never reads; kept open until the end.
                let stuck = std::os::unix::net::UnixStream::connect(&path).unwrap();
                let report = StatusReport::read(&path).unwrap();

                drop(stuck);
                report
            }
        });

        let read = tokio::select! {
            () = serving => unreachable!("serve never returns"),
            read = reading => read.unwrap(),
        };

        assert_eq!(read.peers.len(), 20_000);
    }

    #[tokio::test]
    async fn a_report_of_none_closes_the_connection_without_a_document() {
        let path = SocketPath::new();
        let socket = StatusSocket::bind(&path.0).unwrap();
        let reading = tokio::task::spawn_blocking({
            let path = path.0.clone();

            move || StatusReport::read(&path)
        });

        let result = tokio::select! {
            () = socket.serve(async || None) => unreachable!("serve never returns"),
            read = reading => read.unwrap(),
        };

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn binding_replaces_a_stale_socket_but_not_another_file() {
        let path = SocketPath::new();

        // A socket file a dead process left behind.
        drop(std::os::unix::net::UnixListener::bind(&path.0).unwrap());
        assert!(path.0.exists());

        let socket = StatusSocket::bind(&path.0).unwrap();

        assert_eq!(socket.path(), path.0);
        drop(socket);
        assert!(!path.0.exists(), "dropping the socket removes its file");

        std::fs::write(&path.0, b"not a socket").unwrap();

        let error = StatusSocket::bind(&path.0).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path.0).unwrap(), b"not a socket");
    }

    #[tokio::test]
    async fn publishing_and_dropping_leave_unrelated_names_alone() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("private");
        let path = parent.join("status.sock");
        let listener = StatusSocket::bind(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            StatusSocket::bind(&path).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        drop(listener);
        let predictable = parent.join(format!("status.sock.{}.tmp", std::process::id()));
        std::fs::write(&predictable, "keep").unwrap();
        symlink(&predictable, &path).unwrap();
        assert!(StatusSocket::bind(&path).is_err());
        assert!(path.is_symlink());
        std::fs::remove_file(&path).unwrap();

        let listener = StatusSocket::bind(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        drop(listener);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "replacement");
        assert_eq!(std::fs::read_to_string(predictable).unwrap(), "keep");
        assert_eq!(std::fs::read_dir(parent).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn staging_does_not_shorten_the_linux_socket_path_limit() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let name = "x".repeat(107 - directory.path().as_os_str().len() - 1);
        let path = directory.path().join(&name);
        let listener = StatusSocket::bind(&path).unwrap();
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        assert!(StatusSocket::bind(&directory.path().join(format!("{name}x"))).is_err());
        drop(listener);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn unprotected_shared_directories_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            StatusSocket::bind(&directory.path().join("status.sock"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn reading_where_nothing_listens_fails_at_once() {
        let path = SocketPath::new();
        let started = std::time::Instant::now();

        assert!(StatusReport::read(&path.0).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
