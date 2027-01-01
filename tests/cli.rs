//! Runs the built `quantunnel` binary the way a user would.
//!
//! `quantunnel up` needs privileges and is not exercised here beyond the point
//! where it would create the interface.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use quantunnel::runtime::StatusReport;
use quantunnel::runtime::status::{PeerReport, TrafficReport};

/// A directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);

        let path = std::env::temp_dir().join(format!(
            "quantunnel-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));

        fs::create_dir_all(&path).unwrap();

        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn quantunnel(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quantunnel"))
        .args(arguments)
        .env_remove("QUANTUNNEL_LOG")
        .output()
        .expect("quantunnel should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Runs a command that must succeed and returns what it printed.
fn succeed(arguments: &[&str]) -> String {
    let output = quantunnel(arguments);

    assert!(
        output.status.success(),
        "quantunnel {arguments:?} failed: {}",
        stderr(&output)
    );

    stdout(&output)
}

/// Runs a command that must fail and returns its error message.
fn fail(arguments: &[&str]) -> String {
    let output = quantunnel(arguments);

    assert_eq!(
        output.status.code(),
        Some(1),
        "quantunnel {arguments:?} should exit with 1; stdout: {}",
        stdout(&output)
    );

    let message = stderr(&output);

    assert!(message.starts_with("error: "), "{message}");

    message
}

/// Creates client and server keys and both configuration files.
fn provision(directory: &TempDir) -> (PathBuf, PathBuf) {
    for name in ["client", "server"] {
        succeed(&[
            "keygen",
            text(&directory.file(&format!("{name}.key"))),
            text(&directory.file(&format!("{name}.pub"))),
        ]);
    }

    let client = directory.file("client.toml");
    let server = directory.file("server.toml");

    fs::write(
        &client,
        r#"
[interface]
role = "client"
address = "10.210.0.2/24"
private_key = "client.key"

[peer]
public_key = "server.pub"
endpoint = "127.0.0.1:51820"
allowed_ips = ["10.210.0.1/32"]
"#,
    )
    .unwrap();
    fs::write(
        &server,
        r#"
[interface]
role = "server"
address = "10.210.0.1/24"
private_key = "server.key"
listen = "127.0.0.1:51820"

[[peer]]
name = "laptop"
public_key = "client.pub"
allowed_ips = ["10.210.0.2/32"]
"#,
    )
    .unwrap();

    (client, server)
}

#[test]
fn keygen_writes_both_files_and_id_matches() {
    let directory = TempDir::new();
    let (private, public) = (directory.file("a.key"), directory.file("a.pub"));
    let printed = succeed(&["keygen", text(&private), text(&public)]);
    let identity_id = succeed(&["id", text(&public)]);

    assert_eq!(fs::metadata(&private).unwrap().len(), 96);
    assert_eq!(fs::metadata(&public).unwrap().len(), 1216);
    assert_eq!(
        fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(identity_id.trim().len(), 64);
    assert!(identity_id.trim().chars().all(|c| c.is_ascii_hexdigit()));
    assert!(printed.contains(identity_id.trim()));
}

#[test]
fn keygen_refuses_to_overwrite() {
    let directory = TempDir::new();
    let (private, public) = (directory.file("a.key"), directory.file("a.pub"));

    succeed(&["keygen", text(&private), text(&public)]);

    let before = fs::read(&private).unwrap();
    let message = fail(&["keygen", text(&private), text(&directory.file("b.pub"))]);

    assert!(message.contains("a.key"), "{message}");
    assert_eq!(fs::read(&private).unwrap(), before);
}

#[test]
fn id_rejects_a_private_key_file() {
    let directory = TempDir::new();
    let (private, public) = (directory.file("a.key"), directory.file("a.pub"));

    succeed(&["keygen", text(&private), text(&public)]);

    let message = fail(&["id", text(&private)]);

    assert!(message.contains("1216 bytes"), "{message}");
}

#[test]
fn check_accepts_matching_client_and_server_configurations() {
    let directory = TempDir::new();
    let (client, server) = provision(&directory);
    let client_report = succeed(&["check", text(&client)]);
    let server_report = succeed(&["check", text(&server)]);
    let client_id = succeed(&["id", text(&directory.file("client.pub"))]);
    let server_id = succeed(&["id", text(&directory.file("server.pub"))]);

    assert!(
        client_report.contains("role       client"),
        "{client_report}"
    );
    assert!(
        client_report.contains("qtun0 10.210.0.2/24"),
        "{client_report}"
    );
    assert!(
        client_report.contains("status     no socket"),
        "{client_report}"
    );
    assert!(
        server_report.contains("role       server"),
        "{server_report}"
    );
    assert!(server_report.contains("laptop"), "{server_report}");

    // Each side reports its own identity and the other's as its peer.
    for report in [&client_report, &server_report] {
        assert!(report.contains(client_id.trim()), "{report}");
        assert!(report.contains(server_id.trim()), "{report}");
    }
}

#[test]
fn check_works_with_a_relative_configuration_path() {
    let directory = TempDir::new();

    provision(&directory);

    let output = Command::new(env!("CARGO_BIN_EXE_quantunnel"))
        .args(["check", "client.toml"])
        .current_dir(&directory.0)
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn check_names_the_invalid_key() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let original = fs::read_to_string(&client).unwrap();

    fs::write(&client, original.replace("10.210.0.2/24", "10.210.0.0/24")).unwrap();

    assert!(fail(&["check", text(&client)]).starts_with("error: interface.address:"));

    fs::write(&client, format!("{original}\n[client]\nmtu = 1400\n")).unwrap();

    assert!(fail(&["check", text(&client)]).contains("unknown field `mtu`"));

    fs::write(
        &client,
        format!("{original}\n[client]\nkill_switch = true\n"),
    )
    .unwrap();

    assert!(fail(&["check", text(&client)]).starts_with("error: client.kill_switch:"));
}

#[test]
fn check_reports_the_firewall_settings() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let original = fs::read_to_string(&client).unwrap();

    assert!(
        succeed(&["check", text(&client)]).contains("firewall   kill switch off, IPv6 unchanged")
    );

    fs::write(
        &client,
        format!("{original}\n[client]\nfull_tunnel = true\n"),
    )
    .unwrap();

    assert!(
        succeed(&["check", text(&client)]).contains("firewall   kill switch off, IPv6 blocked")
    );

    fs::write(
        &client,
        format!("{original}\n[client]\nfull_tunnel = true\nkill_switch = true\nallow_lan = true\n"),
    )
    .unwrap();

    assert!(
        succeed(&["check", text(&client)])
            .contains("firewall   kill switch on (private networks allowed), IPv6 blocked")
    );
}

#[test]
fn kill_switch_off_is_a_command() {
    let help = succeed(&["kill-switch", "--help"]);

    assert!(help.contains("off"), "{help}");
    assert_eq!(quantunnel(&["kill-switch"]).status.code(), Some(2));
}

#[test]
fn check_refuses_a_private_key_other_users_can_read() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);

    fs::set_permissions(
        directory.file("client.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let message = fail(&["check", text(&client)]);

    assert!(message.contains("chmod 600"), "{message}");
}

#[test]
fn check_refuses_a_peer_with_this_hosts_own_identity() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let original = fs::read_to_string(&client).unwrap();

    fs::write(&client, original.replace("server.pub", "client.pub")).unwrap();

    let message = fail(&["check", text(&client)]);

    assert!(message.contains("own identity"), "{message}");
}

/// Adds a `[[peer]]` section to a server configuration file.
fn add_peer(server: &Path, name: &str, public_key: &str, allowed_ips: &str) {
    let mut config = fs::read_to_string(server).unwrap();

    config.push_str(&format!(
        "\n[[peer]]\nname = {name:?}\npublic_key = {public_key:?}\nallowed_ips = [{allowed_ips:?}]\n"
    ));
    fs::write(server, config).unwrap();
}

#[test]
fn check_lists_every_peer_of_a_server() {
    let directory = TempDir::new();
    let (_, server) = provision(&directory);

    succeed(&[
        "keygen",
        text(&directory.file("phone.key")),
        text(&directory.file("phone.pub")),
    ]);
    add_peer(&server, "phone", "phone.pub", "10.210.0.3/32");

    let report = succeed(&["check", text(&server)]);
    let phone_id = succeed(&["id", text(&directory.file("phone.pub"))]);
    let peers: Vec<&str> = report
        .lines()
        .filter(|line| line.starts_with("peer "))
        .collect();

    assert_eq!(peers.len(), 2, "{report}");
    assert!(peers[0].contains("laptop") && peers[0].contains("10.210.0.2/32"));
    assert!(peers[1].contains("phone") && peers[1].contains("10.210.0.3/32"));
    assert!(peers[1].contains(phone_id.trim()), "{report}");
    // A server does not know where its peers are until they connect.
    assert!(!report.contains(" at "), "{report}");
}

#[test]
fn check_refuses_two_peers_with_one_identity_or_one_address() {
    let directory = TempDir::new();
    let (_, server) = provision(&directory);
    let original = fs::read_to_string(&server).unwrap();

    add_peer(&server, "copy", "client.pub", "10.210.0.3/32");

    let message = fail(&["check", text(&server)]);

    assert!(message.contains("same identity"), "{message}");
    assert!(
        message.contains("laptop") && message.contains("copy"),
        "{message}"
    );

    fs::write(&server, &original).unwrap();
    succeed(&[
        "keygen",
        text(&directory.file("phone.key")),
        text(&directory.file("phone.pub")),
    ]);
    add_peer(&server, "phone", "phone.pub", "10.210.0.2/32");

    assert!(fail(&["check", text(&server)]).starts_with("error: peer[1].allowed_ips:"));
}

#[test]
fn check_explains_that_a_server_peer_has_no_endpoint() {
    let directory = TempDir::new();
    let (_, server) = provision(&directory);
    let original = fs::read_to_string(&server).unwrap();

    fs::write(
        &server,
        original.replace(
            "name = \"laptop\"",
            "name = \"laptop\"\nendpoint = \"198.51.100.7:40000\"",
        ),
    )
    .unwrap();

    let message = fail(&["check", text(&server)]);

    assert!(message.starts_with("error: peer[0].endpoint:"), "{message}");
    assert!(message.contains("remove this key"), "{message}");
}

#[test]
fn check_reports_missing_files() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);

    fs::remove_file(directory.file("server.pub")).unwrap();

    assert!(fail(&["check", text(&client)]).contains("server.pub"));
    assert!(fail(&["check", text(&directory.file("absent.toml"))]).contains("absent.toml"));
}

#[test]
fn up_validates_before_it_touches_the_system() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let original = fs::read_to_string(&client).unwrap();

    fs::write(&client, original.replace("127.0.0.1:51820", "127.0.0.1:0")).unwrap();

    assert!(fail(&["up", text(&client)]).starts_with("error: peer.endpoint:"));
}

#[test]
fn help_lists_every_command_and_bad_usage_exits_with_2() {
    let help = succeed(&["--help"]);

    for command in [
        "keygen",
        "id",
        "check",
        "up",
        "status",
        "invite",
        "join",
        "revoke",
        "kill-switch",
        "daemon",
        "net",
    ] {
        assert!(help.contains(command), "{help}");
    }

    assert_eq!(quantunnel(&[]).status.code(), Some(2));
    assert_eq!(quantunnel(&["frobnicate"]).status.code(), Some(2));
    assert_eq!(quantunnel(&["keygen", "only-one"]).status.code(), Some(2));
    assert_eq!(
        quantunnel(&["--log-level", "loud", "id", "x"])
            .status
            .code(),
        Some(2)
    );
    assert!(succeed(&["--version"]).starts_with("quantunnel "));
}

/// Adds a status socket under `directory` to the client configuration.
fn with_status_socket(directory: &TempDir, client: &Path) -> PathBuf {
    let socket = directory.file("qtun0.sock");
    let original = fs::read_to_string(client).unwrap();

    fs::write(
        client,
        original.replace(
            "private_key = \"client.key\"",
            &format!(
                "private_key = \"client.key\"\nstatus_socket = \"{}\"",
                socket.display()
            ),
        ),
    )
    .unwrap();

    socket
}

#[test]
fn status_without_a_socket_in_the_configuration_says_what_to_add() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let message = fail(&["status", text(&client)]);

    assert!(message.contains("interface.status_socket"), "{message}");
}

#[test]
fn status_when_nothing_listens_asks_whether_the_tunnel_runs() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let socket = with_status_socket(&directory, &client);

    assert!(
        succeed(&["check", text(&client)])
            .contains(&format!("status     socket {}", socket.display()))
    );

    let message = fail(&["status", text(&client)]);

    assert!(message.contains("is the tunnel running?"), "{message}");
    assert!(message.contains("qtun0.sock"), "{message}");
}

#[test]
fn status_prints_what_the_running_tunnel_reports() {
    let directory = TempDir::new();
    let (client, _) = provision(&directory);
    let socket = with_status_socket(&directory, &client);
    let report = StatusReport {
        renewal: None,
        version: "9.9.9".to_owned(),
        role: "client".to_owned(),
        interface: "qtun0".to_owned(),
        identity: "ab".repeat(32),
        listen: "0.0.0.0:43210".parse().unwrap(),
        uptime_seconds: 125,
        peers: vec![PeerReport {
            name: "server".to_owned(),
            identity: "cd".repeat(32),
            state: "established".to_owned(),
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            traffic: TrafficReport {
                packets_sent: 10,
                bytes_sent: 1_200,
                packets_received: 7,
                bytes_received: 900,
                frames_rejected: 0,
                rekeys: 1,
                seconds_since_handshake: Some(5),
                seconds_since_received: Some(2),
            },
        }],
        server: None,
    };

    // A stand-in for the running tunnel: answers two connections.
    let listener = UnixListener::bind(&socket).unwrap();
    let document = format!("{}\n", report.to_json());
    let tunnel = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();

            stream.write_all(document.as_bytes()).unwrap();
        }
    });

    let printed = succeed(&["status", text(&client)]);

    assert!(printed.contains("role       client"), "{printed}");
    assert!(
        printed.contains("uptime     2m 5s (version 9.9.9)"),
        "{printed}"
    );
    assert!(
        printed.contains(&format!(
            "peer       server {}, established at 127.0.0.1:51820",
            "cd".repeat(32)
        )),
        "{printed}"
    );
    assert!(
        printed.contains(
            "           sent 10 packets (1.2 kB), received 7 packets (900 B), 1 rekey, \
             handshake 5s ago, heard 2s ago"
        ),
        "{printed}"
    );

    let json = succeed(&["status", text(&client), "--json"]);

    assert_eq!(StatusReport::from_json(&json).unwrap(), report);
    tunnel.join().unwrap();
}

/// Writes a server configuration with no peers and its key.
fn empty_server(directory: &TempDir) -> PathBuf {
    let server = directory.file("office.toml");

    succeed(&[
        "keygen",
        text(&directory.file("server.key")),
        text(&directory.file("server.pub")),
    ]);
    fs::write(
        &server,
        "[interface]\nrole = \"server\"\naddress = \"10.210.0.1/24\"\n\
         private_key = \"server.key\"\nlisten = \"0.0.0.0:51820\"\n",
    )
    .unwrap();

    server
}

#[test]
fn invite_and_join_produce_two_configurations_that_match() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let invite = directory.file("laptop.invite");
    let device = directory.file("device");

    // A server with no peers yet is a valid place to start.
    assert!(succeed(&["check", text(&server)]).contains("role       server"));

    let invited = succeed(&[
        "invite",
        text(&server),
        "laptop",
        "--endpoint",
        "203.0.113.10:51820",
        "--full-tunnel",
        "--dns",
        "10.210.0.1",
        "--kill-switch",
        "--output",
        text(&invite),
    ]);

    assert!(invited.contains("address    10.210.0.2/24"), "{invited}");
    assert!(invited.contains("quantunnel net join"), "{invited}");
    // Nothing to run on the server: it sees that its file has changed.
    assert!(
        invited.contains("A running server takes the device on by itself"),
        "{invited}"
    );
    assert!(!invited.contains("reload"), "{invited}");
    assert!(
        invited.contains("3. Delete the invite file on both sides."),
        "{invited}"
    );

    let joined = succeed(&["join", text(&invite), "--dir", text(&device)]);

    assert!(joined.contains("joined     office as laptop"), "{joined}");

    let server_report = succeed(&["check", text(&server)]);
    let client_report = succeed(&["check", text(&device.join("office.toml"))]);
    let client_id = succeed(&["id", text(&device.join("office.pub"))]);
    let server_id = succeed(&["id", text(&directory.file("server.pub"))]);

    // Each side names the other's identity as its peer.
    for report in [&server_report, &client_report] {
        assert!(report.contains(client_id.trim()), "{report}");
        assert!(report.contains(server_id.trim()), "{report}");
    }

    assert!(
        server_report.contains("peer       laptop"),
        "{server_report}"
    );
    assert!(
        server_report.contains("allowed 10.210.0.2/32"),
        "{server_report}"
    );
    assert!(
        client_report.contains("at 203.0.113.10:51820, allowed 0.0.0.0/0"),
        "{client_report}"
    );
    assert!(
        client_report.contains("routing    full tunnel on, DNS 10.210.0.1"),
        "{client_report}"
    );
    assert!(
        client_report.contains("firewall   kill switch on, IPv6 blocked"),
        "{client_report}"
    );
}

#[test]
fn a_device_invited_for_a_limited_time_is_shown_with_its_limit() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let invite = directory.file("guest.invite");
    let invited = succeed(&[
        "invite",
        text(&server),
        "guest",
        "--endpoint",
        "203.0.113.10:51820",
        "--expires",
        "24h",
        "--output",
        text(&invite),
    ]);

    assert!(invited.contains("expires    20"), "{invited}");
    assert!(
        invited.contains("the server stops serving it then"),
        "{invited}"
    );

    let written = std::fs::read_to_string(&server).unwrap();

    assert!(written.contains("\nexpires     = 20"), "{written}");

    let report = succeed(&["check", text(&server)]);

    assert!(report.contains("peer       guest"), "{report}");
    assert!(report.contains(", served until 20"), "{report}");

    // The same file after the moment has come.
    let line = written
        .lines()
        .find(|line| line.starts_with("expires"))
        .unwrap();

    std::fs::write(
        &server,
        written.replace(line, "expires     = 2020-01-01T00:00:00Z"),
    )
    .unwrap();

    let report = succeed(&["check", text(&server)]);

    assert!(
        report.contains(", not served: its time was up at 2020-01-01T00:00:00Z"),
        "{report}"
    );
}

#[test]
fn a_limit_that_is_not_a_length_of_time_is_refused_before_anything_is_changed() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let before = std::fs::read_to_string(&server).unwrap();

    for (limit, reason) in [
        ("soon", "such as 30m, 24h, 7d or 2w"),
        ("24", "such as 30m, 24h, 7d or 2w"),
        ("h", "such as 30m, 24h, 7d or 2w"),
        ("-1h", "such as 30m, 24h, 7d or 2w"),
        ("0d", "no time at all"),
        ("600w", "longer than ten years"),
    ] {
        let output = quantunnel(&[
            "invite",
            text(&server),
            "guest",
            "--endpoint",
            "203.0.113.10:51820",
            &format!("--expires={limit}"),
            "--output",
            text(&directory.file("guest.invite")),
        ]);
        let refused = stderr(&output);

        // Refused while reading the command line, like any bad usage.
        assert_eq!(output.status.code(), Some(2), "{limit}: {refused}");
        assert!(refused.contains(reason), "{limit}: {refused}");
    }

    assert_eq!(std::fs::read_to_string(&server).unwrap(), before);
    assert!(!directory.file("guest.invite").exists());
}

#[test]
fn invite_refuses_what_it_cannot_do_and_changes_nothing() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let before = fs::read_to_string(&server).unwrap();
    let invite = directory.file("laptop.invite");

    // The server listens on every address; a device needs a real one.
    assert!(
        fail(&["invite", text(&server), "laptop", "--output", text(&invite)])
            .contains("--endpoint")
    );
    assert!(
        fail(&[
            "invite",
            text(&server),
            "laptop",
            "--endpoint",
            "203.0.113.10:51820",
            "--kill-switch",
            "--output",
            text(&invite),
        ])
        .starts_with("error: client.kill_switch:")
    );

    // An invite file in the way is noticed before the server is touched.
    fs::write(&invite, "in the way").unwrap();
    assert!(
        fail(&[
            "invite",
            text(&server),
            "laptop",
            "--endpoint",
            "203.0.113.10:51820",
            "--output",
            text(&invite),
        ])
        .contains("already exists")
    );

    assert_eq!(fs::read_to_string(&server).unwrap(), before);
    assert!(!directory.file("peers/laptop.pub").exists());
    assert!(
        fail(&["join", text(&invite), "--dir", text(&directory.file("d"))])
            .starts_with("error: not a usable invite:")
    );
}

#[test]
fn revoke_removes_an_invited_device() {
    let directory = TempDir::new();
    let server = empty_server(&directory);

    for name in ["laptop", "phone"] {
        succeed(&[
            "invite",
            text(&server),
            name,
            "--endpoint",
            "203.0.113.10:51820",
            "--output",
            text(&directory.file(&format!("{name}.invite"))),
        ]);
    }

    assert!(succeed(&["revoke", text(&server), "laptop"]).contains("removed    laptop"));

    let report = succeed(&["check", text(&server)]);

    assert!(!report.contains("peer       laptop"), "{report}");
    assert!(report.contains("peer       phone"), "{report}");
    assert!(!directory.file("peers/laptop.pub").exists());
    assert!(fail(&["revoke", text(&server), "laptop"]).contains("no peer called"));
}

#[test]
fn server_setup_writes_a_server_that_checks_and_invites_by_itself() {
    let directory = TempDir::new();
    let networks = directory.file("networks");
    let printed = succeed(&[
        "server",
        "setup",
        "home",
        "--dir",
        text(&networks),
        "--endpoint",
        "203.0.113.10",
        "--port",
        "4500",
    ]);
    let config = networks.join("home.toml");

    for expected in [
        "network    home",
        "listens    UDP port 4500 on every address",
        "reached at 203.0.113.10:4500",
        "through this machine, the internet",
        "allow UDP port 4500",
        // Outside /etc/quantunnel nothing is started, and the name alone
        // would not find the file.
        &format!("Start it:  sudo quantunnel up {}", config.display()),
        &format!(
            "sudo quantunnel invite {} laptop --full-tunnel --dns 9.9.9.9 --kill-switch",
            config.display()
        ),
    ] {
        assert!(
            printed.contains(expected),
            "{expected:?} is not in:\n{printed}"
        );
    }

    let report = succeed(&["check", text(&config)]);

    assert!(report.contains("role       server"), "{report}");
    assert!(report.contains("UDP 0.0.0.0:4500"), "{report}");
    assert!(report.contains("reached at 203.0.113.10:4500"), "{report}");
    assert!(
        report.contains("traffic    passed on to other networks"),
        "{report}"
    );

    // The invite needs no --endpoint, and the device gets the server's.
    let invite = directory.file("laptop.invite");
    let invited = succeed(&[
        "invite",
        text(&config),
        "laptop",
        "--full-tunnel",
        "--dns",
        "9.9.9.9",
        "--kill-switch",
        "--output",
        text(&invite),
    ]);

    assert!(invited.contains("address    10.210.0.2/24"), "{invited}");

    let device = directory.file("device");

    succeed(&["join", text(&invite), "--dir", text(&device)]);

    let joined = succeed(&["check", text(&device.join("home.toml"))]);

    assert!(joined.contains("at 203.0.113.10:4500"), "{joined}");
    assert!(joined.contains("full tunnel on"), "{joined}");

    // A second setup never replaces the first.
    let refused = fail(&[
        "server",
        "setup",
        "home",
        "--dir",
        text(&networks),
        "--endpoint",
        "198.51.100.1",
    ]);

    assert!(refused.contains("already exists"), "{refused}");
    assert!(succeed(&["check", text(&config)]).contains("203.0.113.10:4500"));
}

#[test]
fn a_server_set_up_with_a_host_name_hands_that_name_to_its_devices() {
    let directory = TempDir::new();
    let networks = directory.file("networks");
    let printed = succeed(&[
        "server",
        "setup",
        "home",
        "--dir",
        text(&networks),
        "--endpoint",
        "Home.Example.net",
        "--port",
        "4500",
    ]);
    let config = networks.join("home.toml");

    assert!(
        printed.contains("reached at home.example.net:4500"),
        "{printed}"
    );
    assert!(succeed(&["check", text(&config)]).contains("reached at home.example.net:4500"));

    let invite = directory.file("laptop.invite");

    succeed(&[
        "invite",
        text(&config),
        "laptop",
        "--full-tunnel",
        "--kill-switch",
        "--output",
        text(&invite),
    ]);

    let device = directory.file("device");
    let joined = succeed(&["join", text(&invite), "--dir", text(&device)]);

    assert!(joined.contains("at home.example.net:4500"), "{joined}");
    assert!(
        succeed(&["check", text(&device.join("home.toml"))]).contains("at home.example.net:4500")
    );

    // One invite can still say otherwise.
    let other = directory.file("phone.invite");

    succeed(&[
        "invite",
        text(&config),
        "phone",
        "--endpoint",
        "other.example.net:4500",
        "--output",
        text(&other),
    ]);
    assert!(
        std::fs::read_to_string(&other)
            .unwrap()
            .contains("endpoint = \"other.example.net:4500\"")
    );
}

#[test]
fn the_doctor_judges_a_server_and_fails_when_something_has_to_be_put_right() {
    let directory = TempDir::new();
    let networks = directory.file("networks");
    let printed = succeed(&[
        "server",
        "setup",
        "home",
        "--dir",
        text(&networks),
        "--endpoint",
        "10.1.2.3",
        "--no-nat",
        "--no-start",
    ]);
    let config = networks.join("home.toml");

    assert!(
        printed.contains(&format!(
            "sudo quantunnel server doctor {}",
            config.display()
        )),
        "{printed}"
    );

    // Nothing runs it, which is the one thing that has to be put right.
    let output = quantunnel(&["server", "doctor", text(&config)]);
    let examined = stdout(&output);

    assert_eq!(output.status.code(), Some(1), "{examined}");
    assert_eq!(
        stderr(&output).trim(),
        "error: 1 of the above has to be put right"
    );

    for expected in [
        &format!("Looking at home ({})", config.display()),
        "problem  The server is not running.",
        &format!("         sudo quantunnel up {}", config.display()),
        "note     No device has been invited yet.",
        &format!(
            "         sudo quantunnel invite {} laptop\n",
            config.display()
        ),
        "warning  Devices are told to find this server at 10.1.2.3:51820, a private address.",
        "note     This server does not pass traffic on to the internet",
    ] {
        assert!(
            examined.contains(expected),
            "{expected:?} is not in:\n{examined}"
        );
    }

    // A device's configuration is not a server.
    let invite = directory.file("laptop.invite");

    succeed(&["invite", text(&config), "laptop", "--output", text(&invite)]);

    let device = directory.file("device");

    succeed(&["join", text(&invite), "--dir", text(&device)]);
    assert!(
        fail(&["server", "doctor", text(&device.join("home.toml"))])
            .contains("is a device's configuration")
    );
}

#[test]
fn server_setup_says_what_it_needs_and_refuses_what_cannot_work() {
    let directory = TempDir::new();
    let networks = directory.file("networks");
    let base = ["server", "setup", "home", "--dir", text(&networks)];
    let setup = |extra: &[&'static str]| [&base[..], extra].concat();

    for (extra, expected) in [
        (
            &["--endpoint", "some where"][..],
            "Give an address or a host name",
        ),
        (
            &["--endpoint", "203.0.113"][..],
            "neither an IP address nor a host name",
        ),
        (&["--endpoint", "0.0.0.0"][..], "server.endpoint"),
        (
            &["--endpoint", "203.0.113.10", "--address", "10.0.0.0/24"][..],
            "interface.address",
        ),
        (
            &["--endpoint", "203.0.113.10", "--address", "ten"][..],
            "is not an address with a prefix",
        ),
        (&["--endpoint", "203.0.113.10", "--port", "0"][..], "port 0"),
    ] {
        let printed = fail(&setup(extra));

        assert!(printed.contains(expected), "{extra:?}: {printed}");
        assert!(!networks.exists(), "{extra:?} left files behind");
    }

    // Without translation the server says so, and suggests a plain invite.
    let printed = succeed(&setup(&["--endpoint", "203.0.113.10:51820", "--no-nat"]));

    assert!(
        printed.contains("devices reach this machine and each other"),
        "{printed}"
    );
    assert!(!printed.contains("--full-tunnel"), "{printed}");
    assert!(
        succeed(&["check", text(&networks.join("home.toml"))])
            .contains("traffic    between the peers and this host only")
    );
}

/// A `quantunnel daemon` that is stopped when the test ends.
struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Daemon {
    /// Starts a daemon for the networks in `directory/networks` and waits
    /// until it takes requests.
    fn start(directory: &TempDir) -> Self {
        let socket = directory.file("run/control.sock");
        let child = Command::new(env!("CARGO_BIN_EXE_quantunnel"))
            .args([
                "daemon",
                "--dir",
                text(&directory.file("networks")),
                "--socket",
                text(&socket),
                "--state",
                text(&directory.file("state/daemon.json")),
            ])
            .env_remove("QUANTUNNEL_LOG")
            .env_remove("NOTIFY_SOCKET")
            .stderr(Stdio::null())
            .spawn()
            .expect("the daemon should start");
        let started = Instant::now();

        while !socket.exists() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the daemon did not open its socket"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        Self { child, socket }
    }

    fn net(&self, arguments: &[&str]) -> Output {
        let mut all = vec!["net", "--socket", text(&self.socket)];

        all.extend_from_slice(arguments);

        quantunnel(&all)
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.net(arguments);

        assert!(
            output.status.success(),
            "quantunnel net {arguments:?} failed: {}",
            stderr(&output)
        );

        stdout(&output)
    }

    fn fail(&self, arguments: &[&str]) -> String {
        let output = self.net(arguments);

        assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));

        stderr(&output)
    }

    /// Asks the daemon to stop the way a service manager does, and returns
    /// whether it exited cleanly.
    fn stop(mut self) -> bool {
        Command::new("kill")
            .arg(self.child.id().to_string())
            .status()
            .unwrap();

        self.child.wait().unwrap().success()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn net_commands_say_when_no_daemon_is_running() {
    let directory = TempDir::new();
    let socket = directory.file("absent.sock");

    // A network's name is optional for `status` and `disconnect`.
    let commands: [&[&str]; 8] = [
        &["list"],
        &["status"],
        &["status", "office"],
        &["status", "office", "--json"],
        &["status", "--json"],
        &["connect", "office"],
        &["disconnect"],
        &["disconnect", "office"],
    ];

    for command in commands {
        let mut all = vec!["net", "--socket", text(&socket)];

        all.extend_from_slice(command);

        let message = fail(&all);

        assert!(
            message.contains("daemon is not running"),
            "{command:?}: {message}"
        );
    }
}

#[test]
fn the_daemon_joins_lists_and_leaves_networks_for_an_unprivileged_client() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let invite = directory.file("laptop.invite");

    succeed(&[
        "invite",
        text(&server),
        "laptop",
        "--endpoint",
        "203.0.113.10:51820",
        "--network",
        "work",
        "--output",
        text(&invite),
    ]);

    let daemon = Daemon::start(&directory);
    let mode = fs::metadata(&daemon.socket).unwrap().permissions().mode();

    assert_eq!(mode & 0o777, 0o600, "the control socket is not private");
    assert!(daemon.succeed(&["list"]).contains("no networks yet"));
    assert_eq!(daemon.succeed(&["status"]).trim(), "not connected");
    assert_eq!(daemon.succeed(&["disconnect"]).trim(), "not connected");

    assert!(
        daemon
            .succeed(&["join", text(&invite)])
            .contains("joined work")
    );
    assert!(daemon.fail(&["join", text(&invite)]).contains("already"));

    let listed = daemon.succeed(&["list"]);

    assert!(listed.starts_with("work "), "{listed}");
    assert!(listed.contains("disconnected"), "{listed}");
    assert!(
        listed.contains("10.210.0.2/24 via 203.0.113.10:51820"),
        "{listed}"
    );

    let json: serde_json::Value =
        serde_json::from_str(&daemon.succeed(&["list", "--json"])).unwrap();

    assert_eq!(json["result"], "networks");
    assert_eq!(json["networks"][0]["name"], "work");
    assert_eq!(json["networks"][0]["state"], "disconnected");

    // What `join` wrote is an ordinary configuration.
    succeed(&["check", text(&directory.file("networks/work.toml"))]);

    assert!(
        daemon
            .fail(&["connect", "elsewhere"])
            .contains("has not joined")
    );
    assert!(daemon.fail(&["leave", "../work"]).starts_with("error: "));

    assert!(daemon.succeed(&["leave", "work"]).contains("left work"));
    assert!(!directory.file("networks/work.key").exists());
    assert!(daemon.succeed(&["list"]).contains("no networks yet"));

    let socket = daemon.socket.clone();

    assert!(daemon.stop(), "the daemon did not exit cleanly on SIGTERM");
    assert!(!socket.exists(), "the control socket was left behind");
}

#[test]
fn connecting_without_privileges_fails_with_the_reason_and_is_remembered() {
    // As root this would create a real interface, which is the end-to-end
    // test's business.
    if fs::metadata("/proc/self")
        .map(|proc| std::os::unix::fs::MetadataExt::uid(&proc))
        .ok()
        == Some(0)
    {
        return;
    }

    let directory = TempDir::new();
    let server = empty_server(&directory);
    let invite = directory.file("laptop.invite");

    succeed(&[
        "invite",
        text(&server),
        "laptop",
        "--endpoint",
        "203.0.113.10:51820",
        "--output",
        text(&invite),
    ]);

    let daemon = Daemon::start(&directory);

    daemon.succeed(&["join", text(&invite)]);

    let message = daemon.fail(&["connect", "office"]);

    assert!(message.contains("could not connect office"), "{message}");

    let listed = daemon.succeed(&["list"]);

    assert!(listed.contains("failed"), "{listed}");
    assert_eq!(daemon.succeed(&["status"]).trim(), "not connected");
    assert!(daemon.stop());
}

#[test]
fn device_generated_key_stays_on_the_device() {
    let directory = TempDir::new();
    let server = empty_server(&directory);
    let enrollment = directory.file("laptop.enroll");
    let private = directory.file("laptop.key");
    let public = directory.file("laptop.pub");
    let wrong = directory.file("wrong.key");
    let device = directory.file("device");

    succeed(&["keygen", text(&private), text(&public)]);
    succeed(&["keygen", text(&wrong), text(&directory.file("wrong.pub"))]);
    succeed(&[
        "invite",
        text(&server),
        "laptop",
        "--endpoint",
        "203.0.113.10:51820",
        "--public-key",
        text(&public),
        "--output",
        text(&enrollment),
    ]);
    let document = fs::read_to_string(&enrollment).unwrap();
    assert!(document.contains("device_public_key = "));
    assert!(!document.lines().any(|line| line.starts_with("private_key")));

    let error = fail(&[
        "join",
        text(&enrollment),
        "--private-key",
        text(&wrong),
        "--dir",
        text(&device),
    ]);
    assert!(error.contains("does not match this enrollment"), "{error}");
    assert!(!device.exists());

    succeed(&[
        "join",
        text(&enrollment),
        "--private-key",
        text(&private),
        "--dir",
        text(&device),
    ]);
    let id = succeed(&["id", text(&public)]);
    assert!(succeed(&["check", text(&server)]).contains(id.trim()));
    assert!(succeed(&["check", text(&device.join("office.toml"))]).contains(id.trim()));
    assert_eq!(
        fs::read(&private).unwrap(),
        fs::read(device.join("office.key")).unwrap()
    );
}
