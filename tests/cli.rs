//! Runs the built `quantunnel` binary the way a user would.
//!
//! `quantunnel up` needs privileges and is not exercised here beyond the point
//! where it would create the interface.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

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

    for command in ["keygen", "id", "check", "up"] {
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
