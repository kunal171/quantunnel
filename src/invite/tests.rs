use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{
    INVITE_VERSION, IPV4_INVITE_VERSION, Invite, InviteError, InviteOptions, accept, create, leave,
    next_free_address, next_free_address6, revoke, without_peer,
};
use crate::config::{Config, RoleConfig};
use crate::crypto::identity::PrivateIdentity;
use crate::runtime::key_files::{load_private_identity, load_public_identity, write_identity};
use crate::runtime::load_keys;

/// A directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);

        let path = std::env::temp_dir().join(format!(
            "quantunnel-invite-{}-{}",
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

const SERVER: &str = "\
# The office network.
[interface]
role        = \"server\"
address     = \"10.210.0.1/24\"
private_key = \"server.key\"
listen      = \"0.0.0.0:51820\"   # every address
";

/// Writes a server configuration with no peers and its key; returns the
/// configuration's path.
fn server(directory: &TempDir, text: &str) -> PathBuf {
    let config = directory.file("office.toml");
    let identity = PrivateIdentity::generate().unwrap();

    write_identity(
        &identity,
        &directory.file("server.key"),
        &directory.file("server.pub"),
    )
    .unwrap();
    fs::write(&config, text).unwrap();

    config
}

fn endpoint() -> InviteOptions {
    InviteOptions {
        endpoint: Some("203.0.113.10:51820".parse().unwrap()),
        ..InviteOptions::default()
    }
}

fn networks<T>(texts: &[&str]) -> Vec<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Debug,
{
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

fn refusal(error: InviteError) -> String {
    match error {
        InviteError::Refused(reason) => reason,
        other => panic!("expected a refusal, got {other}"),
    }
}

fn peer_names(config: &Path) -> Vec<String> {
    match Config::load(config).unwrap().role {
        RoleConfig::Server(server) => server.peers.into_iter().map(|peer| peer.name).collect(),
        RoleConfig::Client(_) => panic!("not a server"),
    }
}

#[test]
fn the_first_free_address_skips_the_server_and_every_taken_network() {
    let interface = "10.210.0.1/24".parse().unwrap();

    assert_eq!(
        next_free_address(interface, &[]),
        Some("10.210.0.2".parse().unwrap())
    );
    assert_eq!(
        next_free_address(
            interface,
            &networks(&["10.210.0.2/32", "10.210.0.3/32", "10.210.0.4/30"])
        ),
        Some("10.210.0.8".parse().unwrap())
    );

    // The server need not have the first address.
    assert_eq!(
        next_free_address("10.210.0.9/24".parse().unwrap(), &[]),
        Some("10.210.0.1".parse().unwrap())
    );
}

#[test]
fn a_full_network_has_no_free_address() {
    // A /30 has two hosts: the server and one device.
    let interface = "10.210.0.1/30".parse().unwrap();

    assert_eq!(
        next_free_address(interface, &[]),
        Some("10.210.0.2".parse().unwrap())
    );
    assert_eq!(
        next_free_address(interface, &networks(&["10.210.0.2/32"])),
        None
    );
    // Neither the network address nor broadcast is ever handed out.
    assert_eq!(
        next_free_address("10.210.0.1/31".parse().unwrap(), &[]),
        None
    );
    assert_eq!(
        next_free_address("10.210.0.1/32".parse().unwrap(), &[]),
        None
    );
    assert_eq!(
        next_free_address(interface, &networks(&["10.210.0.0/24"])),
        None
    );
}

#[test]
fn an_invite_survives_being_written_as_text() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(
        &config,
        "laptop",
        &InviteOptions {
            full_tunnel: true,
            dns: vec!["10.210.0.1".parse().unwrap()],
            kill_switch: true,
            ..endpoint()
        },
    )
    .unwrap();
    let text = invite.to_text();
    let read = Invite::from_text(&text).unwrap();

    assert_eq!(read.network, "office");
    assert_eq!(read.name, "laptop");
    assert_eq!(read.address.to_string(), "10.210.0.2/24");
    assert_eq!(read.endpoint.to_string(), "203.0.113.10:51820");
    assert_eq!(read.allowed_ips, networks(&["0.0.0.0/0"]));
    assert!(read.full_tunnel && read.kill_switch);
    assert_eq!(read.dns, invite.dns);
    assert_eq!(read.server.id(), invite.server.id());
    assert_eq!(read.identity.public().id(), invite.identity.public().id());
    assert_eq!(*read.identity.to_bytes(), *invite.identity.to_bytes());
    assert!(text.starts_with("# Quantunnel invite for \"laptop\" to join \"office\".\n"));
}

#[test]
fn text_that_is_not_an_invite_is_refused_with_the_reason() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let text = create(&config, "laptop", &endpoint()).unwrap().to_text();
    let broken = |from: &str, to: &str| {
        let changed = text.replace(from, to);

        assert_ne!(changed, *text, "{from:?} is not in the invite");

        match Invite::from_text(&changed) {
            Err(InviteError::Format(reason)) => reason,
            Err(other) => panic!("expected a format error, got {other}"),
            Ok(_) => panic!("a broken invite was accepted"),
        }
    };

    assert!(broken("version = 1", "version = 3").contains("version 3"));
    assert!(broken("version = 1", "version = 0").contains("version 0"));
    assert!(broken("private_key = \"", "private_key = \"zz").contains("private_key"));
    assert!(
        broken("server_public_key = \"", "server_public_key = \"00").contains("server_public_key")
    );
    assert!(broken("10.210.0.2/24", "10.210.0.2").contains("address"));
    assert!(broken("name = \"laptop\"", "name = \"../laptop\"").contains("name"));
    assert!(broken("full_tunnel = false", "full_tunnel = false\nextra = 1").contains("extra"));
    assert!(matches!(
        Invite::from_text("hello"),
        Err(InviteError::Format(_))
    ));
}

/// The server with an IPv6 address in the tunnel as well.
fn dual_stack_server() -> String {
    SERVER.replace(
        "private_key",
        "address6    = \"fd00:210::1/64\"\nprivate_key",
    )
}

#[test]
fn an_ipv6_address_has_the_devices_number_or_the_next_one_that_is_free() {
    let interface = "fd00:210::1/64".parse().unwrap();
    let address = |text: &str| Some(text.parse().unwrap());

    assert_eq!(
        next_free_address6(interface, &[], 2),
        address("fd00:210::2")
    );
    assert_eq!(
        next_free_address6(interface, &[], 200),
        address("fd00:210::c8")
    );
    // Never the network's own address, nor the server's.
    assert_eq!(
        next_free_address6(interface, &[], 0),
        address("fd00:210::2")
    );
    assert_eq!(
        next_free_address6(interface, &[], 1),
        address("fd00:210::2")
    );
    // Addresses given out by hand are passed over.
    assert_eq!(
        next_free_address6(
            interface,
            &networks(&["fd00:210::2/128", "fd00:210::4/126"]),
            2
        ),
        address("fd00:210::3")
    );
    assert_eq!(
        next_free_address6(
            interface,
            &networks(&["fd00:210::3/128", "fd00:210::4/126"]),
            3
        ),
        address("fd00:210::8")
    );

    // A network of four addresses: the server, and numbers 2 and 3.
    let small = "fd00:210::1/126".parse().unwrap();

    assert_eq!(next_free_address6(small, &[], 3), address("fd00:210::3"));
    // A number the network is too small for starts from the bottom.
    assert_eq!(next_free_address6(small, &[], 4), address("fd00:210::2"));
    assert_eq!(next_free_address6(small, &[], 700), address("fd00:210::2"));
    // And one whose address is taken goes around to what is free below.
    assert_eq!(
        next_free_address6(small, &networks(&["fd00:210::3/128"]), 3),
        address("fd00:210::2")
    );
    assert_eq!(
        next_free_address6(small, &networks(&["fd00:210::2/127"]), 2),
        None
    );
    assert_eq!(
        next_free_address6("fd00:210::1/128".parse().unwrap(), &[], 1),
        None
    );
}

#[test]
fn a_server_with_ipv6_invites_devices_with_both_kinds_of_address() {
    let directory = TempDir::new();
    let config = server(&directory, &dual_stack_server());
    let laptop = create(&config, "laptop", &endpoint()).unwrap();

    assert_eq!(laptop.address.to_string(), "10.210.0.2/24");
    assert_eq!(laptop.address6.unwrap().to_string(), "fd00:210::2/64");
    assert_eq!(
        laptop.allowed_ips,
        networks(&["10.210.0.0/24", "fd00:210::/64"])
    );
    assert_eq!(laptop.version(), INVITE_VERSION);

    let phone = create(
        &config,
        "phone",
        &InviteOptions {
            full_tunnel: true,
            ..endpoint()
        },
    )
    .unwrap();

    assert_eq!(phone.address6.unwrap().to_string(), "fd00:210::3/64");
    assert_eq!(phone.allowed_ips, networks(&["0.0.0.0/0", "::/0"]));

    // Each device may send from its own two addresses and no others.
    let text = fs::read_to_string(&config).unwrap();

    assert!(text.contains("allowed_ips = [\"10.210.0.2/32\", \"fd00:210::2/128\"]"));
    assert!(text.contains("allowed_ips = [\"10.210.0.3/32\", \"fd00:210::3/128\"]"));

    // The invite says so as text and reads back the same.
    let text = phone.to_text();

    assert!(text.contains("\nversion = 2\n"));
    assert!(text.contains("\naddress6 = \"fd00:210::3/64\"\n"));

    let read = Invite::from_text(&text).unwrap();

    assert_eq!(read.address6, phone.address6);
    assert_eq!(read.allowed_ips, phone.allowed_ips);

    // On the device it becomes a full tunnel that takes IPv6 too.
    let device = TempDir::new();
    let files = accept(&read, &device.0).unwrap();
    let written = fs::read_to_string(&files.config).unwrap();

    assert!(written.contains("address6    = \"fd00:210::3/64\"\n"));
    assert!(written.contains("allowed_ips = [\"0.0.0.0/0\", \"::/0\"]"));

    let joined = Config::load(&files.config).unwrap();
    let RoleConfig::Client(client) = &joined.role else {
        panic!("a client");
    };

    assert!(client.full_tunnel_ipv6(&joined.interface));
    assert!(client.block_ipv6);
}

#[test]
fn a_devices_ipv6_address_passes_over_one_that_was_given_out_by_hand() {
    let directory = TempDir::new();
    let identity = PrivateIdentity::generate().unwrap();

    crate::runtime::key_files::write_public_identity(
        identity.public(),
        &directory.file("printer.pub"),
    )
    .unwrap();

    let config = server(
        &directory,
        &format!(
            "{}\n[[peer]]\nname = \"printer\"\npublic_key = \"printer.pub\"\n\
             allowed_ips = [\"10.210.0.9/32\", \"fd00:210::2/128\"]\n",
            dual_stack_server()
        ),
    );
    let laptop = create(&config, "laptop", &endpoint()).unwrap();

    assert_eq!(laptop.address.to_string(), "10.210.0.2/24");
    assert_eq!(laptop.address6.unwrap().to_string(), "fd00:210::3/64");
}

#[test]
fn an_invite_without_ipv6_is_still_one_an_older_program_reads() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let text = invite.to_text();

    assert_eq!(invite.address6, None);
    assert_eq!(invite.version(), IPV4_INVITE_VERSION);
    assert!(text.contains("\nversion = 1\n"));
    assert!(!text.contains("address6"));

    // The same invite marked as the newer format reads too.
    assert!(Invite::from_text(&text.replace("version = 1", "version = 2")).is_ok());

    // Anything of IPv6 is the newer format, and says so.
    for changed in [
        text.replace("\nendpoint", "\naddress6 = \"fd00:210::2/64\"\nendpoint"),
        text.replace("\"10.210.0.0/24\"", "\"10.210.0.0/24\", \"fd00:210::/64\""),
    ] {
        assert_ne!(changed, *text);

        match Invite::from_text(&changed) {
            Err(InviteError::Format(reason)) => assert!(reason.contains("version 2"), "{reason}"),
            Err(other) => panic!("expected a format error, got {other}"),
            Ok(_) => panic!("IPv6 in a version 1 invite was accepted"),
        }
    }
}

#[test]
fn creating_an_invite_adds_the_peer_and_keeps_the_rest_of_the_file() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let laptop = create(&config, "laptop", &endpoint()).unwrap();
    let phone = create(&config, "phone", &endpoint()).unwrap();
    let text = fs::read_to_string(&config).unwrap();

    assert!(text.starts_with(SERVER), "the original text was changed");
    assert!(text.contains("# The office network."));
    assert!(text.contains("# every address"));
    assert_eq!(peer_names(&config), ["laptop", "phone"]);
    assert_eq!(laptop.address.to_string(), "10.210.0.2/24");
    assert_eq!(phone.address.to_string(), "10.210.0.3/24");
    assert_eq!(laptop.allowed_ips, networks(&["10.210.0.0/24"]));
    assert!(!laptop.full_tunnel);

    // The server's side is complete: every key it names loads.
    let keys = load_keys(&Config::load(&config).unwrap()).unwrap();

    assert_eq!(keys.peers.len(), 2);
    assert_eq!(keys.peers[0].identity.id(), laptop.identity.public().id());
    assert_eq!(keys.peers[1].identity.id(), phone.identity.public().id());
    assert_eq!(
        keys.peers[0].allowed_ips,
        ["10.210.0.2/32".parse::<crate::net::cidr::IpCidr>().unwrap()]
    );
    assert_eq!(laptop.server.id(), keys.identity.public().id());
}

#[test]
fn an_invite_that_cannot_be_made_changes_nothing() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);

    create(&config, "laptop", &endpoint()).unwrap();

    let before = fs::read_to_string(&config).unwrap();
    let refused = |name: &str, options: &InviteOptions| {
        let reason = refusal(create(&config, name, options).err().unwrap());

        assert_eq!(fs::read_to_string(&config).unwrap(), before);
        assert!(!directory.file(&format!("peers/{name}.pub")).exists() || name == "laptop");

        reason
    };

    assert!(refused("laptop", &endpoint()).contains("already has a peer"));
    assert!(refused("../x", &endpoint()).contains("may contain only"));
    assert!(refused("", &endpoint()).contains("1 to 64"));
    // The server listens on every address, which a device cannot send to.
    assert!(refused("phone", &InviteOptions::default()).contains("--endpoint"));

    // A kill switch without a full tunnel is not a configuration a device
    // could run; the error is the device's own validation.
    let invalid = create(
        &config,
        "phone",
        &InviteOptions {
            kill_switch: true,
            ..endpoint()
        },
    );

    assert!(matches!(invalid, Err(InviteError::Config(_))));
    assert_eq!(fs::read_to_string(&config).unwrap(), before);
    assert!(!directory.file("peers/phone.pub").exists());
}

#[test]
fn a_specific_listen_address_is_the_default_endpoint() {
    let directory = TempDir::new();
    let config = server(
        &directory,
        &SERVER.replace("0.0.0.0:51820", "198.51.100.4:4000"),
    );
    let invite = create(&config, "laptop", &InviteOptions::default()).unwrap();

    assert_eq!(invite.endpoint.to_string(), "198.51.100.4:4000");
}

#[test]
fn a_client_configuration_cannot_issue_invites() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let joined = accept(&invite, &directory.file("device")).unwrap();

    assert!(
        refusal(create(&joined.config, "phone", &endpoint()).err().unwrap())
            .contains("created on the server")
    );
}

#[test]
fn accepting_an_invite_writes_a_configuration_the_tunnel_can_run() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(
        &config,
        "laptop",
        &InviteOptions {
            full_tunnel: true,
            dns: vec!["10.210.0.1".parse().unwrap()],
            kill_switch: true,
            ..endpoint()
        },
    )
    .unwrap();
    let device = directory.file("device");
    let joined = accept(&invite, &device).unwrap();

    assert_eq!(joined.config, device.join("office.toml"));

    let loaded = Config::load(&joined.config).unwrap();
    let keys = load_keys(&loaded).unwrap();
    let RoleConfig::Client(client) = &loaded.role else {
        panic!("the device's configuration is not a client's");
    };

    assert_eq!(loaded.interface.address.to_string(), "10.210.0.2/24");
    assert_eq!(client.server.endpoint.to_string(), "203.0.113.10:51820");
    assert!(client.full_tunnel && client.kill_switch && client.block_ipv6);
    assert_eq!(client.dns, invite.dns);
    assert_eq!(keys.identity.public().id(), invite.identity.public().id());
    assert_eq!(keys.peers[0].identity.id(), invite.server.id());

    // The private key is the device's alone.
    let mode = fs::metadata(&joined.private_key)
        .unwrap()
        .permissions()
        .mode();

    assert_eq!(mode & 0o777, 0o600);

    // What the device holds is what the server expects.
    let server_side = load_public_identity(&directory.file("peers/laptop.pub")).unwrap();
    let device_side = load_private_identity(&joined.private_key).unwrap();

    assert_eq!(server_side.id(), device_side.public().id());
}

#[test]
fn a_server_found_by_name_is_named_in_the_invite_and_on_the_device() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(
        &config,
        "laptop",
        &InviteOptions {
            endpoint: Some("vpn.example.com:51820".parse().unwrap()),
            full_tunnel: true,
            kill_switch: true,
            ..InviteOptions::default()
        },
    )
    .unwrap();

    assert!(
        invite
            .to_text()
            .contains("endpoint = \"vpn.example.com:51820\"\n")
    );

    let read = Invite::from_text(&invite.to_text()).unwrap();

    assert_eq!(read.endpoint.host(), Some("vpn.example.com"));

    let joined = accept(&read, &directory.file("device")).unwrap();
    let loaded = Config::load(&joined.config).unwrap();
    let RoleConfig::Client(client) = &loaded.role else {
        panic!("the device's configuration is not a client's");
    };

    assert_eq!(client.server.endpoint, read.endpoint);
    assert!(loaded.interface.listen.is_ipv4());
    assert!(client.full_tunnel && client.kill_switch);
}

#[test]
fn a_split_tunnel_invite_writes_no_client_section() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let joined = accept(&invite, &directory.file("device")).unwrap();
    let text = fs::read_to_string(&joined.config).unwrap();

    assert!(!text.contains("[client]"));
    assert!(text.contains("allowed_ips = [\"10.210.0.0/24\"]"));
}

#[test]
fn accepting_never_overwrites_and_leaves_nothing_half_written() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let device = directory.file("device");

    accept(&invite, &device).unwrap();

    let key = fs::read(device.join("office.key")).unwrap();

    assert!(refusal(accept(&invite, &device).err().unwrap()).contains("already exists"));
    assert_eq!(fs::read(device.join("office.key")).unwrap(), key);

    // One file in the way: nothing else is written.
    let other = directory.file("other");

    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("office-server.pub"), b"in the way").unwrap();

    assert!(accept(&invite, &other).is_err());
    assert!(!other.join("office.toml").exists());
    assert!(!other.join("office.key").exists());
    assert_eq!(
        fs::read(other.join("office-server.pub")).unwrap(),
        b"in the way"
    );
}

#[test]
fn an_invite_file_is_private_and_reads_back() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let path = directory.file("laptop.invite");

    invite.save(&path).unwrap();

    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        Invite::load(&path).unwrap().identity.public().id(),
        invite.identity.public().id()
    );
    // An invite is never overwritten either.
    assert!(matches!(invite.save(&path), Err(InviteError::Io { .. })));
}

#[test]
fn revoking_removes_exactly_one_peer_and_its_key() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);

    for name in ["laptop", "phone", "tablet"] {
        create(&config, name, &endpoint()).unwrap();
    }

    revoke(&config, "phone").unwrap();

    let text = fs::read_to_string(&config).unwrap();

    assert_eq!(peer_names(&config), ["laptop", "tablet"]);
    assert!(text.starts_with(SERVER));
    assert!(!text.contains("phone"));
    assert!(!text.contains("\n\n\n"), "a gap was left behind:\n{text}");
    assert!(!directory.file("peers/phone.pub").exists());
    assert!(directory.file("peers/laptop.pub").exists());

    // The freed address is handed out again.
    assert_eq!(
        create(&config, "watch", &endpoint())
            .unwrap()
            .address
            .to_string(),
        "10.210.0.3/24"
    );

    assert!(refusal(revoke(&config, "phone").err().unwrap()).contains("no peer called"));

    // Down to none: a server may have no peers.
    for name in ["laptop", "tablet", "watch"] {
        revoke(&config, name).unwrap();
    }

    assert!(peer_names(&config).is_empty());
    assert_eq!(fs::read_to_string(&config).unwrap(), SERVER);
}

#[test]
fn revoking_keeps_comments_and_keys_that_were_written_by_hand() {
    let directory = TempDir::new();
    let manual = PrivateIdentity::generate().unwrap();

    write_identity(
        &manual,
        &directory.file("manual.key"),
        &directory.file("manual.pub"),
    )
    .unwrap();

    let text = format!(
        "{SERVER}
# Added by hand.
[[peer]]
name        = \"manual\"
public_key  = \"manual.pub\"   # not in peers/
allowed_ips = [\"10.210.0.50/32\"]

# The print server.
[[peer]]
name        = \"printer\"
public_key  = \"manual.pub\"
allowed_ips = [\"10.210.0.60/32\"]
"
    );
    let config = server(&directory, &text);

    revoke(&config, "manual").unwrap();

    let after = fs::read_to_string(&config).unwrap();

    assert_eq!(peer_names(&config), ["printer"]);
    assert!(after.contains("# The print server.\n[[peer]]\nname        = \"printer\""));
    // A key outside peers/ was not put there by an invite and is kept.
    assert!(directory.file("manual.pub").exists());
}

#[test]
fn a_peer_block_is_found_by_its_name_only() {
    let text = "\
[interface]
role = \"server\"

[[peer]]
name = \"a\"
allowed_ips = [\"10.0.0.2/32\"]

[[peer]]
name = \"ab\"
allowed_ips = [\"10.0.0.3/32\"]
";

    assert_eq!(
        without_peer(text, "ab").unwrap(),
        "[interface]\nrole = \"server\"\n\n[[peer]]\nname = \"a\"\nallowed_ips = [\"10.0.0.2/32\"]\n"
    );
    assert_eq!(
        without_peer(text, "a").unwrap(),
        "[interface]\nrole = \"server\"\n\n[[peer]]\nname = \"ab\"\nallowed_ips = [\"10.0.0.3/32\"]\n"
    );
    assert_eq!(without_peer(text, "b"), None);
    assert_eq!(without_peer(text, "interface"), None);
}

#[test]
fn leaving_removes_what_joining_wrote_and_nothing_else() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let invite = create(&config, "laptop", &endpoint()).unwrap();
    let device = directory.file("device");
    let joined = accept(&invite, &device).unwrap();
    let other = device.join("other.toml");

    fs::write(&other, "kept").unwrap();
    leave(&device, "office").unwrap();

    for path in [
        &joined.config,
        &joined.private_key,
        &joined.public_key,
        &joined.server_key,
    ] {
        assert!(!path.exists(), "{} was left behind", path.display());
    }

    assert!(other.exists());
    assert!(refusal(leave(&device, "office").unwrap_err()).contains("has not joined"));
    assert!(leave(&device, "../office").is_err());
}

#[test]
fn leaving_never_removes_a_server() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);

    assert!(refusal(leave(&directory.0, "office").unwrap_err()).contains("server"));
    assert!(config.exists());
}

#[test]
fn a_device_invited_for_a_limited_time_carries_the_limit_in_the_server_s_file() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let expiry = crate::config::Expiry::from_unix(1_796_738_400);

    create(
        &config,
        "guest",
        &InviteOptions {
            expires: Some(expiry),
            ..endpoint()
        },
    )
    .unwrap();
    create(&config, "laptop", &endpoint()).unwrap();

    let text = fs::read_to_string(&config).unwrap();

    // Written as a date and time of TOML's own, not as text or a number.
    assert!(
        text.contains("expires     = 2026-12-08T14:00:00Z\n"),
        "{text}"
    );
    assert_eq!(text.matches("expires").count(), 1, "{text}");

    let read = Config::load(&config).unwrap();
    let RoleConfig::Server(read) = &read.role else {
        panic!("not a server");
    };
    let limits: Vec<_> = read
        .peers
        .iter()
        .map(|peer| (peer.name.as_str(), peer.expires))
        .collect();

    assert!(limits.contains(&("guest", Some(expiry))), "{limits:?}");
    assert!(limits.contains(&("laptop", None)), "{limits:?}");

    // Removing the device takes its limit with it.
    revoke(&config, "guest").unwrap();

    let text = fs::read_to_string(&config).unwrap();

    assert!(!text.contains("expires"), "{text}");
    assert_eq!(peer_names(&config), ["laptop"]);
}

#[test]
fn public_enrollment_requires_the_original_device_key() {
    use super::{Enrollment, create_enrollment};

    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    let device = PrivateIdentity::generate().unwrap();
    let public = device.public().clone();
    let enrollment = create_enrollment(&config, "laptop", &endpoint(), public.clone()).unwrap();
    let text = enrollment.to_text();

    assert!(!text.lines().any(|line| line.starts_with("private_key")));
    assert!(Invite::from_text(&text).is_err());
    assert!(
        Enrollment::from_text(&text)
            .unwrap()
            .bind(PrivateIdentity::generate().unwrap())
            .is_err()
    );
    assert_eq!(
        load_public_identity(&config.parent().unwrap().join("peers/laptop.pub")).unwrap(),
        public,
    );
    assert!(create_enrollment(&config, "duplicate", &endpoint(), public.clone()).is_err());
    let bound = Enrollment::from_text(&text).unwrap().bind(device).unwrap();
    let client = TempDir::new();
    let files = accept(&bound, &client.0).unwrap();
    assert_eq!(
        load_private_identity(&files.private_key).unwrap().public(),
        &public
    );
}

#[test]
fn competing_peer_edits_are_refused_until_the_directory_unlocks() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    create(&config, "laptop", &endpoint()).unwrap();
    let before = fs::read(&config).unwrap();

    let lock = fs::File::open(&directory.0).unwrap();
    lock.try_lock().unwrap();
    let error = create(&config, "phone", &endpoint()).err().unwrap();
    assert!(refusal(error).contains("busy"));
    assert!(refusal(revoke(&config, "laptop").unwrap_err()).contains("busy"));
    assert_eq!(fs::read(&config).unwrap(), before);
    assert!(directory.file("peers/laptop.pub").exists());
    assert!(!directory.file("peers/phone.pub").exists());

    drop(lock);
    revoke(&config, "laptop").unwrap();
    create(&config, "phone", &endpoint()).unwrap();
    assert_eq!(peer_names(&config), ["phone"]);
}

#[test]
fn a_failed_invite_save_rolls_back_and_releases_the_lock() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    create(&config, "laptop", &endpoint()).unwrap();
    let output = directory.file("missing/phone.invite");
    let result = super::create_and_save(&config, "phone", &endpoint(), None, &output);
    assert!(matches!(result, Err(InviteError::Io { path, .. }) if path == output));
    assert_eq!(peer_names(&config), ["laptop"]);
    assert!(!directory.file("peers/phone.pub").exists());
    create(&config, "phone", &endpoint()).unwrap();
    assert_eq!(peer_names(&config), ["laptop", "phone"]);
}

#[test]
fn config_updates_ignore_stale_temporary_names_and_retain_private_permissions() {
    let directory = TempDir::new();
    let config = server(&directory, SERVER);
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let stale = directory.file(&format!("office.toml.{}.tmp", std::process::id()));
    fs::write(&stale, "unrelated").unwrap();

    create(&config, "laptop", &endpoint()).unwrap();
    revoke(&config, "laptop").unwrap();
    assert_eq!(fs::read_to_string(stale).unwrap(), "unrelated");
    assert_eq!(
        fs::metadata(config).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
