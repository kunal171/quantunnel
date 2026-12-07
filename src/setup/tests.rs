use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{DEFAULT_ADDRESS, DEFAULT_PORT, HostFirewall, ServerSetup, create_server, is_public};
use crate::config::{Config, RoleConfig};
use crate::invite::{self, InviteOptions};
use crate::runtime::load_keys;

fn directory() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);

    std::env::temp_dir().join(format!(
        "quantunnel-setup-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn setup(directory: &Path) -> ServerSetup {
    ServerSetup {
        directory: directory.to_path_buf(),
        name: "vpn".to_owned(),
        address: DEFAULT_ADDRESS.parse().unwrap(),
        address6: None,
        port: DEFAULT_PORT,
        endpoint: "203.0.113.10:51820".parse().unwrap(),
        nat: true,
        status_socket: Some(PathBuf::from("/run/quantunnel/vpn.sock")),
    }
}

#[test]
fn a_new_server_can_start_and_invite_without_being_told_anything_more() {
    let directory = directory();
    let files = create_server(&setup(&directory)).unwrap();

    assert_eq!(files.config, directory.join("vpn.toml"));
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&files.private_key)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&files.config).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // It is a server that could start as it is.
    let config = Config::load(&files.config).unwrap();
    let keys = load_keys(&config).unwrap();
    let RoleConfig::Server(server) = &config.role else {
        panic!("expected a server");
    };

    assert_eq!(keys.identity.public().id(), files.identity);
    assert_eq!(config.interface.listen, "0.0.0.0:51820".parse().unwrap());
    assert_eq!(
        config.interface.status_socket,
        Some(PathBuf::from("/run/quantunnel/vpn.sock"))
    );
    assert_eq!(server.endpoint, Some("203.0.113.10:51820".parse().unwrap()));
    assert!(server.nat);
    assert!(server.peers.is_empty());

    // An invite needs no endpoint: the server's file knows it. The first
    // device follows the [server] section in the file.
    let invited = invite::create(
        &files.config,
        "laptop",
        &InviteOptions {
            endpoint: None,
            network: None,
            full_tunnel: true,
            dns: vec!["9.9.9.9".parse().unwrap()],
            kill_switch: true,
            expires: None,
        },
    )
    .unwrap();

    assert_eq!(invited.network, "vpn");
    assert_eq!(invited.endpoint, "203.0.113.10:51820".parse().unwrap());
    assert_eq!(invited.address.to_string(), "10.210.0.2/24");

    let config = Config::load(&files.config).unwrap();
    let RoleConfig::Server(server) = &config.role else {
        panic!("expected a server");
    };

    assert_eq!(server.peers.len(), 1);
    assert!(server.nat);

    // And a device can be removed again, leaving the section as it was.
    invite::revoke(&files.config, "laptop").unwrap();

    let config = Config::load(&files.config).unwrap();
    let RoleConfig::Server(server) = &config.role else {
        panic!("expected a server");
    };

    assert!(server.peers.is_empty());
    assert_eq!(server.endpoint, Some("203.0.113.10:51820".parse().unwrap()));
    assert!(server.nat);

    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn an_existing_network_is_never_overwritten() {
    let directory = directory();
    let first = create_server(&setup(&directory)).unwrap();
    let key = fs::read(&first.private_key).unwrap();
    let error = create_server(&setup(&directory)).unwrap_err().to_string();

    assert!(error.contains("already exists"), "{error}");
    assert_eq!(fs::read(&first.private_key).unwrap(), key);

    // A leftover key alone is enough to refuse.
    fs::remove_file(&first.config).unwrap();

    let error = create_server(&setup(&directory)).unwrap_err().to_string();

    assert!(error.contains("vpn.key already exists"), "{error}");
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn what_could_not_start_is_refused_before_anything_is_written() {
    for change in [
        (|setup: &mut ServerSetup| setup.name = "../vpn".to_owned()) as fn(&mut ServerSetup),
        |setup| setup.name = String::new(),
        |setup| setup.port = 0,
        |setup| setup.endpoint = "0.0.0.0:51820".parse().unwrap(),
        |setup| setup.endpoint = "203.0.113.10:0".parse().unwrap(),
        |setup| setup.address = "10.210.0.0/24".parse().unwrap(),
    ] {
        let directory = directory();
        let mut setup = setup(&directory);

        change(&mut setup);
        assert!(create_server(&setup).is_err(), "{setup:?}");
        assert!(!directory.exists(), "{setup:?} left something behind");
    }
}

#[test]
fn a_server_without_a_status_socket_or_translation_says_so() {
    let directory = directory();
    let mut setup = setup(&directory);

    setup.status_socket = None;
    setup.nat = false;

    let text = setup.config_text();

    assert!(!text.contains("status_socket"), "{text}");
    assert!(text.contains("nat      = false"), "{text}");

    let files = create_server(&setup).unwrap();
    let config = Config::load(&files.config).unwrap();
    let RoleConfig::Server(server) = &config.role else {
        panic!("expected a server");
    };

    assert!(!server.nat);
    assert_eq!(config.interface.status_socket, None);
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn only_addresses_the_internet_can_reach_are_public() {
    for public in [
        "203.0.114.10",
        "8.8.8.8",
        "129.146.10.20",
        "100.63.0.1",
        "100.128.0.1",
    ] {
        assert!(is_public(public.parse().unwrap()), "{public}");
    }

    for not_public in [
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.20",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.10",
        "198.18.0.1",
    ] {
        assert!(!is_public(not_public.parse().unwrap()), "{not_public}");
    }
}

#[test]
fn each_firewall_is_opened_for_the_port_and_for_passing_traffic_on() {
    assert_eq!(
        HostFirewall::Ufw.commands(51820, "qtun0", false),
        ["sudo ufw allow 51820/udp"]
    );
    assert_eq!(
        HostFirewall::Ufw.commands(443, "qtun0", true),
        [
            "sudo ufw allow 443/udp",
            "sudo ufw route allow in on qtun0",
            "sudo ufw route allow out on qtun0",
        ]
    );
    assert_eq!(
        HostFirewall::SavedIptables.commands(51820, "qtun0", true),
        [
            "sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT",
            "sudo iptables -I FORWARD -i qtun0 -j ACCEPT",
            "sudo iptables -I FORWARD -o qtun0 -j ACCEPT",
            "sudo netfilter-persistent save",
        ]
    );
    assert_eq!(
        HostFirewall::SavedIptables.commands(51820, "qtun0", false),
        [
            "sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT",
            "sudo netfilter-persistent save",
        ]
    );
    assert_eq!(
        HostFirewall::Firewalld.commands(51820, "qtun0", true),
        [
            "sudo firewall-cmd --permanent --add-port=51820/udp",
            "sudo firewall-cmd --permanent --zone=trusted --add-interface=qtun0",
            "sudo firewall-cmd --reload",
        ]
    );
}

#[test]
fn only_what_is_closed_is_opened() {
    assert!(
        HostFirewall::Ufw
            .steps(51820, "qtun0", false, false)
            .is_empty()
    );
    assert!(
        HostFirewall::Firewalld
            .steps(51820, "qtun0", false, false)
            .is_empty()
    );
    assert_eq!(
        HostFirewall::Ufw.steps(51820, "qtun0", false, true),
        [
            ["ufw", "route", "allow", "in", "on", "qtun0"],
            ["ufw", "route", "allow", "out", "on", "qtun0"],
        ]
    );
    // What makes the change last is there whichever part was asked for.
    assert_eq!(
        HostFirewall::SavedIptables.steps(443, "qtun0", true, false),
        [
            vec![
                "iptables", "-I", "INPUT", "-p", "udp", "--dport", "443", "-j", "ACCEPT"
            ],
            vec!["netfilter-persistent", "save"],
        ]
    );
    assert_eq!(
        HostFirewall::Firewalld.steps(51820, "tun7", false, true),
        [
            vec![
                "firewall-cmd",
                "--permanent",
                "--zone=trusted",
                "--add-interface=tun7"
            ],
            vec!["firewall-cmd", "--reload"],
        ]
    );
}

#[test]
fn a_server_given_an_ipv6_address_writes_it_and_invites_with_it() {
    let directory = directory();
    let files = create_server(&ServerSetup {
        address6: Some("fd12:3456:789a::1/64".parse().unwrap()),
        ..setup(&directory)
    })
    .unwrap();
    let text = fs::read_to_string(&files.config).unwrap();

    assert!(
        text.contains("address     = \"10.210.0.1/24\"\naddress6    = \"fd12:3456:789a::1/64\"\n")
    );

    let invite = invite::create(
        &files.config,
        "laptop",
        &InviteOptions {
            full_tunnel: true,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(invite.address6.unwrap().to_string(), "fd12:3456:789a::2/64");
    assert_eq!(invite.allowed_ips.len(), 2);

    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_made_up_ipv6_network_is_private_and_differs_from_the_next() {
    let address = super::private_ipv6_address_for([0x12, 0x34, 0x56, 0x78, 0x9a]);

    assert_eq!(address.to_string(), "fd12:3456:789a::1/64");
    assert_eq!(address.network().to_string(), "fd12:3456:789a::/64");

    let first = super::private_ipv6_address().unwrap();
    let second = super::private_ipv6_address().unwrap();

    for address in [first, second] {
        assert_eq!(address.address().segments()[0] & 0xff00, 0xfd00);
        assert_eq!(address.address().segments()[3..], [0, 0, 0, 0, 1]);
        assert_eq!(address.prefix_length(), 64);
        assert!(!super::is_public6(address.address()));
    }

    assert_ne!(first, second);
}

#[test]
fn only_global_ipv6_addresses_are_public() {
    for (address, public) in [
        ("2606:4700:4700::1111", true),
        ("2a01:4f8::1", true),
        ("2001:db8::1", false),
        ("fd00:210::1", false),
        ("fe80::1", false),
        ("::1", false),
        ("::", false),
        ("ff02::1", false),
    ] {
        assert_eq!(
            super::is_public6(address.parse().unwrap()),
            public,
            "{address}"
        );
    }
}
