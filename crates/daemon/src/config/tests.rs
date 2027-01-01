use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::net::server_address::ServerAddress;

use super::{
    ClientConfig, Config, ConfigError, DEFAULT_MTU, Expiry, InterfaceConfig, MAX_MTU, MIN_MTU,
    PeerConfig, RemoteServer, RoleConfig, ServerConfig,
};

const CLIENT: &str = r#"
[interface]
role = "client"
address = "10.210.0.2/24"
private_key = "client.key"

[peer]
public_key = "server.pub"
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.210.0.1/32"]
"#;

const SERVER: &str = r#"
[interface]
role = "server"
address = "10.210.0.1/24"
private_key = "server.key"
listen = "0.0.0.0:51820"

[[peer]]
name = "laptop"
public_key = "laptop.pub"
allowed_ips = ["10.210.0.2/32"]
"#;

fn parse(text: &str) -> Result<Config, ConfigError> {
    Config::from_toml(text, Path::new("/etc/quantunnel"))
}

/// Returns the key and reason of an `Invalid` error.
fn invalid(text: &str) -> (String, String) {
    match parse(text) {
        Err(ConfigError::Invalid { key, reason }) => (key, reason),
        Err(other) => panic!("expected an invalid-value error, got: {other}"),
        Ok(_) => panic!("configuration was accepted"),
    }
}

fn invalid_key(text: &str) -> String {
    invalid(text).0
}

fn client(config: &Config) -> &ClientConfig {
    match &config.role {
        RoleConfig::Client(client) => client,
        RoleConfig::Server(_) => panic!("expected a client"),
    }
}

fn server(config: &Config) -> &ServerConfig {
    match &config.role {
        RoleConfig::Server(server) => server,
        RoleConfig::Client(_) => panic!("expected a server"),
    }
}

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn minimal_client_gets_defaults() {
    let config = parse(CLIENT).unwrap();

    assert_eq!(config.role.label(), "client");
    assert_eq!(config.interface.name, "qtun0");
    assert_eq!(config.interface.address.to_string(), "10.210.0.2/24");
    assert_eq!(config.interface.listen, address("0.0.0.0:0"));
    assert_eq!(
        client(&config).server.endpoint,
        address("203.0.113.10:51820").into()
    );
    assert_eq!(client(&config).server.allowed_ips.len(), 1);
    assert!(!client(&config).full_tunnel);
    assert!(client(&config).dns.is_empty());
}

#[test]
fn status_socket_is_optional_and_resolved_like_the_key_files() {
    assert_eq!(parse(CLIENT).unwrap().interface.status_socket, None);

    let relative = CLIENT.replace(
        "private_key = \"client.key\"",
        "private_key = \"client.key\"\nstatus_socket = \"qtun0.sock\"",
    );

    assert_eq!(
        parse(&relative).unwrap().interface.status_socket,
        Some(PathBuf::from("/etc/quantunnel/qtun0.sock"))
    );

    let absolute = CLIENT.replace(
        "private_key = \"client.key\"",
        "private_key = \"client.key\"\nstatus_socket = \"/run/quantunnel/qtun0.sock\"",
    );

    assert_eq!(
        parse(&absolute).unwrap().interface.status_socket,
        Some(PathBuf::from("/run/quantunnel/qtun0.sock"))
    );

    let empty = CLIENT.replace(
        "private_key = \"client.key\"",
        "private_key = \"client.key\"\nstatus_socket = \"\"",
    );

    assert_eq!(invalid_key(&empty), "interface.status_socket");
}

#[test]
fn client_listens_on_ipv6_by_default_when_the_server_is_ipv6() {
    let config = parse(&CLIENT.replace("203.0.113.10:51820", "[2001:db8::1]:51820")).unwrap();

    assert_eq!(config.interface.listen, address("[::]:0"));
}

#[test]
fn server_is_parsed() {
    let config = parse(SERVER).unwrap();
    let peers = &server(&config).peers;

    assert_eq!(config.role.label(), "server");
    assert_eq!(config.interface.listen, address("0.0.0.0:51820"));
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].name, "laptop");
}

#[test]
fn relative_paths_start_at_the_configuration_directory() {
    let config = parse(CLIENT).unwrap();

    assert_eq!(
        config.interface.private_key,
        PathBuf::from("/etc/quantunnel/client.key")
    );
    assert_eq!(
        client(&config).server.public_key,
        PathBuf::from("/etc/quantunnel/server.pub")
    );
}

#[test]
fn absolute_paths_are_kept() {
    let config =
        parse(&CLIENT.replace("\"client.key\"", "\"/var/lib/quantunnel/client.key\"")).unwrap();

    assert_eq!(
        config.interface.private_key,
        PathBuf::from("/var/lib/quantunnel/client.key")
    );
}

#[test]
fn a_bare_file_name_resolves_paths_in_the_current_directory() {
    let config = Config::from_toml(CLIENT, Path::new("")).unwrap();

    assert_eq!(config.interface.private_key, PathBuf::from("client.key"));
}

#[test]
fn a_client_may_write_its_one_peer_as_an_array() {
    let config = parse(&CLIENT.replace("[peer]", "[[peer]]")).unwrap();

    assert_eq!(client(&config).server.endpoint.port(), 51820);
}

#[test]
fn syntax_errors_report_the_position() {
    let Err(ConfigError::Syntax(message)) = parse("[interface\nrole = \"client\"") else {
        panic!("expected a syntax error");
    };

    assert!(message.contains("line 1"), "{message}");
}

#[test]
fn unknown_keys_are_rejected_everywhere() {
    for text in [
        CLIENT.replace("[peer]", "metric = 5\n[peer]"),
        format!("{CLIENT}\n[client]\nkillswitch = true\n"),
        format!("{CLIENT}\n[server]\nx = 1\n"),
    ] {
        let Err(ConfigError::Syntax(message)) = parse(&text) else {
            panic!("an unknown key was accepted");
        };

        assert!(message.contains("unknown field"), "{message}");
    }

    let (key, reason) = invalid(&CLIENT.replace("endpoint =", "keepalive = 5\nendpoint ="));

    assert_eq!(key, "peer[0]");
    assert!(reason.contains("unknown field `keepalive`"), "{reason}");
}

#[test]
fn missing_required_keys_are_reported() {
    let Err(ConfigError::Syntax(message)) =
        parse(&CLIENT.replace("address = \"10.210.0.2/24\"", ""))
    else {
        panic!("a missing address was accepted");
    };

    assert!(message.contains("missing field `address`"), "{message}");
    assert_eq!(
        invalid_key(&CLIENT.replace("endpoint = \"203.0.113.10:51820\"", "")),
        "peer.endpoint"
    );
    assert_eq!(
        invalid_key(&SERVER.replace("listen = \"0.0.0.0:51820\"", "")),
        "interface.listen"
    );
    assert_eq!(
        invalid_key(&SERVER.replace("name = \"laptop\"", "")),
        "peer[0].name"
    );
}

#[test]
fn malformed_values_name_their_key() {
    let cases = [
        (CLIENT.replace("\"client\"", "\"peer\""), "interface.role"),
        (
            CLIENT.replace("10.210.0.2/24", "10.210.0.2"),
            "interface.address",
        ),
        (
            CLIENT.replace("10.210.0.2/24", "10.210.0.2/33"),
            "interface.address",
        ),
        (
            CLIENT.replace("203.0.113.10:51820", "203.0.113.10"),
            "peer.endpoint",
        ),
        (
            CLIENT.replace("203.0.113.10:51820", "vpn_1.example.com:51820"),
            "peer.endpoint",
        ),
        (
            CLIENT.replace("203.0.113.10:51820", "vpn.example.com"),
            "peer.endpoint",
        ),
        (
            CLIENT.replace("203.0.113.10:51820", "vpn.example.com:0"),
            "peer.endpoint",
        ),
        (
            CLIENT.replace("10.210.0.1/32", "10.210.0.1"),
            "peer.allowed_ips",
        ),
        (
            CLIENT.replace("10.210.0.1/32", "10.210.0.1/24"),
            "peer.allowed_ips",
        ),
        (SERVER.replace("0.0.0.0:51820", "51820"), "interface.listen"),
        (
            SERVER.replace("10.210.0.2/32", "everything"),
            "peer[0].allowed_ips",
        ),
        (
            format!("{CLIENT}\n[client]\nfull_tunnel = true\ndns = [\"resolver\"]\n"),
            "client.dns",
        ),
    ];

    for (text, expected) in cases {
        assert_eq!(invalid_key(&text), expected, "for:\n{text}");
    }
}

#[test]
fn interface_name_must_be_one_linux_accepts() {
    for name in [
        "",
        "sixteen-chars-xx",
        "quantunnel 0",
        "quantunnel/0",
        "..",
        "ünï",
    ] {
        let text = CLIENT.replace(
            "role = \"client\"",
            &format!("role = \"client\"\nname = {name:?}"),
        );

        assert_eq!(invalid_key(&text), "interface.name", "for {name:?}");
    }

    let text = CLIENT.replace(
        "role = \"client\"",
        "role = \"client\"\nname = \"corp-vpn_1.0\"",
    );

    assert_eq!(parse(&text).unwrap().interface.name, "corp-vpn_1.0");
}

#[test]
fn interface_address_must_be_a_usable_host() {
    for address in ["10.210.0.0/24", "10.210.0.255/24", "10.210.0.2/0"] {
        assert_eq!(
            invalid_key(&CLIENT.replace("10.210.0.2/24", address)),
            "interface.address",
            "for {address}"
        );
    }
}

#[test]
fn endpoints_must_be_reachable_destinations() {
    assert_eq!(
        invalid_key(&CLIENT.replace("203.0.113.10:51820", "203.0.113.10:0")),
        "peer.endpoint"
    );
    assert_eq!(
        invalid_key(&CLIENT.replace("203.0.113.10:51820", "0.0.0.0:51820")),
        "peer.endpoint"
    );
}

#[test]
fn listen_and_endpoint_must_share_an_address_family() {
    let text = CLIENT.replace(
        "private_key = \"client.key\"",
        "private_key = \"client.key\"\nlisten = \"[::]:0\"",
    );

    assert_eq!(invalid_key(&text), "peer.endpoint");
}

#[test]
fn allowed_ips_must_not_be_empty() {
    assert_eq!(
        invalid_key(&CLIENT.replace("[\"10.210.0.1/32\"]", "[]")),
        "peer.allowed_ips"
    );
    assert_eq!(
        invalid_key(&SERVER.replace("[\"10.210.0.2/32\"]", "[]")),
        "peer[0].allowed_ips"
    );
}

#[test]
fn dns_requires_full_tunnel() {
    let (key, reason) = invalid(&format!("{CLIENT}\n[client]\ndns = [\"10.210.0.1\"]\n"));

    assert_eq!(key, "client.dns");
    assert!(reason.contains("full_tunnel"));

    let accepted = parse(&format!(
        "{CLIENT}\n[client]\nfull_tunnel = true\ndns = [\"10.210.0.1\", \"10.210.0.53\"]\n"
    ))
    .unwrap();

    assert_eq!(client(&accepted).dns.len(), 2);
}

#[test]
fn ipv6_is_blocked_by_default_in_a_full_tunnel_only() {
    assert!(!client(&parse(CLIENT).unwrap()).block_ipv6);

    let full = format!("{CLIENT}\n[client]\nfull_tunnel = true\n");

    assert!(client(&parse(&full).unwrap()).block_ipv6);
    assert!(!client(&parse(&format!("{full}block_ipv6 = false\n")).unwrap()).block_ipv6);

    let (key, reason) = invalid(&format!("{CLIENT}\n[client]\nblock_ipv6 = true\n"));

    assert_eq!(key, "client.block_ipv6");
    assert!(reason.contains("full_tunnel"));
}

#[test]
fn kill_switch_requires_a_full_tunnel_that_blocks_ipv6() {
    let config = parse(CLIENT).unwrap();

    assert!(!client(&config).kill_switch);
    assert!(!client(&config).allow_lan);

    let (key, reason) = invalid(&format!("{CLIENT}\n[client]\nkill_switch = true\n"));

    assert_eq!(key, "client.kill_switch");
    assert!(reason.contains("full_tunnel"));

    let full = format!("{CLIENT}\n[client]\nfull_tunnel = true\nkill_switch = true\n");
    let accepted = parse(&full).unwrap();

    assert!(client(&accepted).kill_switch);
    assert!(client(&accepted).block_ipv6);
    assert_eq!(
        invalid_key(&format!("{full}block_ipv6 = false\n")),
        "client.block_ipv6"
    );
}

#[test]
fn allow_lan_requires_the_kill_switch() {
    let full = format!("{CLIENT}\n[client]\nfull_tunnel = true\n");
    let (key, reason) = invalid(&format!("{full}allow_lan = true\n"));

    assert_eq!(key, "client.allow_lan");
    assert!(reason.contains("kill_switch"));

    let accepted = parse(&format!("{full}kill_switch = true\nallow_lan = true\n")).unwrap();

    assert!(client(&accepted).allow_lan);
}

#[test]
fn full_tunnel_requires_an_ipv4_server() {
    let text = format!(
        "{}\n[client]\nfull_tunnel = true\n",
        CLIENT.replace("203.0.113.10:51820", "[2001:db8::1]:51820")
    );

    assert_eq!(invalid_key(&text), "client.full_tunnel");
}

#[test]
fn a_full_tunnel_takes_ipv6_only_with_an_address_and_the_whole_of_ipv6() {
    let full = |text: String| {
        let config = parse(&format!("{text}\n[client]\nfull_tunnel = true\n")).unwrap();

        client(&config).full_tunnel_ipv6(&config.interface)
    };

    assert!(!full(CLIENT.to_owned()));
    // The server's own address is not everywhere.
    assert!(!full(dual_stack(
        CLIENT,
        "fd00:210::2/64",
        "fd00:210::1/128"
    )));
    assert!(full(dual_stack(CLIENT, "fd00:210::2/64", "::/0")));

    // Without a full tunnel nothing is routed, whatever the server may send.
    let config = parse(&dual_stack(CLIENT, "fd00:210::2/64", "::/0")).unwrap();

    assert!(!client(&config).full_tunnel_ipv6(&config.interface));
}

#[test]
fn a_server_can_be_named_instead_of_addressed() {
    let named = CLIENT.replace("203.0.113.10:51820", "VPN.Example.com:51820");
    let config = parse(&named).unwrap();

    assert_eq!(
        client(&config).server.endpoint,
        ServerAddress::name("vpn.example.com", 51820).unwrap()
    );
    // Which address the name stands for is not known yet; the socket is
    // IPv4 unless the file says otherwise, and the name is looked up to match.
    assert_eq!(config.interface.listen, address("0.0.0.0:0"));

    // A full tunnel needs IPv4, which here is the socket's to decide.
    let full = format!("{named}\n[client]\nfull_tunnel = true\n");

    assert!(client(&parse(&full).unwrap()).full_tunnel);
    assert_eq!(
        invalid_key(&full.replace(
            "private_key = \"client.key\"",
            "private_key = \"client.key\"\nlisten = \"[::]:0\""
        )),
        "client.full_tunnel"
    );

    // And a server can say it is found by name.
    let config = parse(&format!(
        "{SERVER}\n[server]\nendpoint = \"vpn.example.com:51820\"\n"
    ))
    .unwrap();

    assert_eq!(
        server(&config).endpoint,
        Some(ServerAddress::name("vpn.example.com", 51820).unwrap())
    );
}

#[test]
fn a_client_needs_exactly_one_peer() {
    let without = CLIENT.split("[peer]").next().unwrap();
    let two = format!(
        "{}\n[[peer]]\npublic_key = \"b.pub\"\nendpoint = \"203.0.113.11:1\"\nallowed_ips = [\"10.0.0.0/8\"]\n",
        CLIENT.replace("[peer]", "[[peer]]")
    );

    assert_eq!(invalid_key(without), "peer");
    assert_eq!(invalid_key(&two), "peer");
}

#[test]
fn a_server_may_say_where_it_is_reached_and_that_it_passes_traffic_on() {
    let plain = parse(SERVER).unwrap();

    assert_eq!(server(&plain).endpoint, None);
    assert!(!server(&plain).nat);

    let config = parse(&format!(
        "{SERVER}\n[server]\nendpoint = \"203.0.113.10:51820\"\nnat = true\n"
    ))
    .unwrap();

    assert_eq!(
        server(&config).endpoint,
        Some(address("203.0.113.10:51820").into())
    );
    assert!(server(&config).nat);

    // Either key alone.
    let config = parse(&format!("{SERVER}\n[server]\nnat = true\n")).unwrap();

    assert_eq!(server(&config).endpoint, None);
    assert!(server(&config).nat);

    for (section, key) in [
        ("endpoint = \"nowhere\"", "server.endpoint"),
        ("endpoint = \"0.0.0.0:51820\"", "server.endpoint"),
        ("endpoint = \"203.0.113.10:0\"", "server.endpoint"),
    ] {
        assert_eq!(
            invalid_key(&format!("{SERVER}\n[server]\n{section}\n")),
            key
        );
    }

    // A misspelt key is an error, not a server that quietly does less.
    assert!(parse(&format!("{SERVER}\n[server]\nnatt = true\n")).is_err());
}

#[test]
fn a_client_rejects_the_server_section() {
    assert_eq!(
        invalid_key(&format!("{CLIENT}\n[server]\nnat = true\n")),
        "server"
    );
}

#[test]
fn a_server_rejects_the_client_section() {
    assert_eq!(
        invalid_key(&format!("{SERVER}\n[client]\nfull_tunnel = true\n")),
        "client"
    );
}

#[test]
fn a_server_needs_a_fixed_port_but_may_start_without_peers() {
    assert_eq!(
        invalid_key(&SERVER.replace("0.0.0.0:51820", "0.0.0.0:0")),
        "interface.listen"
    );

    let empty = parse(SERVER.split("[[peer]]").next().unwrap()).unwrap();

    assert!(server(&empty).peers.is_empty());
}

fn second_peer(name: &str, allowed_ips: &str) -> String {
    format!(
        "{SERVER}\n[[peer]]\nname = {name:?}\npublic_key = \"other.pub\"\n\
         allowed_ips = [{allowed_ips:?}]\n"
    )
}

#[test]
fn peers_must_have_distinct_names() {
    let (key, reason) = invalid(&second_peer("laptop", "10.210.0.3/32"));

    assert_eq!(key, "peer[1].name");
    assert!(reason.contains("peer[0]"));
}

#[test]
fn peers_must_not_share_inner_addresses() {
    for allowed_ips in ["10.210.0.2/32", "10.210.0.0/24", "0.0.0.0/0"] {
        let (key, reason) = invalid(&second_peer("phone", allowed_ips));

        assert_eq!(key, "peer[1].allowed_ips", "for {allowed_ips}");
        assert!(reason.contains("laptop"), "{reason}");
    }
}

#[test]
fn a_server_takes_any_number_of_peers() {
    let text = format!(
        "{}\n[[peer]]\nname = \"tablet\"\npublic_key = \"tablet.pub\"\n\
         allowed_ips = [\"10.210.0.4/32\", \"192.168.50.0/24\"]\n",
        second_peer("phone", "10.210.0.3/32")
    );
    let config = parse(&text).unwrap();
    let peers = &server(&config).peers;
    let names: Vec<&str> = peers.iter().map(|peer| peer.name.as_str()).collect();

    assert_eq!(names, ["laptop", "phone", "tablet"]);
    assert_eq!(peers[1].public_key, Path::new("/etc/quantunnel/other.pub"));
    assert_eq!(peers[2].allowed_ips.len(), 2);
}

#[test]
fn a_later_peer_is_checked_against_every_earlier_one() {
    let text = format!(
        "{}\n[[peer]]\nname = \"tablet\"\npublic_key = \"tablet.pub\"\n\
         allowed_ips = [\"10.210.0.4/32\", \"10.210.0.3/32\"]\n",
        second_peer("phone", "10.210.0.3/32")
    );
    let (key, reason) = invalid(&text);

    assert_eq!(key, "peer[2].allowed_ips");
    assert!(
        reason.contains("peer[1]") && reason.contains("phone"),
        "{reason}"
    );
}

#[test]
fn a_server_peer_has_no_endpoint() {
    let text = SERVER.replace(
        "name = \"laptop\"",
        "name = \"laptop\"\nendpoint = \"198.51.100.7:40000\"",
    );
    let (key, reason) = invalid(&text);

    assert_eq!(key, "peer[0].endpoint");
    assert!(reason.contains("learns each peer's address"), "{reason}");
}

#[test]
fn a_configuration_built_in_code_is_validated_the_same_way() {
    let mut config = Config {
        interface: InterfaceConfig {
            name: "qtun0".to_owned(),
            address: "10.210.0.1/24".parse().unwrap(),
            address6: None,
            private_key: PathBuf::from("server.key"),
            listen: address("0.0.0.0:51820"),
            status_socket: None,
            mtu: DEFAULT_MTU,
        },
        role: RoleConfig::Server(ServerConfig {
            peers: vec![PeerConfig {
                name: "laptop".to_owned(),
                public_key: PathBuf::from("laptop.pub"),
                allowed_ips: vec!["10.210.0.2/32".parse().unwrap()],
                expires: None,
            }],
            endpoint: None,
            nat: false,
        }),
    };

    assert!(config.validate().is_ok());

    config.interface.name = "not a name".to_owned();

    assert!(matches!(
        config.validate(),
        Err(ConfigError::Invalid { key, .. }) if key == "interface.name"
    ));

    let client = Config {
        interface: InterfaceConfig {
            name: "qtun0".to_owned(),
            address: "10.210.0.2/24".parse().unwrap(),
            address6: None,
            private_key: PathBuf::from("client.key"),
            listen: address("0.0.0.0:0"),
            status_socket: None,
            mtu: DEFAULT_MTU,
        },
        role: RoleConfig::Client(ClientConfig {
            server: RemoteServer {
                public_key: PathBuf::from("server.pub"),
                endpoint: address("203.0.113.10:51820").into(),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            },
            full_tunnel: false,
            dns: vec![Ipv4Addr::new(10, 210, 0, 1)],
            block_ipv6: false,
            kill_switch: false,
            allow_lan: false,
            renewal: None,
        }),
    };

    assert!(matches!(
        client.validate(),
        Err(ConfigError::Invalid { key, .. }) if key == "client.dns"
    ));
}

#[test]
fn loading_a_missing_file_names_the_file() {
    let error = Config::load(Path::new("/nonexistent/quantunnel/tunnel.toml")).unwrap_err();

    assert!(matches!(error, ConfigError::Read { .. }));
    assert!(
        error
            .to_string()
            .contains("/nonexistent/quantunnel/tunnel.toml")
    );
}

#[test]
fn errors_read_as_key_then_reason() {
    let error = parse(&CLIENT.replace("10.210.0.2/24", "10.210.0.0/24")).unwrap_err();

    assert_eq!(
        error.to_string(),
        "interface.address: 10.210.0.0 is the network or broadcast address of 10.210.0.0/24"
    );
}

#[test]
fn the_packet_size_has_a_default_that_fits_smaller_paths_and_can_be_set() {
    assert_eq!(parse(CLIENT).unwrap().interface.mtu, DEFAULT_MTU);
    assert_eq!(parse(SERVER).unwrap().interface.mtu, 1380);

    // The largest datagram: the packet, the header, the tag, UDP, and the
    // outer IP header, which is 40 bytes over IPv6.
    assert!(usize::from(DEFAULT_MTU) + 16 + 16 + 8 + 40 <= 1460);
    assert_eq!(usize::from(MAX_MTU) + 16 + 16 + 8 + 20, 1500);

    for mtu in [MIN_MTU, 1280, 1400, MAX_MTU] {
        let text = CLIENT.replace(
            "role = \"client\"",
            &format!("role = \"client\"\nmtu = {mtu}"),
        );

        assert_eq!(parse(&text).unwrap().interface.mtu, mtu);
    }
}

#[test]
fn a_packet_size_no_path_or_host_could_use_is_refused() {
    for mtu in [0, 68, MIN_MTU - 1, MAX_MTU + 1, 1500, 9000] {
        let text = SERVER.replace(
            "role = \"server\"",
            &format!("role = \"server\"\nmtu = {mtu}"),
        );
        let (key, reason) = invalid(&text);

        assert_eq!(key, "interface.mtu", "for {mtu}");
        assert!(reason.contains("from 576 to 1440"), "{reason}");
    }

    // Not a number at all is the file's syntax, not a value out of range.
    let text = CLIENT.replace("role = \"client\"", "role = \"client\"\nmtu = \"big\"");

    assert!(matches!(parse(&text), Err(ConfigError::Syntax(_))));

    let mut config = parse(CLIENT).unwrap();

    config.interface.mtu = 1500;

    assert!(matches!(
        config.validate(),
        Err(ConfigError::Invalid { key, .. }) if key == "interface.mtu"
    ));
}

/// The two examples with an IPv6 address and an IPv6 network for the peer.
fn dual_stack(text: &str, address6: &str, network6: &str) -> String {
    let with_address = text.replacen(
        "private_key",
        &format!("address6 = \"{address6}\"\nprivate_key"),
        1,
    );
    let at = with_address.rfind("\"]").expect("an allowed_ips list");

    format!(
        "{}\", \"{network6}{}",
        &with_address[..at],
        &with_address[at..]
    )
}

#[test]
fn a_tunnel_may_have_an_ipv6_address_and_peers_ipv6_networks() {
    let client = parse(&dual_stack(CLIENT, "fd00:210::2/64", "fd00:210::1/128")).unwrap();
    let address6 = client.interface.address6.unwrap();

    assert_eq!(address6.to_string(), "fd00:210::2/64");
    assert_eq!(address6.network().to_string(), "fd00:210::/64");

    let RoleConfig::Client(role) = &client.role else {
        panic!("a client");
    };

    assert_eq!(
        role.server
            .allowed_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.210.0.1/32", "fd00:210::1/128"]
    );

    let server = parse(&dual_stack(SERVER, "fd00:210::1/64", "fd00:210::2/128")).unwrap();
    let RoleConfig::Server(role) = &server.role else {
        panic!("a server");
    };

    assert!(role.peers[0].allowed_ips[1].is_ipv6());
    assert_eq!(parse(CLIENT).unwrap().interface.address6, None);
}

#[test]
fn an_ipv6_network_needs_a_tunnel_that_carries_ipv6() {
    let text = CLIENT.replace(
        "\"10.210.0.1/32\"",
        "\"10.210.0.1/32\", \"fd00:210::1/128\"",
    );
    let (key, reason) = invalid(&text);

    assert_eq!(key, "peer.allowed_ips");
    assert!(
        reason.contains("fd00:210::1/128 is an IPv6 network"),
        "{reason}"
    );
    assert!(reason.contains("interface.address6"), "{reason}");

    let text = SERVER.replace("\"10.210.0.2/32\"", "\"10.210.0.2/32\", \"::/0\"");

    assert_eq!(invalid_key(&text), "peer[0].allowed_ips");
}

#[test]
fn an_ipv6_address_no_host_could_have_is_refused() {
    for address6 in ["::/64", "::1/128", "ff02::1/64", "fd00:210::2/0"] {
        let text = dual_stack(CLIENT, address6, "fd00:210::1/128");

        assert_eq!(invalid_key(&text), "interface.address6", "for {address6}");
    }

    for address6 in [
        "fd00:210::2",
        "10.210.0.2/24",
        "fd00:210::2/129",
        "fd00::g/64",
    ] {
        let text = dual_stack(CLIENT, address6, "fd00:210::1/128");

        assert_eq!(invalid_key(&text), "interface.address6", "for {address6}");
    }
}

#[test]
fn ipv6_does_not_run_over_packets_smaller_than_1280_bytes() {
    let text = dual_stack(CLIENT, "fd00:210::2/64", "fd00:210::1/128");
    let small = text.replace("role = \"client\"", "role = \"client\"\nmtu = 1279");
    let (key, reason) = invalid(&small);

    assert_eq!(key, "interface.mtu");
    assert!(reason.contains("at least 1280"), "{reason}");

    let enough = text.replace("role = \"client\"", "role = \"client\"\nmtu = 1280");

    assert_eq!(parse(&enough).unwrap().interface.mtu, 1280);

    // Without IPv6 the same size is fine.
    let ipv4_only = CLIENT.replace("role = \"client\"", "role = \"client\"\nmtu = 1279");

    assert_eq!(parse(&ipv4_only).unwrap().interface.mtu, 1279);
}

#[test]
fn peers_may_not_share_an_ipv6_address_either() {
    let text = format!(
        "{}\n[[peer]]\nname = \"phone\"\npublic_key = \"phone.pub\"\n\
         allowed_ips = [\"10.210.0.3/32\", \"fd00:210::/112\"]\n",
        dual_stack(SERVER, "fd00:210::1/64", "fd00:210::2/128")
    );
    let (key, reason) = invalid(&text);

    assert_eq!(key, "peer[1].allowed_ips");
    assert!(
        reason.contains("fd00:210::/112 overlaps fd00:210::2/128"),
        "{reason}"
    );
}

#[test]
fn a_server_s_peer_may_have_a_time_at_which_it_is_no_longer_served() {
    let config = parse(SERVER).unwrap();

    assert_eq!(server(&config).peers[0].expires, None);

    let limited = format!("{SERVER}expires = 2026-12-08T14:00:00Z\n");
    let config = parse(&limited).unwrap();

    assert_eq!(
        server(&config).peers[0].expires,
        Some(Expiry::from_unix(1_796_738_400))
    );
    config.validate().unwrap();

    // Another offset names the same moment.
    let elsewhere = format!("{SERVER}expires = 2026-12-08T19:30:00+05:30\n");

    assert_eq!(parse(&elsewhere).unwrap(), config);
}

#[test]
fn a_time_that_could_be_misread_is_refused_by_its_key() {
    for (value, reason) in [
        ("2026-12-08T14:00:00", "does not say which time zone"),
        ("2026-12-08", "is not a date with a time"),
        ("1969-07-20T20:17:00Z", "is before 1970"),
    ] {
        let (key, message) = invalid(&format!("{SERVER}expires = {value}\n"));

        assert_eq!(key, "peer[0].expires");
        assert!(message.contains(reason), "{value}: {message}");
        assert!(message.contains("2026-12-08T14:00:00Z"), "{message}");
    }

    // Text in quotes is not a date and time.
    assert!(parse(&format!("{SERVER}expires = \"2026-12-08T14:00:00Z\"\n")).is_err());
    assert!(parse(&format!("{SERVER}expires = 1796738400\n")).is_err());
}

#[test]
fn a_device_cannot_end_its_server_s_time() {
    let (key, message) = invalid(&format!("{CLIENT}expires = 2026-12-08T14:00:00Z\n"));

    assert_eq!(key, "peer.expires");
    assert!(message.contains("for a server to set"), "{message}");
}

#[test]
fn selective_renewal_is_explicit_and_validates_each_route() {
    use crate::tunnel::renewal::Path;
    use quantunnel_tunnel::wire::header::MessageType;
    let basic = parse(CLIENT).unwrap();
    assert!(client(&basic).renewal.is_none());
    let text = format!(
        r#"{}
[client.renewal]
primary = {{ interface = "eth0", up = 1252, down = 1252 }}
auxiliary = {{ interface = "eth1", up = 1452, down = 1452 }}
"#,
        CLIENT.replace("[interface]", "[interface]\nmtu = 1200")
    );
    let parsed = parse(&text).unwrap();
    let plan = client(&parsed).renewal.as_ref().unwrap().plan().unwrap();
    assert_eq!(plan.outbound(MessageType::ClientHello), Path::Auxiliary);
    assert_eq!(plan.outbound(MessageType::ClientAuth), Path::Primary);
    for bad in [
        "eth0",
        "qtun0",
        "lo",
        "eth 1",
        "",
        "..",
        "longer-than-linux-allows",
    ] {
        assert_eq!(invalid_key(&text.replace("eth1", bad)), "client.renewal");
    }
    for bad in [
        text.replace("mtu = 1200", "mtu = 1252"),
        text.replace("up = 1452", "up = 1252"),
        text.replace("down = 1452", "down = 1000"),
        text.replace("up = 1452", "up = 65535"),
        text.replace("203.0.113.10:51820", "[2001:db8::1]:51820"),
    ] {
        assert_eq!(invalid_key(&bad), "client.renewal");
    }
    assert!(parse(&text.replace("down = 1452", "download = 1452")).is_err());
}
