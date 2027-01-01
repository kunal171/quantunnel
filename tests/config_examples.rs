use quantunnel::config::{Config, RoleConfig};
use std::net::Ipv4Addr;
use std::path::Path;

#[test]
fn example_files_are_valid() {
    let parse = |text| Config::from_toml(text, Path::new("/etc/quantunnel")).unwrap();
    let client = parse(include_str!("../examples/config/client.toml"));
    let server = parse(include_str!("../examples/config/server.toml"));
    let RoleConfig::Client(client) = client.role else {
        panic!("expected client")
    };
    let RoleConfig::Server(peers) = server.role else {
        panic!("expected server")
    };
    assert!(client.full_tunnel);
    assert_eq!(client.dns, [Ipv4Addr::new(10, 210, 0, 1)]);
    assert_eq!(peers.peers[0].name, "laptop");
    assert_eq!(peers.peers[1].name, "phone");
    assert_eq!(server.interface.name, "qtun0");
}
