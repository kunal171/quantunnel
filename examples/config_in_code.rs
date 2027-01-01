//! Builds a client configuration in code instead of reading a TOML file,
//! and optionally runs the complete Linux tunnel with it.
//!
//!     cargo run --example config_in_code            # validate and print
//!     sudo target/debug/examples/config_in_code up  # run the tunnel
//!
//! Running needs `client.key` and `server.pub` in the current directory
//! (create them with `quantunnel keygen`) and `CAP_NET_ADMIN`.

use std::error::Error;
use std::path::PathBuf;

use quantunnel::config::{
    ClientConfig, Config, DEFAULT_MTU, InterfaceConfig, RemoteServer, RoleConfig,
};
use quantunnel::runtime::{self, shutdown};

fn client_config() -> Result<Config, Box<dyn Error>> {
    Ok(Config {
        interface: InterfaceConfig {
            name: "qtun0".to_owned(),
            address: "10.210.0.2/24".parse()?,
            // Some("fd00:210::2/64".parse()?) to carry IPv6 as well.
            address6: None,
            private_key: PathBuf::from("client.key"),
            listen: "0.0.0.0:0".parse()?,
            // Some(path) lets `quantunnel status` ask the running tunnel.
            status_socket: None,
            // The largest packet the tunnel carries. Lower it only for a
            // path that is smaller still.
            mtu: DEFAULT_MTU,
        },
        role: RoleConfig::Client(ClientConfig {
            server: RemoteServer {
                public_key: PathBuf::from("server.pub"),
                endpoint: "203.0.113.10:51820".parse()?,
                allowed_ips: vec!["0.0.0.0/0".parse()?],
            },
            full_tunnel: true,
            dns: vec!["10.210.0.1".parse()?],
            block_ipv6: true,
            kill_switch: true,
            allow_lan: false,
            renewal: None,
        }),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let config = client_config()?;

    // The same rules `quantunnel check` applies, with the same messages.
    config.validate()?;
    println!("configuration is valid: {config:#?}");

    if std::env::args().nth(1).as_deref() == Some("up") {
        // `run` creates the interface, installs routes, DNS, and the
        // firewall, runs until the future completes, and cleans up.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async { runtime::run(&config, shutdown::signal_received()?).await })
            .map_err(|error| error.to_string())?;
    }

    Ok(())
}
