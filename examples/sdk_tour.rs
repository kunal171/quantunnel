//! Short, runnable tours of the library's building blocks: identities, key
//! files, the server's peer table, and firewall rules. Needs no privileges.
//!
//!     cargo run --example sdk_tour
//!
//! The developer book includes the marked sections of this file.

use std::error::Error;
use std::sync::Arc;
use std::time::Instant;

use quantunnel::crypto::identity::{PrivateIdentity, PublicIdentity};
use quantunnel::platform::linux::firewall::{KillSwitch, ipv6_block_ruleset};
use quantunnel::runtime::key_files::{load_private_identity, load_public_identity, write_identity};
use quantunnel::tunnel::{Limits, PeerError, ServerPeer, ServerTunnel, Timers};

fn identities_in_memory() -> Result<(), Box<dyn Error>> {
    // ANCHOR: in_memory
    // Create an identity. The randomness comes from the operating system.
    let identity = PrivateIdentity::generate()?;

    // The public half is what the other side pins.
    let public: &PublicIdentity = identity.public();
    println!("identity ID {}", public.id());

    // It has a fixed-size encoding for storage and transport.
    let encoded = public.to_bytes();
    let decoded = PublicIdentity::from_bytes(&encoded)?;
    assert_eq!(decoded.id(), public.id());
    // ANCHOR_END: in_memory

    Ok(())
}

fn identities_as_files() -> Result<(), Box<dyn Error>> {
    let directory = std::env::temp_dir().join(format!("quantunnel-tour-{}", std::process::id()));
    std::fs::create_dir(&directory)?;

    let private_path = directory.join("node.key");
    let public_path = directory.join("node.pub");

    // ANCHOR: files
    let identity = PrivateIdentity::generate()?;

    // Writes both files; fails if either already exists.
    write_identity(&identity, &private_path, &public_path)?;

    // Later, or in another process:
    let private = load_private_identity(&private_path)?;
    let public = load_public_identity(&public_path)?;
    assert_eq!(private.public().id(), public.id());
    // ANCHOR_END: files

    std::fs::remove_dir_all(&directory)?;
    println!("wrote and reloaded identity {}", public.id());

    Ok(())
}

fn managing_peers() -> Result<(), Box<dyn Error>> {
    let server_identity = Arc::new(PrivateIdentity::generate()?);
    let laptop = PrivateIdentity::generate()?;
    let phone = PrivateIdentity::generate()?;

    // ANCHOR: peers
    let mut server = ServerTunnel::new(
        server_identity,
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )?;

    // Enrol a client: its public identity and the inner addresses it owns.
    server.add_peer(ServerPeer {
        identity: laptop.public().clone(),
        allowed_ips: vec!["10.210.0.2/32".parse()?],
    })?;

    // An inner address can belong to only one peer.
    let refused = server.add_peer(ServerPeer {
        identity: phone.public().clone(),
        allowed_ips: vec!["10.210.0.2/32".parse()?],
    });
    assert!(matches!(refused, Err(PeerError::DuplicateNetwork(_))));

    // What the server knows about each peer right now.
    for peer in server.peers() {
        println!("{} at {:?}: {:?}", peer.identity, peer.endpoint, peer.state);
    }

    // Revoke a client. Its sessions end immediately.
    let removed = server.remove_peer(&laptop.public().id());
    assert!(removed);
    // ANCHOR_END: peers

    Ok(())
}

fn firewall_rules() -> Result<(), Box<dyn Error>> {
    // ANCHOR: firewall
    // Tunnel interface, the server's UDP address, and whether to allow the LAN.
    let kill_switch = KillSwitch::new("qtun0", "203.0.113.10:51820".parse()?, false)?;

    // Plain nft scripts; nothing has been run.
    println!("{}", kill_switch.ruleset());
    println!("{}", ipv6_block_ruleset());
    // ANCHOR_END: firewall

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    identities_in_memory()?;
    identities_as_files()?;
    managing_peers()?;
    firewall_rules()?;

    Ok(())
}
