//! The daemon's two sides in one process, without privileges.
//!
//! A real daemon starts Linux tunnels. This one is given a launcher that
//! only pretends to, so the example shows the part an application sees: the
//! requests it sends and the answers it gets.
//!
//!     cargo run --example daemon_control

use std::error::Error;
use std::path::Path;

use quantunnel::crypto::identity::PrivateIdentity;
use quantunnel::daemon::{self, ControlSocket, Launcher, Manager, Request, Response};
use quantunnel::invite::Invite;

// ANCHOR: launcher
/// Stands in for a tunnel: runs until it is asked to stop.
fn pretend_tunnels() -> Launcher {
    Box::new(|config, stop| {
        tokio::spawn(async move {
            println!(
                "  (a tunnel for {} would start here)",
                config.interface.address
            );

            let _ = stop.await;

            println!("  (and stop here)");

            Ok(())
        })
    })
}
// ANCHOR_END: launcher

// ANCHOR: client
/// What an application does: one request, one answer.
fn ask(socket: &Path, request: Request) -> Result<Response, Box<dyn Error + Send + Sync>> {
    println!(
        "> {}",
        serde_json::to_string(&request)?
            .chars()
            .take(72)
            .collect::<String>()
    );

    let response = daemon::request(socket, &request)?;

    println!("< {}", serde_json::to_string(&response)?);

    Ok(response)
}

fn application(socket: &Path, invite: String) -> Result<(), Box<dyn Error + Send + Sync>> {
    ask(socket, Request::Networks)?;
    ask(socket, Request::Join { invite })?;
    ask(
        socket,
        Request::Connect {
            network: "office".to_owned(),
        },
    )?;
    ask(socket, Request::Networks)?;
    // Several networks can be connected, so these two may name one.
    // Without a name: the first connected network, and all of them.
    ask(socket, Request::Status { network: None })?;
    ask(
        socket,
        Request::Disconnect {
            network: Some("office".to_owned()),
        },
    )?;
    ask(
        socket,
        Request::Leave {
            network: "office".to_owned(),
        },
    )?;

    // A refusal is an answer, not a failure to communicate.
    ask(
        socket,
        Request::Connect {
            network: "office".to_owned(),
        },
    )?;

    Ok(())
}
// ANCHOR_END: client

/// An invite like the one `quantunnel invite` writes on a server.
fn invite() -> Result<String, Box<dyn Error + Send + Sync>> {
    let invite = Invite {
        network: "office".to_owned(),
        name: "laptop".to_owned(),
        address: "10.210.0.2/24".parse()?,
        address6: None,
        endpoint: "203.0.113.10:51820".parse()?,
        allowed_ips: vec!["10.210.0.0/24".parse()?],
        full_tunnel: false,
        dns: Vec::new(),
        kill_switch: false,
        server: PrivateIdentity::generate()?.public().clone(),
        identity: PrivateIdentity::generate()?,
    };

    Ok(invite.to_text().to_string())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let directory = temporary.path().to_owned();
    let socket_path = directory.join("control.sock");

    // ANCHOR: daemon
    let mut manager = Manager::new(&directory.join("networks"), &directory, pretend_tunnels());
    let socket = ControlSocket::bind(&socket_path, None)?;
    let serving = tokio::spawn(async move {
        socket.serve(&mut manager).await;
    });
    // ANCHOR_END: daemon

    let invite = invite()?;
    let client = tokio::task::spawn_blocking({
        let socket_path = socket_path.clone();

        move || application(&socket_path, invite)
    });

    client.await??;
    serving.abort();

    let _ = serving.await;

    temporary.close()?;

    Ok(())
}
