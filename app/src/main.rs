//! The `quantunnel-app` program: parses its few arguments and opens the
//! window, or shows the icon in the panel.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use quantunnel::daemon::DEFAULT_SOCKET;
use quantunnel_app::instance::{self, Claim};

const HELP: &str = "\
The Quantunnel desktop application

Usage: quantunnel-app [--tray] [--socket <PATH>]

Options:
      --tray           Show the icon in the panel instead of the window
      --socket <PATH>  The daemon's socket [default: /run/quantunnel-daemon/control.sock]
  -h, --help           Print help
  -V, --version        Print version

The application needs the Quantunnel daemon: `systemctl status quantunnel-daemon`.";

/// The name the program is started by when its own path cannot be found.
const PROGRAM: &str = "quantunnel-app";

fn main() -> ExitCode {
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    let mut tray = false;
    let mut arguments = std::env::args_os().skip(1);

    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("-h" | "--help") => {
                println!("{HELP}");

                return ExitCode::SUCCESS;
            }
            Some("-V" | "--version") => {
                println!("quantunnel-app {}", env!("CARGO_PKG_VERSION"));

                return ExitCode::SUCCESS;
            }
            Some("--tray") => tray = true,
            Some("--socket") => match arguments.next() {
                Some(path) => socket = PathBuf::from(path),
                None => {
                    eprintln!("error: --socket needs a path");

                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!(
                    "error: unexpected argument {}\n\n{HELP}",
                    argument.to_string_lossy()
                );

                return ExitCode::from(2);
            }
        }
    }

    let program = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(PROGRAM));

    if tray {
        return match quantunnel_app::tray::run(&socket, &program) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: could not show the icon: {error}");

                ExitCode::FAILURE
            }
        };
    }

    // A window that is already open comes to the front instead.
    let listener = match instance::socket_path().map(|path| instance::claim(&path)) {
        Some(Ok(Claim::AlreadyOpen)) => return ExitCode::SUCCESS,
        Some(Ok(Claim::First(listener))) => Some(listener),
        // Not being able to tell is no reason to refuse a window.
        Some(Err(_)) | None => None,
    };

    // Only a socket this process made is its to take away again.
    let listening = listener.is_some().then(instance::socket_path).flatten();

    start_tray(&program, &socket);

    let outcome = quantunnel_app::app::run(&socket, listener);

    if let Some(path) = listening {
        let _ = std::fs::remove_file(path);
    }

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: could not open the window: {error}");

            ExitCode::FAILURE
        }
    }
}

/// Makes sure the panel has the icon, which outlives the window. A session
/// that has it already is left as it is: the new process ends at once.
fn start_tray(program: &Path, socket: &Path) {
    let started = Command::new(program)
        .arg("--tray")
        .arg("--socket")
        .arg(socket)
        .spawn();

    if let Ok(mut tray) = started {
        // Collected when it ends, so that none is left half gone.
        let _ = std::thread::Builder::new()
            .name("tray".to_owned())
            .spawn(move || {
                let _ = tray.wait();
            });
    }
}
