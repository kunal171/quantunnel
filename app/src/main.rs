//! The `quantunnel-app` program: parses its few arguments and opens the
//! window.

use std::path::PathBuf;
use std::process::ExitCode;

use quantunnel::daemon::DEFAULT_SOCKET;

const HELP: &str = "\
The Quantunnel desktop application

Usage: quantunnel-app [--socket <PATH>]

Options:
      --socket <PATH>  The daemon's socket [default: /run/quantunnel-daemon/control.sock]
  -h, --help           Print help
  -V, --version        Print version

The application needs the Quantunnel daemon: `systemctl status quantunnel-daemon`.";

fn main() -> ExitCode {
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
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

    match quantunnel_app::app::run(&socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: could not open the window: {error}");

            ExitCode::FAILURE
        }
    }
}
