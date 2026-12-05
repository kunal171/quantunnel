//! Runs one authenticated VPN tunnel endpoint.
//!
//! This binary parses the command line, installs a logger and the signal
//! handlers, and hands over to `rust_vpn::runtime`, where the tunnel lives.

use std::env;
use std::io::Write;
use std::process::ExitCode;

use log::{Level, LevelFilter, Log, Metadata, Record};
use rust_vpn::runtime::{self, RunError, TunnelConfig, shutdown};

/// Environment variable that selects the log level; `info` when unset.
const LOG_LEVEL_VARIABLE: &str = "RVPN_LOG";

/// Writes one line per record to standard error.
struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }

        let label = match record.level() {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        };

        // A closed standard error must not take the tunnel down with it.
        let _ = writeln!(std::io::stderr().lock(), "{label:5} {}", record.args());
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

/// Installs the logger at the level named by `RVPN_LOG`.
fn install_logger() -> Result<(), RunError> {
    let level = match env::var(LOG_LEVEL_VARIABLE) {
        Ok(value) => value.parse::<LevelFilter>().map_err(|_| {
            format!("{LOG_LEVEL_VARIABLE} must be one of off, error, warn, info, debug, trace")
        })?,
        Err(_) => LevelFilter::Info,
    };

    log::set_logger(&LOGGER)?;
    log::set_max_level(level);

    Ok(())
}

async fn run() -> Result<(), RunError> {
    install_logger()?;

    let config =
        TunnelConfig::from_arguments(env::args().skip(1)).map_err(|error| error.to_string())?;

    runtime::run(&config, shutdown::signal_received()?).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
