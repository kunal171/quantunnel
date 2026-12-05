//! Runs one authenticated VPN tunnel endpoint.
//!
//! This binary only parses the command line and installs the Ctrl+C handler.
//! The tunnel itself lives in `rust_vpn::runtime`.

use rust_vpn::runtime::{self, TunnelConfig};
use std::env;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn main() -> Result<(), Box<dyn Error>> {
    let config = TunnelConfig::from_arguments(env::args().skip(1))?;

    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let signal_shutdown_requested = Arc::clone(&shutdown_requested);

    // The handler only sets a flag; all cleanup runs on the main thread.
    ctrlc::set_handler(move || {
        signal_shutdown_requested.store(true, Ordering::Relaxed);
    })?;

    runtime::run(&config, shutdown_requested)
}
