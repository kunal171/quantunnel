//! Waiting for the operating system to ask the process to stop.

use std::io;

use tokio::signal::unix::{SignalKind, signal};

/// Completes when the process receives `SIGINT` (Ctrl+C) or `SIGTERM`.
///
/// Pass the returned future to [`super::run`] so that either signal leads to
/// the orderly shutdown path, which removes routes and DNS settings.
pub fn signal_received() -> io::Result<impl Future<Output = ()>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;

    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => log::info!("received SIGINT"),
            _ = terminate.recv() => log::info!("received SIGTERM"),
        }
    })
}
