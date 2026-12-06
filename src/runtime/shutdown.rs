//! Waiting for the operating system to ask the process to stop or to reload.

use std::io;
use std::path::Path;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::config::Config;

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

/// Reads the configuration file at `path` again each time the process
/// receives `SIGHUP`, and delivers it on the returned channel.
///
/// Pass the channel to [`super::run_with_reloads`]. A file that cannot be
/// read or is not valid is logged and not delivered, so the tunnel keeps
/// running as it was. Installing the handler also means `SIGHUP` no longer
/// ends the process, which is its default effect.
///
/// Must be called inside a `tokio` runtime; the watching task ends when the
/// receiver is dropped.
pub fn reload_requested(path: &Path) -> io::Result<mpsc::Receiver<Config>> {
    let mut hangup = signal(SignalKind::hangup())?;
    let (sender, receiver) = mpsc::channel(1);
    let path = path.to_owned();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                received = hangup.recv() => {
                    if received.is_none() {
                        return;
                    }
                }
                () = sender.closed() => return,
            }

            log::info!("received SIGHUP; reading {} again", path.display());

            match Config::load(&path) {
                Ok(config) => {
                    if sender.send(config).await.is_err() {
                        return;
                    }
                }
                Err(error) => log::error!("reload failed; nothing was changed: {error}"),
            }
        }
    });

    Ok(receiver)
}
