//! Waiting for the operating system to ask the process to stop or to reload.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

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

/// How often [`reload_requested`] looks at the configuration file for a
/// change.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// What tells one version of a file from the next without reading it. A
/// file replaced in one step, as `invite::create` replaces a server's, is a
/// different file with a different number; one written in place has a new
/// time or length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    length: u64,
}

/// The file's stamp now; `None` when it cannot be looked at.
fn stamp(path: &Path) -> Option<Stamp> {
    let found = std::fs::metadata(path).ok()?;

    Some(Stamp {
        device: found.dev(),
        inode: found.ino(),
        modified: (found.mtime(), found.mtime_nsec()),
        length: found.len(),
    })
}

/// Reads the configuration file at `path` again each time the process
/// receives `SIGHUP`, and each time the file is seen to have changed, and
/// delivers it on the returned channel.
///
/// Pass the channel to [`super::run_with_reloads`]. A file that cannot be
/// read or is not valid is logged and not delivered, so the tunnel keeps
/// running as it was. Installing the handler also means `SIGHUP` no longer
/// ends the process, which is its default effect.
///
/// The file is looked at every [`WATCH_INTERVAL`], so a device added with
/// `invite::create` is known to a running server within that time, however
/// the server was started. Only the configuration file is watched: after
/// changing a key file it names and nothing else, send `SIGHUP`.
///
/// Must be called inside a `tokio` runtime; the watching task ends when the
/// receiver is dropped.
pub fn reload_requested(path: &Path) -> io::Result<mpsc::Receiver<Config>> {
    let hangup = signal(SignalKind::hangup())?;

    Ok(deliver(path, Some(hangup), WATCH_INTERVAL))
}

/// [`reload_requested`] without the signal: the file is read again when it
/// is seen to have changed, looked at once every `every`. For a program
/// that has its own use for `SIGHUP`.
///
/// Must be called inside a `tokio` runtime; the watching task ends when the
/// receiver is dropped.
pub fn reload_on_change(path: &Path, every: Duration) -> mpsc::Receiver<Config> {
    deliver(path, None, every)
}

/// The next `SIGHUP`, or never when no signal is listened for. `false`
/// when the signal can no longer arrive.
async fn asked(hangup: &mut Option<Signal>) -> bool {
    match hangup {
        Some(hangup) => hangup.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

fn deliver(path: &Path, mut hangup: Option<Signal>, every: Duration) -> mpsc::Receiver<Config> {
    let (sender, receiver) = mpsc::channel(1);
    let path = path.to_owned();
    // Taken now, not when the task first runs, so that nothing written
    // after this function returns is missed.
    let mut seen = stamp(&path);

    tokio::spawn(async move {
        let mut look = tokio::time::interval(every);

        look.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick of an interval is at once.
        look.tick().await;

        loop {
            tokio::select! {
                listening = asked(&mut hangup) => {
                    if !listening {
                        return;
                    }

                    // Not read a second time for the change that came with
                    // the signal.
                    seen = stamp(&path);
                    log::info!("received SIGHUP; reading {} again", path.display());
                }
                _ = look.tick() => {
                    let now = stamp(&path);

                    if now == seen {
                        continue;
                    }

                    seen = now;

                    // A file that is gone for a moment is being replaced.
                    if now.is_none() {
                        continue;
                    }

                    log::info!("{} has changed; reading it again", path.display());
                }
                () = sender.closed() => return,
            }

            let loading = path.clone();
            match tokio::task::spawn_blocking(move || Config::load(&loading)).await {
                Ok(Ok(config)) => {
                    if sender.send(config).await.is_err() {
                        return;
                    }
                }
                Ok(Err(error)) => log::error!("reload failed; nothing was changed: {error}"),
                Err(error) => log::error!("reload worker failed; nothing was changed: {error}"),
            }
        }
    });

    receiver
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tokio::sync::mpsc;
    use tokio::time::timeout;

    use super::reload_on_change;
    use crate::config::Config;

    const EVERY: Duration = Duration::from_millis(20);
    const SOON: Duration = Duration::from_secs(5);
    const A_WHILE: Duration = Duration::from_millis(200);

    fn server(port: u16) -> String {
        format!(
            "[interface]\nrole = \"server\"\naddress = \"10.210.0.1/24\"\n\
             private_key = \"server.key\"\nlisten = \"0.0.0.0:{port}\"\n"
        )
    }

    fn directory(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("quantunnel-watch-{name}-{}", std::process::id()));

        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    /// Replaces the file in one step, as `invite::create` does.
    fn replace(path: &Path, text: &str) {
        let temporary = path.with_extension("tmp");

        std::fs::write(&temporary, text).unwrap();
        std::fs::rename(&temporary, path).unwrap();
    }

    async fn next(reloads: &mut mpsc::Receiver<Config>) -> Config {
        timeout(SOON, reloads.recv())
            .await
            .expect("the change was not noticed")
            .expect("the watcher is gone")
    }

    async fn nothing(reloads: &mut mpsc::Receiver<Config>) {
        assert!(timeout(A_WHILE, reloads.recv()).await.is_err());
    }

    #[tokio::test]
    async fn a_file_that_is_replaced_or_rewritten_is_read_again_and_one_that_is_not_is_left() {
        let directory = directory("changed");
        let path = directory.join("office.toml");

        std::fs::write(&path, server(51820)).unwrap();

        let mut reloads = reload_on_change(&path, EVERY);

        // What was there at the start is not a change.
        nothing(&mut reloads).await;

        replace(&path, &server(51821));
        assert_eq!(next(&mut reloads).await.interface.listen.port(), 51821);
        nothing(&mut reloads).await;

        // Written in place, with a different length.
        std::fs::write(&path, format!("{}# a comment\n", server(51822))).unwrap();
        assert_eq!(next(&mut reloads).await.interface.listen.port(), 51822);
        nothing(&mut reloads).await;

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_file_that_is_not_valid_is_passed_over_until_it_is_put_right() {
        let directory = directory("invalid");
        let path = directory.join("office.toml");

        std::fs::write(&path, server(51820)).unwrap();

        let mut reloads = reload_on_change(&path, EVERY);

        replace(&path, "[interface]\nrole = \"serv");
        nothing(&mut reloads).await;

        // Gone for a while, as when it is moved away and back.
        std::fs::remove_file(&path).unwrap();
        nothing(&mut reloads).await;

        std::fs::write(&path, server(51823)).unwrap();
        assert_eq!(next(&mut reloads).await.interface.listen.port(), 51823);

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_change_made_right_after_the_call_is_noticed_and_watchers_are_independent() {
        let directory = directory("at-once");
        let path = directory.join("office.toml");

        std::fs::write(&path, server(51820)).unwrap();

        let dropped = reload_on_change(&path, EVERY);
        let mut kept = reload_on_change(&path, EVERY);

        // Before either watcher has had a chance to run.
        replace(&path, &server(51824));
        drop(dropped);

        assert_eq!(next(&mut kept).await.interface.listen.port(), 51824);

        std::fs::remove_dir_all(&directory).unwrap();
    }
}
