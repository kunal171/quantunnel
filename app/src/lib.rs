//! The Quantunnel desktop application.
//!
//! The application has no privileges and no tunnel code. It is a window on
//! the daemon: it sends the requests of `quantunnel::daemon` over the
//! daemon's socket and shows the answers.
//!
//! - [`model`] is everything the window knows and every decision it makes,
//!   with no drawing in it, so it is tested as plain values.
//! - [`worker`] talks to the daemon on a thread of its own, so the window
//!   never waits for an answer.
//! - [`ui`] draws a model and returns what the person asked for.
//! - [`allow`] asks the desktop for an administrator when the person is not
//!   yet allowed to use the daemon.
//! - [`app`] ties them to a window.
//! - [`tray`] is the icon in the desktop's panel, a second way to run the
//!   same model and worker.
//! - [`instance`] keeps the window to one per session.

#![warn(missing_docs)]

pub mod allow;
pub mod app;
pub mod instance;
pub mod model;
pub mod tray;
pub mod ui;
pub mod worker;
