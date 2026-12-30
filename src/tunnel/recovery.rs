//! Optional recovery for a receive-only client moving to a different socket.

use std::time::{Duration, Instant};

use super::{Action, ClientTunnel};

/// A bounded series of announcements for one local path change.
///
/// Use a distinct local token for each socket generation. Replace this object
/// on the next move. Poll immediately, then service [Self::next_timeout] as
/// well as the endpoint's usual timer. Pass the actions from each incoming
/// datagram to [Self::observe] with the token of the socket it arrived on.
/// This schedules at most three hints (immediately, then after one and two
/// more seconds). A late poll never sends a burst to catch up.
///
/// Delivery is a reason to save bandwidth, not a proof of return reachability.
/// If the OS cannot distinguish paths, omit observation and let the budget
/// run out. Only start recovery for trusted local changes with a live session.
#[derive(Debug)]
pub struct PathRecovery<P> {
    path: P,
    due: Option<Instant>,
    attempts: u8,
}

impl<P: Eq> PathRecovery<P> {
    /// Starts a new budget for the socket now used for transmission.
    pub fn new(path: P, now: Instant) -> Self {
        Self {
            path,
            due: Some(now),
            attempts: 0,
        }
    }

    /// The next poll deadline, or none after delivery or budget exhaustion.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.due
    }

    /// Stop only on delivery of an inner packet received on the selected path.
    pub fn observe(&mut self, path: &P, actions: &[Action]) {
        if self.path == *path
            && actions
                .iter()
                .any(|a| matches!(a, Action::DeliverPacket(_)))
        {
            self.due = None;
        }
    }

    /// Send any returned datagram on the selected socket. The client's
    /// cooldown applies even across overlapping or superseded budgets.
    pub fn poll(&mut self, client: &mut ClientTunnel, now: Instant) -> Vec<Action> {
        if self.due.is_none_or(|due| now < due) {
            return Vec::new();
        }
        self.attempts += 1;
        self.due = match self.attempts {
            1 => Some(now + Duration::from_secs(1)),
            2 => Some(now + Duration::from_secs(2)),
            _ => None,
        };
        client.notify_path_change(now)
    }
}
