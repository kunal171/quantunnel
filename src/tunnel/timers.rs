//! Every duration and limit that shapes a tunnel's behaviour over time.

use std::num::NonZeroU8;
use std::time::Duration;

/// Timing parameters for one tunnel endpoint.
///
/// [`Timers::default`] returns the values the protocol design specifies.
/// Both ends of a tunnel should use the same values: a client that rekeys
/// later than the server expires sessions would lose its connection each time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    /// Wait before the first handshake retransmission; doubles each time.
    pub handshake_retransmit_initial: Duration,
    /// Upper bound for the doubling retransmission interval.
    pub handshake_retransmit_max: Duration,
    /// Total time one handshake attempt may take before it is abandoned and
    /// a new one starts with fresh ephemeral keys.
    pub handshake_attempt_limit: Duration,
    /// Session age at which the client starts a replacement handshake.
    pub rekey_after: Duration,
    /// Session age after which its keys are never used again.
    pub session_hard_expiry: Duration,
    /// How long a replaced session still opens frames already in flight.
    pub previous_session_grace: Duration,
    /// Receive silence after which a keepalive probe is sent.
    pub keepalive_interval: Duration,
    /// Consecutive unanswered probes after which the peer is unreachable.
    pub max_missed_keepalives: NonZeroU8,
    /// How long a server keeps a handshake that was never completed.
    pub pending_handshake_lifetime: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            handshake_retransmit_initial: Duration::from_secs(1),
            handshake_retransmit_max: Duration::from_secs(8),
            handshake_attempt_limit: Duration::from_secs(30),
            rekey_after: Duration::from_secs(120),
            session_hard_expiry: Duration::from_secs(180),
            previous_session_grace: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(10),
            max_missed_keepalives: NonZeroU8::new(3).expect("three is not zero"),
            pending_handshake_lifetime: Duration::from_secs(10),
        }
    }
}

/// A retransmission interval that doubles up to a ceiling.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Backoff {
    interval: Duration,
    maximum: Duration,
}

impl Backoff {
    /// Starts at the configured initial handshake interval.
    pub(crate) const fn new(timers: &Timers) -> Self {
        Self {
            interval: timers.handshake_retransmit_initial,
            maximum: timers.handshake_retransmit_max,
        }
    }

    /// Returns the current wait and doubles the next one.
    pub(crate) fn next(&mut self) -> Duration {
        let current = self.interval;

        self.interval = self.interval.saturating_mul(2).min(self.maximum);

        current
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Backoff, Timers};

    #[test]
    fn defaults_match_the_protocol_design() {
        let timers = Timers::default();

        assert_eq!(timers.handshake_retransmit_initial, Duration::from_secs(1));
        assert_eq!(timers.handshake_retransmit_max, Duration::from_secs(8));
        assert_eq!(timers.handshake_attempt_limit, Duration::from_secs(30));
        assert_eq!(timers.rekey_after, Duration::from_secs(120));
        assert_eq!(timers.session_hard_expiry, Duration::from_secs(180));
        assert_eq!(timers.previous_session_grace, Duration::from_secs(10));
        assert_eq!(timers.keepalive_interval, Duration::from_secs(10));
        assert_eq!(timers.max_missed_keepalives.get(), 3);
        assert_eq!(timers.pending_handshake_lifetime, Duration::from_secs(10));
    }

    #[test]
    fn rekey_leaves_time_for_a_full_attempt_before_expiry() {
        let timers = Timers::default();

        assert!(timers.rekey_after + timers.handshake_attempt_limit < timers.session_hard_expiry);
    }

    #[test]
    fn backoff_doubles_and_stops_at_the_ceiling() {
        let mut backoff = Backoff::new(&Timers::default());
        let waits: Vec<u64> = (0..6).map(|_| backoff.next().as_secs()).collect();

        assert_eq!(waits, [1, 2, 4, 8, 8, 8]);
    }
}
