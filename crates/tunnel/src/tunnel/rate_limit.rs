//! Limits how fast one network address can start handshakes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Reduces an address to the unit that is rate limited.
///
/// An IPv4 address stands for itself, whether or not it arrived mapped into
/// IPv6. An IPv6 host usually controls a whole /64, so the limit applies to
/// that network; otherwise one host could use a fresh address per handshake.
fn source_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(address) => IpAddr::V4(address),
        IpAddr::V6(address) => {
            IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & (u128::MAX << 64)))
        }
    }
}

struct Bucket {
    tokens: u32,
    /// When `tokens` was last brought up to date.
    updated: Instant,
}

/// A token bucket per source address.
///
/// Each source may start `burst` handshakes at once and one more every
/// `refill` after that. The table is bounded: when it is full and a new
/// source arrives, sources whose buckets have refilled are forgotten, and if
/// none have, the new source is let through untracked. Failing open is
/// deliberate. The bound on pending handshakes and the cookie check are what
/// protect the server; this only stops one address from taking every slot.
pub(crate) struct HelloLimiter {
    buckets: HashMap<IpAddr, Bucket>,
    burst: u32,
    refill: Duration,
    capacity: usize,
}

impl HelloLimiter {
    pub(crate) fn new(burst: u32, refill: Duration, capacity: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            burst,
            refill,
            capacity,
        }
    }

    /// Adds the tokens `bucket` earned since it was last updated.
    fn top_up(bucket: &mut Bucket, burst: u32, refill: Duration, now: Instant) {
        if refill.is_zero() {
            bucket.tokens = burst;
            bucket.updated = now;
            return;
        }

        let elapsed = now.saturating_duration_since(bucket.updated);
        let earned = u32::try_from(elapsed.as_nanos() / refill.as_nanos()).unwrap_or(u32::MAX);

        if earned == 0 {
            return;
        }

        bucket.tokens = bucket.tokens.saturating_add(earned).min(burst);

        // Keep the fraction of an interval already waited, unless the bucket
        // is full and has nothing to wait for.
        bucket.updated = if bucket.tokens == burst {
            now
        } else {
            bucket.updated + refill.saturating_mul(earned)
        };
    }

    /// Reports whether `source` may start a handshake now, and counts it.
    pub(crate) fn allow(&mut self, source: IpAddr, now: Instant) -> bool {
        let key = source_key(source);
        let (burst, refill) = (self.burst, self.refill);

        if let Some(bucket) = self.buckets.get_mut(&key) {
            Self::top_up(bucket, burst, refill, now);

            if bucket.tokens == 0 {
                return false;
            }

            bucket.tokens -= 1;
            return true;
        }

        if burst == 0 {
            return false;
        }

        if self.buckets.len() >= self.capacity {
            self.buckets.retain(|_, bucket| {
                Self::top_up(bucket, burst, refill, now);
                bucket.tokens < burst
            });
        }

        if self.buckets.len() < self.capacity {
            self.buckets.insert(
                key,
                Bucket {
                    tokens: burst - 1,
                    updated: now,
                },
            );
        }

        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use super::HelloLimiter;

    const REFILL: Duration = Duration::from_millis(200);

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn allowed(limiter: &mut HelloLimiter, source: &str, now: Instant, attempts: usize) -> usize {
        (0..attempts)
            .filter(|_| limiter.allow(ip(source), now))
            .count()
    }

    #[test]
    fn a_source_gets_its_burst_and_then_one_per_interval() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(5, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "203.0.113.1", start, 20), 5);
        assert_eq!(
            allowed(
                &mut limiter,
                "203.0.113.1",
                start + REFILL - Duration::from_millis(1),
                3
            ),
            0
        );
        assert_eq!(allowed(&mut limiter, "203.0.113.1", start + REFILL, 3), 1);
        assert_eq!(
            allowed(&mut limiter, "203.0.113.1", start + REFILL * 3, 5),
            2
        );
    }

    #[test]
    fn a_partly_waited_interval_is_not_lost() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(2, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "203.0.113.1", start, 2), 2);

        // One and a half intervals: one token now, the next half an interval
        // later instead of a whole one.
        let later = start + REFILL + REFILL / 2;

        assert_eq!(allowed(&mut limiter, "203.0.113.1", later, 2), 1);
        assert_eq!(
            allowed(&mut limiter, "203.0.113.1", start + REFILL * 2, 2),
            1
        );
    }

    #[test]
    fn idle_source_never_saves_more_than_its_burst() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(3, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "203.0.113.1", start, 3), 3);
        assert_eq!(
            allowed(
                &mut limiter,
                "203.0.113.1",
                start + Duration::from_secs(3600),
                10
            ),
            3
        );
    }

    #[test]
    fn sources_are_limited_independently() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(2, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "203.0.113.1", start, 5), 2);
        assert_eq!(allowed(&mut limiter, "203.0.113.2", start, 5), 2);
    }

    #[test]
    fn ipv4_mapped_and_plain_ipv4_are_one_source() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(2, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "203.0.113.1", start, 1), 1);
        assert_eq!(allowed(&mut limiter, "::ffff:203.0.113.1", start, 5), 1);
    }

    #[test]
    fn an_ipv6_network_is_one_source() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(2, REFILL, 16);

        assert_eq!(allowed(&mut limiter, "2001:db8:0:1::1", start, 1), 1);
        assert_eq!(allowed(&mut limiter, "2001:db8:0:1:ffff::2", start, 5), 1);
        assert_eq!(allowed(&mut limiter, "2001:db8:0:2::1", start, 5), 2);
    }

    #[test]
    fn full_table_forgets_refilled_sources_and_otherwise_fails_open() {
        let start = Instant::now();
        let mut limiter = HelloLimiter::new(1, REFILL, 2);

        assert!(limiter.allow(ip("203.0.113.1"), start));
        assert!(limiter.allow(ip("203.0.113.2"), start));
        assert_eq!(limiter.tracked(), 2);

        // No room and nothing to forget: let through, but not tracked.
        assert!(limiter.allow(ip("203.0.113.3"), start));
        assert!(limiter.allow(ip("203.0.113.3"), start));
        assert_eq!(limiter.tracked(), 2);
        // Tracked sources are still limited.
        assert!(!limiter.allow(ip("203.0.113.1"), start));

        // Once the old ones have refilled they make room.
        assert!(limiter.allow(ip("203.0.113.3"), start + REFILL));
        assert_eq!(limiter.tracked(), 1);
        assert!(!limiter.allow(ip("203.0.113.3"), start + REFILL));
    }

    #[test]
    fn zero_burst_allows_nothing_and_zero_interval_never_limits() {
        let start = Instant::now();
        let mut closed = HelloLimiter::new(0, REFILL, 16);
        let mut open = HelloLimiter::new(1, Duration::ZERO, 16);

        assert_eq!(allowed(&mut closed, "203.0.113.1", start, 3), 0);
        assert_eq!(allowed(&mut open, "203.0.113.1", start, 50), 50);
    }
}
