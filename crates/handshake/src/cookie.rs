//! Cookies: a cheap proof that a client can receive at the address it sends
//! from.
//!
//! Answering a ClientHello costs the server public-key work and a slot in a
//! bounded table, and a hello can be sent with a forged source address. A
//! server that is running short of slots therefore answers a hello with a
//! CookieReply instead: a value only a host that really receives at that
//! address can read and echo. Computing and checking it costs one HMAC and
//! no memory, so a flood of forged hellos cannot fill the table.
//!
//! A cookie is `HMAC-SHA-256(secret, address || port)`. The secret is random,
//! known only to the server, and replaced periodically; the one before it
//! stays valid for one more period so that a cookie handed out just before a
//! rotation still works.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::plain_handshake_datagram;
use quantunnel_wire::header::MessageType;
use quantunnel_wire::messages::{COOKIE_LENGTH, CookieReply};

/// How long one cookie secret is used to issue cookies.
pub const COOKIE_SECRET_LIFETIME: Duration = Duration::from_secs(120);

const SECRET_LENGTH: usize = 32;
const DOMAIN: &[u8] = b"quantunnel v2 cookie";

type Secret = Zeroizing<[u8; SECRET_LENGTH]>;

fn random_secret() -> Result<Secret, getrandom::Error> {
    let mut secret = Zeroizing::new([0_u8; SECRET_LENGTH]);

    getrandom::fill(secret.as_mut_slice())?;

    Ok(secret)
}

fn mac(secret: &Secret, source: SocketAddr) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_slice())
        .expect("HMAC accepts a key of any length");

    mac.update(DOMAIN);

    // An IPv4 client reaches a dual-stack socket as an IPv4-mapped IPv6
    // address; both spellings are the same host.
    match source.ip().to_canonical() {
        IpAddr::V4(address) => {
            mac.update(&[4]);
            mac.update(&address.octets());
        }
        IpAddr::V6(address) => {
            mac.update(&[6]);
            mac.update(&address.octets());
        }
    }

    mac.update(&source.port().to_be_bytes());

    mac
}

/// Issues and checks cookies with a secret that rotates over time.
pub struct CookieJar {
    current: Secret,
    previous: Option<Secret>,
    rotated: Instant,
    lifetime: Duration,
}

impl CookieJar {
    /// Creates a jar whose first secret is issued at `now`.
    pub fn new(now: Instant) -> Result<Self, getrandom::Error> {
        Self::with_lifetime(now, COOKIE_SECRET_LIFETIME)
    }

    /// Creates a jar that replaces its secret every `lifetime`.
    pub fn with_lifetime(now: Instant, lifetime: Duration) -> Result<Self, getrandom::Error> {
        Ok(Self {
            current: random_secret()?,
            previous: None,
            rotated: now,
            lifetime,
        })
    }

    /// Replaces the secret when it has been in use for a full lifetime.
    ///
    /// If the operating system cannot supply randomness the old secret stays
    /// in use: a cookie that lives too long is better than none.
    fn rotate(&mut self, now: Instant) {
        let age = now.saturating_duration_since(self.rotated);

        if age < self.lifetime {
            return;
        }

        match random_secret() {
            Ok(secret) => {
                let retired = std::mem::replace(&mut self.current, secret);

                // After two lifetimes even the retired secret is too old.
                self.previous = (age < self.lifetime.saturating_mul(2)).then_some(retired);
                self.rotated = now;
            }
            Err(error) => log::error!("could not rotate the cookie secret: {error}"),
        }
    }

    /// Returns the cookie a client at `source` must echo.
    pub fn issue(&mut self, source: SocketAddr, now: Instant) -> [u8; COOKIE_LENGTH] {
        self.rotate(now);

        mac(&self.current, source).finalize().into_bytes().into()
    }

    /// Reports whether `cookie` was issued to `source` recently enough.
    ///
    /// The comparison takes the same time whatever the cookie contains.
    pub fn is_valid(
        &mut self,
        source: SocketAddr,
        cookie: &[u8; COOKIE_LENGTH],
        now: Instant,
    ) -> bool {
        self.rotate(now);

        [Some(&self.current), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .any(|secret| mac(secret, source).verify_slice(cookie).is_ok())
    }
}

/// Builds the CookieReply datagram for a client that announced
/// `client_receiver_id` in its ClientHello.
pub fn cookie_reply(client_receiver_id: u32, cookie: [u8; COOKIE_LENGTH]) -> Vec<u8> {
    plain_handshake_datagram(
        MessageType::CookieReply,
        client_receiver_id,
        &CookieReply { cookie }.encode(),
    )
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use super::{COOKIE_SECRET_LIFETIME, CookieJar, cookie_reply};
    use quantunnel_wire::header::{HANDSHAKE_COUNTER, MessageType, decode_datagram};
    use quantunnel_wire::messages::CookieReply;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn cookie_is_valid_only_for_the_address_and_port_it_was_issued_to() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now).unwrap();
        let source = address("203.0.113.7:40000");
        let cookie = jar.issue(source, now);

        assert!(jar.is_valid(source, &cookie, now));
        assert!(!jar.is_valid(address("203.0.113.8:40000"), &cookie, now));
        assert!(!jar.is_valid(address("203.0.113.7:40001"), &cookie, now));
        assert!(!jar.is_valid(address("[2001:db8::7]:40000"), &cookie, now));
    }

    #[test]
    fn altered_cookie_is_rejected() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now).unwrap();
        let source = address("203.0.113.7:40000");
        let cookie = jar.issue(source, now);

        for index in 0..cookie.len() {
            let mut altered = cookie;

            altered[index] ^= 1;
            assert!(!jar.is_valid(source, &altered, now), "byte {index}");
        }
    }

    #[test]
    fn two_servers_issue_different_cookies() {
        let now = Instant::now();
        let source = address("203.0.113.7:40000");
        let mut first = CookieJar::new(now).unwrap();
        let mut second = CookieJar::new(now).unwrap();
        let cookie = first.issue(source, now);

        assert_ne!(cookie, second.issue(source, now));
        assert!(!second.is_valid(source, &cookie, now));
    }

    #[test]
    fn cookie_survives_one_rotation_but_not_two() {
        let start = Instant::now();
        let mut jar = CookieJar::new(start).unwrap();
        let source = address("203.0.113.7:40000");
        let cookie = jar.issue(source, start);
        let almost = COOKIE_SECRET_LIFETIME - Duration::from_millis(1);

        assert_eq!(jar.issue(source, start + almost), cookie);

        // First rotation: new cookies differ, the old one is still accepted.
        let rotated = start + COOKIE_SECRET_LIFETIME;
        let newer = jar.issue(source, rotated);

        assert_ne!(newer, cookie);
        assert!(jar.is_valid(source, &cookie, rotated + almost));
        assert!(jar.is_valid(source, &newer, rotated + almost));

        // Second rotation retires the first secret for good.
        let later = rotated + COOKIE_SECRET_LIFETIME;

        assert!(!jar.is_valid(source, &cookie, later));
        assert!(jar.is_valid(source, &newer, later));
    }

    #[test]
    fn long_idle_jar_does_not_revive_an_old_secret() {
        let start = Instant::now();
        let mut jar = CookieJar::new(start).unwrap();
        let source = address("203.0.113.7:40000");
        let cookie = jar.issue(source, start);

        assert!(!jar.is_valid(source, &cookie, start + COOKIE_SECRET_LIFETIME * 2));
    }

    #[test]
    fn ipv4_mapped_address_is_the_same_host() {
        let now = Instant::now();
        let mut jar = CookieJar::new(now).unwrap();
        let cookie = jar.issue(address("203.0.113.7:40000"), now);

        assert!(jar.is_valid(address("[::ffff:203.0.113.7]:40000"), &cookie, now));
    }

    #[test]
    fn cookie_reply_is_addressed_to_the_client_and_carries_the_cookie() {
        let datagram = cookie_reply(0x1234_5678, [0xab; 32]);
        let (header, payload) = decode_datagram(&datagram).unwrap();

        assert_eq!(header.message_type(), MessageType::CookieReply);
        assert_eq!(header.receiver_id(), 0x1234_5678);
        assert_eq!(header.counter(), HANDSHAKE_COUNTER);
        assert_eq!(CookieReply::decode(payload).unwrap().cookie, [0xab; 32]);
    }
}
