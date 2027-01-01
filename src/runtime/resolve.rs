//! Turns a `ServerAddress` into the address to send to.
//!
//! A name is looked up once, when the tunnel starts and before it changes
//! anything on the system. From then on the tunnel talks to that address:
//! with a full tunnel the system's resolver is reached through the tunnel,
//! and with a kill switch nothing else leaves the machine, so a tunnel that
//! is down has no way to ask again. A server whose address has changed is
//! found by the next start.
//!
//! There is one case where even a start cannot ask: a tunnel that failed
//! with its kill switch on is started again with the switch still holding
//! everything back, on purpose. For that the last address each name stood
//! for is remembered for the life of the process, and used when the lookup
//! fails.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::net::server_address::ServerAddress;

/// How long a lookup may take. The system's resolver has timeouts of its
/// own, which can run to half a minute.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REMEMBERED: usize = 1024;
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

/// A name, its port, and whether it was looked up as IPv4.
type Lookup = (String, u16, bool);

/// The address each name last stood for.
static LAST_KNOWN: Mutex<Option<HashMap<Lookup, SocketAddr>>> = Mutex::new(None);

fn remember(key: Lookup, address: SocketAddr) {
    let mut remembered = LAST_KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let map = remembered.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_REMEMBERED
        && !map.contains_key(&key)
        && let Some(evicted) = map.keys().next().cloned()
    {
        map.remove(&evicted);
    }
    map.insert(key, address);
}

fn recall(key: &Lookup) -> Option<SocketAddr> {
    LAST_KNOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()?
        .get(key)
        .copied()
}

/// Picks the address to use from what a lookup returned: the first of the
/// wanted IP version, in the order the system gave them.
pub fn choose(addresses: impl IntoIterator<Item = SocketAddr>, ipv4: bool) -> Option<SocketAddr> {
    addresses
        .into_iter()
        .find(|address| address.is_ipv4() == ipv4)
}

/// The address `endpoint` stands for, as IPv4 or as IPv6: a tunnel's
/// socket is one or the other, and can only send to its own kind.
///
/// An address is returned as it is. A name is looked up with the system's
/// resolver; if that fails and the name was found earlier in this process,
/// the address from then is used and a warning is logged.
pub async fn resolve(endpoint: &ServerAddress, ipv4: bool) -> io::Result<SocketAddr> {
    let (host, port) = match endpoint {
        ServerAddress::Address(address) if address.is_ipv4() == ipv4 => return Ok(*address),
        ServerAddress::Address(address) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{address} is not an {} endpoint",
                    if ipv4 { "IPv4" } else { "IPv6" }
                ),
            ));
        }
        ServerAddress::Name { host, port } => (host.as_str(), *port),
    };
    let version = if ipv4 { "IPv4" } else { "IPv6" };
    let key = (host.to_owned(), port, ipv4);
    // A timed-out system resolver call cannot be cancelled. Hold its slot
    // in the blocking worker until the call actually returns.
    let lookup = async {
        let slot = LOOKUPS.acquire().await.map_err(io::Error::other)?;
        let name = host.to_owned();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            (name.as_str(), port).to_socket_addrs()
        })
        .await
        .map_err(io::Error::other)?
    };
    let looked_up = tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no answer within {} seconds", LOOKUP_TIMEOUT.as_secs()),
            )
        })
        .and_then(|found| found)
        .and_then(|addresses| {
            choose(addresses, ipv4).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("it has no {version} address"),
                )
            })
        });

    match looked_up {
        Ok(address) => {
            log::info!("{host} is at {}", address.ip());
            remember(key, address);

            Ok(address)
        }
        Err(error) => match recall(&key) {
            Some(address) => {
                log::warn!(
                    "could not look up {host} ({error}); using {}, where it was last found",
                    address.ip()
                );

                Ok(address)
            }
            None => Err(io::Error::new(
                error.kind(),
                format!("could not find the server {host}: {error}"),
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{choose, recall, remember, resolve};
    use crate::net::server_address::ServerAddress;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_first_address_of_the_wanted_version_is_chosen() {
        let found = [
            address("[2001:db8::1]:51820"),
            address("203.0.113.10:51820"),
            address("203.0.113.11:51820"),
        ];

        assert_eq!(choose(found, true), Some(address("203.0.113.10:51820")));
        assert_eq!(choose(found, false), Some(address("[2001:db8::1]:51820")));
        assert_eq!(choose([found[0]], true), None);
        assert_eq!(choose([], true), None);
    }

    #[tokio::test]
    async fn an_address_needs_no_lookup() {
        let endpoint = ServerAddress::Address(address("203.0.113.10:51820"));

        assert_eq!(
            resolve(&endpoint, true).await.unwrap(),
            address("203.0.113.10:51820")
        );
    }

    #[tokio::test]
    async fn a_literal_of_the_wrong_family_is_rejected() {
        let endpoint = ServerAddress::Address(address("[2001:db8::1]:51820"));
        let error = resolve(&endpoint, true).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn a_name_the_system_knows_is_looked_up() {
        // Every system answers for this name itself, with no network.
        let endpoint = ServerAddress::name("localhost", 51820).unwrap();

        assert_eq!(
            resolve(&endpoint, true).await.unwrap(),
            address("127.0.0.1:51820")
        );
    }

    #[tokio::test]
    async fn a_name_that_cannot_be_found_says_so() {
        // The "invalid" domain is reserved: no resolver may answer for it.
        let endpoint = ServerAddress::name("nowhere.invalid", 51820).unwrap();
        let error = resolve(&endpoint, true).await.unwrap_err();

        assert!(
            error
                .to_string()
                .starts_with("could not find the server nowhere.invalid: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_name_that_was_found_before_keeps_its_address_when_the_lookup_fails() {
        let endpoint = ServerAddress::name("remembered.invalid", 51820).unwrap();
        let key = ("remembered.invalid".to_owned(), 51820, true);

        assert_eq!(recall(&key), None);
        remember(key, address("203.0.113.10:51820"));

        assert_eq!(
            resolve(&endpoint, true).await.unwrap(),
            address("203.0.113.10:51820")
        );
        // The other IP version was never found, and is not made up.
        assert!(resolve(&endpoint, false).await.is_err());
    }
}
