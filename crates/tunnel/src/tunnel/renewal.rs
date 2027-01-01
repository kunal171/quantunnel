//! Experimental path planning for a client renewing a live session.
//!
//! Both connected sockets must reach the same pinned server. Use only
//! operator-approved routes. Supplying a second socket reveals that the
//! two source addresses can belong to one device. Keep the plan and socket
//! bindings fixed for a handshake attempt, including all retransmissions.
//! No path discovery, socket creation or migration happens here.

use crate::crypto::packet_crypto::AUTHENTICATION_TAG_LENGTH;
use crate::wire::header::{HEADER_SIZE, MessageType};
use crate::wire::messages::{
    CLIENT_AUTH_SEALED_LENGTH, CLIENT_HELLO_LENGTH, CLIENT_HELLO_WITH_COOKIE_LENGTH,
    SERVER_AUTH_SEALED_LENGTH, SERVER_HELLO_LENGTH,
};

/// Maximum UDP payloads the caller expects a path to carry, excluding UDP/IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// Client to server.
    pub up: usize,
    /// Server to client.
    pub down: usize,
}

/// Which hello exchanges fit the supplied limits. This does not infer load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloFit {
    /// Even the ordinary exchange exceeds a limit.
    Neither,
    /// The first hello fits but a retry carrying a cookie would exceed a limit.
    OrdinaryOnly,
    /// Both forms and their replies fit.
    Both,
}

impl Capacity {
    /// Account for both directions of the hello exchange.
    pub fn hello_fit(self) -> HelloFit {
        if self.up < HEADER_SIZE + CLIENT_HELLO_LENGTH
            || self.down < HEADER_SIZE + SERVER_HELLO_LENGTH
        {
            HelloFit::Neither
        } else if self.up < HEADER_SIZE + CLIENT_HELLO_WITH_COOKIE_LENGTH {
            HelloFit::OrdinaryOnly
        } else {
            HelloFit::Both
        }
    }

    fn fits_auth(self) -> bool {
        self.up >= HEADER_SIZE + CLIENT_AUTH_SEALED_LENGTH
            && self.down >= HEADER_SIZE + SERVER_AUTH_SEALED_LENGTH
    }
}

/// A local socket choice. Both paths use the same remote server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// The existing session's data path.
    Primary,
    /// A second socket authorized for handshake messages only.
    Auxiliary,
}

/// A plan for protocol v2 that covers even a cookie challenge. Failure to
/// find a plan is advisory. It does not imply the ordinary exchange will fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalPlan {
    hello: Path,
    auth: Path,
}

impl RenewalPlan {
    /// Minimize auxiliary exchanges subject to the supplied byte limits.
    /// Confirmation requires an empty protected frame in each direction on
    /// the primary. The caller must separately check the inner packet MTU.
    pub fn choose(primary: Capacity, auxiliary: Option<Capacity>) -> Option<Self> {
        if primary.up.min(primary.down) < HEADER_SIZE + AUTHENTICATION_TAG_LENGTH {
            return None;
        }
        let choose = |fits: fn(Capacity) -> bool| {
            if fits(primary) {
                Some(Path::Primary)
            } else if auxiliary.is_some_and(fits) {
                Some(Path::Auxiliary)
            } else {
                None
            }
        };
        Some(Self {
            hello: choose(|c| c.hello_fit() == HelloFit::Both)?,
            auth: choose(Capacity::fits_auth)?,
        })
    }

    /// Classify a locally generated client datagram by its decoded type.
    /// Never use an inbound packet to direct outgoing traffic. All traffic
    /// frames, including key confirmation, stay on the primary.
    pub fn outbound(self, kind: MessageType) -> Path {
        match kind {
            MessageType::ClientHello => self.hello,
            MessageType::ClientAuth => self.auth,
            _ => Path::Primary,
        }
    }
}
