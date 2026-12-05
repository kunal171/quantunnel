//! Fixed-size handshake payloads for protocol v2.
//!
//! Every field has a fixed length, so there are no length prefixes and a
//! payload of any other size is rejected before a single field is read.
//!
//! | Message | Fields | Bytes |
//! |---|---|---:|
//! | ClientHello | sender ID · X25519 key · ML-KEM key · optional cookie | 1220 or 1252 |
//! | ServerHello | sender ID · X25519 key · ML-KEM ciphertext | 1124 |
//! | ClientAuth body | identity ID · ML-KEM ciphertext | 1120 (1136 sealed) |
//! | ServerAuth body | ML-KEM ciphertext | 1088 (1104 sealed) |
//! | CookieReply | cookie | 32 |
//!
//! The two auth bodies travel encrypted; the codecs here handle the
//! plaintext. Sealing and opening belong to the handshake state machines.

use std::{error::Error, fmt};

use crate::crypto::kem::{
    MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH, X25519_KEY_LENGTH,
};
use crate::crypto::kem_identity::{IDENTITY_ID_LENGTH, IdentityId};
use crate::crypto::packet_crypto::AUTHENTICATION_TAG_LENGTH;

/// Length of a receiver ID inside a hello payload.
const SENDER_ID_LENGTH: usize = 4;
/// Length of the address-ownership proof a loaded server may demand.
pub const COOKIE_LENGTH: usize = 32;

/// ClientHello payload length without a cookie.
pub const CLIENT_HELLO_LENGTH: usize =
    SENDER_ID_LENGTH + X25519_KEY_LENGTH + MLKEM_ENCAPSULATION_KEY_LENGTH;
/// ClientHello payload length with a cookie.
pub const CLIENT_HELLO_WITH_COOKIE_LENGTH: usize = CLIENT_HELLO_LENGTH + COOKIE_LENGTH;
/// ServerHello payload length.
pub const SERVER_HELLO_LENGTH: usize =
    SENDER_ID_LENGTH + X25519_KEY_LENGTH + MLKEM_CIPHERTEXT_LENGTH;
/// ClientAuth plaintext length.
pub const CLIENT_AUTH_BODY_LENGTH: usize = IDENTITY_ID_LENGTH + MLKEM_CIPHERTEXT_LENGTH;
/// ClientAuth payload length on the wire.
pub const CLIENT_AUTH_SEALED_LENGTH: usize = CLIENT_AUTH_BODY_LENGTH + AUTHENTICATION_TAG_LENGTH;
/// ServerAuth plaintext length.
pub const SERVER_AUTH_BODY_LENGTH: usize = MLKEM_CIPHERTEXT_LENGTH;
/// ServerAuth payload length on the wire.
pub const SERVER_AUTH_SEALED_LENGTH: usize = SERVER_AUTH_BODY_LENGTH + AUTHENTICATION_TAG_LENGTH;
/// CookieReply payload length.
pub const COOKIE_REPLY_LENGTH: usize = COOKIE_LENGTH;

/// A handshake payload whose length does not match its message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength {
    /// Name of the message being decoded.
    pub message: &'static str,
    /// Bytes supplied by the peer.
    pub actual: usize,
}

impl fmt::Display for InvalidLength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} payload has an invalid length of {} bytes",
            self.message, self.actual
        )
    }
}

impl Error for InvalidLength {}

/// Copies a fixed-size field out of a payload whose length was already checked.
fn field<const LENGTH: usize>(bytes: &[u8], offset: usize) -> [u8; LENGTH] {
    bytes[offset..offset + LENGTH]
        .try_into()
        .expect("payload length was validated before reading fields")
}

/// The client's first message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// Receiver ID the server must put in every reply.
    pub sender_id: u32,
    /// The client's ephemeral X25519 public key.
    pub ephemeral_x25519: [u8; X25519_KEY_LENGTH],
    /// The client's ephemeral ML-KEM-768 encapsulation key, not yet validated.
    pub ephemeral_mlkem: [u8; MLKEM_ENCAPSULATION_KEY_LENGTH],
    /// Proof of address ownership, present only after a CookieReply.
    pub cookie: Option<[u8; COOKIE_LENGTH]>,
}

impl ClientHello {
    /// Encodes the payload, appending the cookie when one is present.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CLIENT_HELLO_WITH_COOKIE_LENGTH);

        bytes.extend_from_slice(&self.sender_id.to_be_bytes());
        bytes.extend_from_slice(&self.ephemeral_x25519);
        bytes.extend_from_slice(&self.ephemeral_mlkem);

        if let Some(cookie) = &self.cookie {
            bytes.extend_from_slice(cookie);
        }

        bytes
    }

    /// Decodes a payload of exactly one of the two permitted lengths.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidLength> {
        let cookie = match bytes.len() {
            CLIENT_HELLO_LENGTH => None,
            CLIENT_HELLO_WITH_COOKIE_LENGTH => Some(field(bytes, CLIENT_HELLO_LENGTH)),
            actual => {
                return Err(InvalidLength {
                    message: "ClientHello",
                    actual,
                });
            }
        };

        Ok(Self {
            sender_id: u32::from_be_bytes(field(bytes, 0)),
            ephemeral_x25519: field(bytes, SENDER_ID_LENGTH),
            ephemeral_mlkem: field(bytes, SENDER_ID_LENGTH + X25519_KEY_LENGTH),
            cookie,
        })
    }
}

/// The server's reply to a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// Receiver ID the client must put in every later message.
    pub sender_id: u32,
    /// The server's ephemeral X25519 public key.
    pub ephemeral_x25519: [u8; X25519_KEY_LENGTH],
    /// Ciphertext for the client's ephemeral ML-KEM key.
    pub ephemeral_ciphertext: [u8; MLKEM_CIPHERTEXT_LENGTH],
}

impl ServerHello {
    /// Encodes the fixed-size payload.
    pub fn encode(&self) -> [u8; SERVER_HELLO_LENGTH] {
        let mut bytes = [0_u8; SERVER_HELLO_LENGTH];
        let key_offset = SENDER_ID_LENGTH;
        let ciphertext_offset = key_offset + X25519_KEY_LENGTH;

        bytes[..key_offset].copy_from_slice(&self.sender_id.to_be_bytes());
        bytes[key_offset..ciphertext_offset].copy_from_slice(&self.ephemeral_x25519);
        bytes[ciphertext_offset..].copy_from_slice(&self.ephemeral_ciphertext);

        bytes
    }

    /// Decodes an exact-size payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidLength> {
        if bytes.len() != SERVER_HELLO_LENGTH {
            return Err(InvalidLength {
                message: "ServerHello",
                actual: bytes.len(),
            });
        }

        Ok(Self {
            sender_id: u32::from_be_bytes(field(bytes, 0)),
            ephemeral_x25519: field(bytes, SENDER_ID_LENGTH),
            ephemeral_ciphertext: field(bytes, SENDER_ID_LENGTH + X25519_KEY_LENGTH),
        })
    }
}

/// The plaintext inside ClientAuth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthBody {
    /// Which configured peer the client claims to be.
    pub client_identity: IdentityId,
    /// Ciphertext for the server's static ML-KEM key.
    pub server_static_ciphertext: [u8; MLKEM_CIPHERTEXT_LENGTH],
}

impl ClientAuthBody {
    /// Encodes the fixed-size plaintext.
    pub fn encode(&self) -> [u8; CLIENT_AUTH_BODY_LENGTH] {
        let mut bytes = [0_u8; CLIENT_AUTH_BODY_LENGTH];

        bytes[..IDENTITY_ID_LENGTH].copy_from_slice(self.client_identity.as_bytes());
        bytes[IDENTITY_ID_LENGTH..].copy_from_slice(&self.server_static_ciphertext);

        bytes
    }

    /// Decodes an exact-size plaintext.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidLength> {
        if bytes.len() != CLIENT_AUTH_BODY_LENGTH {
            return Err(InvalidLength {
                message: "ClientAuth",
                actual: bytes.len(),
            });
        }

        Ok(Self {
            client_identity: IdentityId::from_bytes(field(bytes, 0)),
            server_static_ciphertext: field(bytes, IDENTITY_ID_LENGTH),
        })
    }
}

/// The plaintext inside ServerAuth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAuthBody {
    /// Ciphertext for the client's static ML-KEM key.
    pub client_static_ciphertext: [u8; MLKEM_CIPHERTEXT_LENGTH],
}

impl ServerAuthBody {
    /// Encodes the fixed-size plaintext.
    pub const fn encode(&self) -> [u8; SERVER_AUTH_BODY_LENGTH] {
        self.client_static_ciphertext
    }

    /// Decodes an exact-size plaintext.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidLength> {
        if bytes.len() != SERVER_AUTH_BODY_LENGTH {
            return Err(InvalidLength {
                message: "ServerAuth",
                actual: bytes.len(),
            });
        }

        Ok(Self {
            client_static_ciphertext: field(bytes, 0),
        })
    }
}

/// A loaded server's request that the client prove it owns its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieReply {
    /// Opaque value the client echoes in its next ClientHello.
    pub cookie: [u8; COOKIE_LENGTH],
}

impl CookieReply {
    /// Encodes the fixed-size payload.
    pub const fn encode(&self) -> [u8; COOKIE_REPLY_LENGTH] {
        self.cookie
    }

    /// Decodes an exact-size payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidLength> {
        if bytes.len() != COOKIE_REPLY_LENGTH {
            return Err(InvalidLength {
                message: "CookieReply",
                actual: bytes.len(),
            });
        }

        Ok(Self {
            cookie: field(bytes, 0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CLIENT_AUTH_BODY_LENGTH, CLIENT_AUTH_SEALED_LENGTH, CLIENT_HELLO_LENGTH,
        CLIENT_HELLO_WITH_COOKIE_LENGTH, COOKIE_REPLY_LENGTH, ClientAuthBody, ClientHello,
        CookieReply, InvalidLength, SERVER_AUTH_BODY_LENGTH, SERVER_AUTH_SEALED_LENGTH,
        SERVER_HELLO_LENGTH, ServerAuthBody, ServerHello,
    };
    use crate::crypto::kem::{MLKEM_CIPHERTEXT_LENGTH, MLKEM_ENCAPSULATION_KEY_LENGTH};
    use crate::crypto::kem_identity::IdentityId;
    use crate::wire::v2::header::HEADER_SIZE;

    /// Fills a buffer with a repeating pattern so misplaced fields are visible.
    fn pattern<const LENGTH: usize>(seed: u8) -> [u8; LENGTH] {
        let mut bytes = [0_u8; LENGTH];

        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }

        bytes
    }

    fn client_hello(cookie: Option<[u8; 32]>) -> ClientHello {
        ClientHello {
            sender_id: 0x0102_0304,
            ephemeral_x25519: pattern(0x10),
            ephemeral_mlkem: pattern::<MLKEM_ENCAPSULATION_KEY_LENGTH>(0x20),
            cookie,
        }
    }

    #[test]
    fn lengths_match_the_design() {
        assert_eq!(CLIENT_HELLO_LENGTH, 1220);
        assert_eq!(CLIENT_HELLO_WITH_COOKIE_LENGTH, 1252);
        assert_eq!(SERVER_HELLO_LENGTH, 1124);
        assert_eq!(CLIENT_AUTH_BODY_LENGTH, 1120);
        assert_eq!(CLIENT_AUTH_SEALED_LENGTH, 1136);
        assert_eq!(SERVER_AUTH_BODY_LENGTH, 1088);
        assert_eq!(SERVER_AUTH_SEALED_LENGTH, 1104);
        assert_eq!(COOKIE_REPLY_LENGTH, 32);
    }

    #[test]
    fn every_handshake_datagram_fits_in_1400_bytes() {
        for payload in [
            CLIENT_HELLO_WITH_COOKIE_LENGTH,
            SERVER_HELLO_LENGTH,
            CLIENT_AUTH_SEALED_LENGTH,
            SERVER_AUTH_SEALED_LENGTH,
            COOKIE_REPLY_LENGTH,
        ] {
            assert!(HEADER_SIZE + payload <= 1400);
        }
    }

    #[test]
    fn client_hello_round_trips_without_a_cookie() {
        let hello = client_hello(None);
        let bytes = hello.encode();

        assert_eq!(bytes.len(), CLIENT_HELLO_LENGTH);
        assert_eq!(ClientHello::decode(&bytes), Ok(hello));
    }

    #[test]
    fn client_hello_round_trips_with_a_cookie() {
        let hello = client_hello(Some(pattern(0x30)));
        let bytes = hello.encode();

        assert_eq!(bytes.len(), CLIENT_HELLO_WITH_COOKIE_LENGTH);
        assert_eq!(ClientHello::decode(&bytes), Ok(hello));
    }

    #[test]
    fn client_hello_places_fields_in_order() {
        let bytes = client_hello(None).encode();

        assert_eq!(bytes[..4], [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(bytes[4], 0x10);
        assert_eq!(bytes[36], 0x20);
    }

    #[test]
    fn client_hello_rejects_other_lengths() {
        for length in [
            0,
            CLIENT_HELLO_LENGTH - 1,
            CLIENT_HELLO_LENGTH + 1,
            CLIENT_HELLO_WITH_COOKIE_LENGTH + 1,
        ] {
            assert_eq!(
                ClientHello::decode(&vec![0_u8; length]),
                Err(InvalidLength {
                    message: "ClientHello",
                    actual: length,
                })
            );
        }
    }

    #[test]
    fn server_hello_round_trips() {
        let hello = ServerHello {
            sender_id: 0x0a0b_0c0d,
            ephemeral_x25519: pattern(0x40),
            ephemeral_ciphertext: pattern::<MLKEM_CIPHERTEXT_LENGTH>(0x50),
        };
        let bytes = hello.encode();

        assert_eq!(bytes[..4], [0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(bytes[4], 0x40);
        assert_eq!(bytes[36], 0x50);
        assert_eq!(ServerHello::decode(&bytes), Ok(hello));
    }

    #[test]
    fn server_hello_rejects_other_lengths() {
        for length in [SERVER_HELLO_LENGTH - 1, SERVER_HELLO_LENGTH + 1] {
            assert!(ServerHello::decode(&vec![0_u8; length]).is_err());
        }
    }

    #[test]
    fn client_auth_body_round_trips() {
        let body = ClientAuthBody {
            client_identity: IdentityId::from_bytes(pattern(0x60)),
            server_static_ciphertext: pattern::<MLKEM_CIPHERTEXT_LENGTH>(0x70),
        };
        let bytes = body.encode();

        assert_eq!(bytes[0], 0x60);
        assert_eq!(bytes[32], 0x70);
        assert_eq!(ClientAuthBody::decode(&bytes), Ok(body));
    }

    #[test]
    fn client_auth_body_rejects_other_lengths() {
        for length in [CLIENT_AUTH_BODY_LENGTH - 1, CLIENT_AUTH_SEALED_LENGTH] {
            assert!(ClientAuthBody::decode(&vec![0_u8; length]).is_err());
        }
    }

    #[test]
    fn server_auth_body_round_trips() {
        let body = ServerAuthBody {
            client_static_ciphertext: pattern::<MLKEM_CIPHERTEXT_LENGTH>(0x80),
        };

        assert_eq!(ServerAuthBody::decode(&body.encode()), Ok(body));
    }

    #[test]
    fn server_auth_body_rejects_other_lengths() {
        for length in [SERVER_AUTH_BODY_LENGTH - 1, SERVER_AUTH_SEALED_LENGTH] {
            assert!(ServerAuthBody::decode(&vec![0_u8; length]).is_err());
        }
    }

    #[test]
    fn cookie_reply_round_trips_and_rejects_other_lengths() {
        let reply = CookieReply {
            cookie: pattern(0x90),
        };

        assert_eq!(CookieReply::decode(&reply.encode()), Ok(reply));
        assert!(CookieReply::decode(&[0_u8; 31]).is_err());
        assert!(CookieReply::decode(&[0_u8; 33]).is_err());
    }
}
