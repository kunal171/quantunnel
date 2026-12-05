//! The version 2 datagram header.
//!
//! ```text
//!  0      version = 2
//!  1      message type
//!  2..6   receiver ID   (chosen by the recipient; 0 before one is known)
//!  6..14  counter       (0 in handshake messages; starts at 1 for traffic)
//! 14..16  payload length
//! ```
//!
//! Multi-byte integers use network byte order. Every field is controlled by
//! the peer and is validated before use; none of it is trusted until the
//! payload authenticates with the header as associated data.

use std::{error::Error, fmt};

/// Wire-format version implemented by this module.
pub const PROTOCOL_VERSION: u8 = 2;
/// Number of bytes before the payload.
pub const HEADER_SIZE: usize = 16;
/// Largest datagram this protocol sends or accepts.
pub const MAX_DATAGRAM_SIZE: usize = 2048;
/// Payload capacity left after the header.
pub const MAX_PAYLOAD_SIZE: usize = MAX_DATAGRAM_SIZE - HEADER_SIZE;
/// Counter carried by every handshake message.
pub const HANDSHAKE_COUNTER: u64 = 0;
/// Receiver ID used before the recipient has chosen one.
pub const UNASSIGNED_RECEIVER_ID: u32 = 0;

/// Says how the receiver should interpret a datagram's payload.
///
/// Values 2 (v1 Acknowledgment) and the v1 meaning of 6 are retired.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// One inner IP packet, protected by a traffic key.
    Data = 1,
    /// The client's receiver ID and ephemeral public keys.
    ClientHello = 3,
    /// The server's receiver ID, ephemeral key, and ephemeral ciphertext.
    ServerHello = 4,
    /// The client's identity ID and a ciphertext for the server's static key.
    ClientAuth = 5,
    /// A ciphertext for the client's static key; proves the server's identity.
    ServerAuth = 6,
    /// Asks an established peer for proof of life.
    Keepalive = 7,
    /// Answers a keepalive.
    KeepaliveResponse = 8,
    /// Asks a client to repeat its hello with a proof of address ownership.
    CookieReply = 9,
}

impl MessageType {
    /// Returns the stable byte written into the header.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Reports whether this type is protected by a traffic key.
    pub const fn is_traffic(self) -> bool {
        matches!(self, Self::Data | Self::Keepalive | Self::KeepaliveResponse)
    }
}

impl TryFrom<u8> for MessageType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Data),
            3 => Ok(Self::ClientHello),
            4 => Ok(Self::ServerHello),
            5 => Ok(Self::ClientAuth),
            6 => Ok(Self::ServerAuth),
            7 => Ok(Self::Keepalive),
            8 => Ok(Self::KeepaliveResponse),
            9 => Ok(Self::CookieReply),
            value => Err(WireError::UnknownMessageType(value)),
        }
    }
}

/// Describes why peer-controlled bytes are not a version 2 datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// The datagram cannot hold a complete header.
    DatagramTooShort {
        /// Bytes received.
        actual: usize,
        /// Header bytes required.
        minimum: usize,
    },
    /// The datagram exceeds the protocol's bounded size.
    DatagramTooLarge {
        /// Bytes received.
        actual: usize,
        /// Largest datagram accepted.
        maximum: usize,
    },
    /// The version byte is not 2.
    UnsupportedVersion {
        /// Version byte supplied by the peer.
        received: u8,
    },
    /// The message-type byte is not assigned in version 2.
    UnknownMessageType(u8),
    /// A payload cannot fit in one datagram.
    PayloadTooLarge {
        /// Payload bytes supplied.
        actual: usize,
        /// Largest payload accepted.
        maximum: usize,
    },
    /// The header length field disagrees with the datagram boundary.
    PayloadLengthMismatch {
        /// Payload bytes claimed by the header.
        declared: usize,
        /// Payload bytes present after the header.
        actual: usize,
    },
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatagramTooShort { actual, minimum } => write!(
                formatter,
                "datagram contains {actual} bytes, but at least {minimum} are required"
            ),
            Self::DatagramTooLarge { actual, maximum } => write!(
                formatter,
                "datagram contains {actual} bytes, but the maximum is {maximum}"
            ),
            Self::UnsupportedVersion { received } => write!(
                formatter,
                "unsupported protocol version {received}; supported version is {PROTOCOL_VERSION}"
            ),
            Self::UnknownMessageType(value) => write!(formatter, "unknown message type: {value}"),
            Self::PayloadTooLarge { actual, maximum } => write!(
                formatter,
                "payload contains {actual} bytes, but the maximum is {maximum}"
            ),
            Self::PayloadLengthMismatch { declared, actual } => write!(
                formatter,
                "header declares {declared} payload bytes, but {actual} were received"
            ),
        }
    }
}

impl Error for WireError {}

/// A validated version 2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    message_type: MessageType,
    receiver_id: u32,
    counter: u64,
    payload_length: u16,
}

impl Header {
    /// Builds a header for a payload of `payload_length` bytes.
    pub fn new(
        message_type: MessageType,
        receiver_id: u32,
        counter: u64,
        payload_length: usize,
    ) -> Result<Self, WireError> {
        if payload_length > MAX_PAYLOAD_SIZE {
            return Err(WireError::PayloadTooLarge {
                actual: payload_length,
                maximum: MAX_PAYLOAD_SIZE,
            });
        }

        Ok(Self {
            message_type,
            receiver_id,
            counter,
            payload_length: u16::try_from(payload_length)
                .expect("a payload within the datagram limit fits in u16"),
        })
    }

    /// Returns how the payload should be interpreted.
    pub const fn message_type(&self) -> MessageType {
        self.message_type
    }

    /// Returns the ID the recipient chose for this exchange.
    pub const fn receiver_id(&self) -> u32 {
        self.receiver_id
    }

    /// Returns the packet counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns the number of payload bytes that follow the header.
    pub const fn payload_length(&self) -> usize {
        self.payload_length as usize
    }

    /// Serializes the header.
    ///
    /// These exact bytes are the associated data of every protected payload,
    /// so changing any visible field makes authentication fail.
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0_u8; HEADER_SIZE];

        bytes[0] = PROTOCOL_VERSION;
        bytes[1] = self.message_type.as_u8();
        bytes[2..6].copy_from_slice(&self.receiver_id.to_be_bytes());
        bytes[6..14].copy_from_slice(&self.counter.to_be_bytes());
        bytes[14..16].copy_from_slice(&self.payload_length.to_be_bytes());

        bytes
    }

    /// Joins this header and its payload into one datagram.
    ///
    /// # Panics
    ///
    /// Panics if `payload` is not exactly the length this header declares.
    /// That is a programming error in the caller, never peer input.
    pub fn to_datagram(&self, payload: &[u8]) -> Vec<u8> {
        assert_eq!(
            payload.len(),
            self.payload_length(),
            "payload length must match the header that describes it"
        );

        let mut datagram = Vec::with_capacity(HEADER_SIZE + payload.len());

        datagram.extend_from_slice(&self.encode());
        datagram.extend_from_slice(payload);

        datagram
    }
}

/// Splits one received datagram into its validated header and its payload.
pub fn decode_datagram(bytes: &[u8]) -> Result<(Header, &[u8]), WireError> {
    if bytes.len() < HEADER_SIZE {
        return Err(WireError::DatagramTooShort {
            actual: bytes.len(),
            minimum: HEADER_SIZE,
        });
    }

    if bytes.len() > MAX_DATAGRAM_SIZE {
        return Err(WireError::DatagramTooLarge {
            actual: bytes.len(),
            maximum: MAX_DATAGRAM_SIZE,
        });
    }

    if bytes[0] != PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion { received: bytes[0] });
    }

    let message_type = MessageType::try_from(bytes[1])?;

    let receiver_id = u32::from_be_bytes(
        bytes[2..6]
            .try_into()
            .expect("header contains four receiver ID bytes"),
    );
    let counter = u64::from_be_bytes(
        bytes[6..14]
            .try_into()
            .expect("header contains eight counter bytes"),
    );
    let declared = usize::from(u16::from_be_bytes(
        bytes[14..16]
            .try_into()
            .expect("header contains two payload-length bytes"),
    ));

    let payload = &bytes[HEADER_SIZE..];

    // The datagram size limit already bounds the payload, so a mismatch is
    // the only remaining way for the length field to be wrong.
    if declared != payload.len() {
        return Err(WireError::PayloadLengthMismatch {
            declared,
            actual: payload.len(),
        });
    }

    let header = Header::new(message_type, receiver_id, counter, declared)?;

    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::{
        HEADER_SIZE, Header, MAX_DATAGRAM_SIZE, MAX_PAYLOAD_SIZE, MessageType, PROTOCOL_VERSION,
        WireError, decode_datagram,
    };

    const ALL_TYPES: [MessageType; 8] = [
        MessageType::Data,
        MessageType::ClientHello,
        MessageType::ServerHello,
        MessageType::ClientAuth,
        MessageType::ServerAuth,
        MessageType::Keepalive,
        MessageType::KeepaliveResponse,
        MessageType::CookieReply,
    ];

    #[test]
    fn constants_are_consistent() {
        assert_eq!(PROTOCOL_VERSION, 2);
        assert_eq!(HEADER_SIZE, 16);
        assert_eq!(MAX_PAYLOAD_SIZE, 2032);
    }

    #[test]
    fn message_types_have_stable_wire_values() {
        let values: Vec<u8> = ALL_TYPES.iter().map(|kind| kind.as_u8()).collect();

        assert_eq!(values, [1, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn every_message_type_round_trips() {
        for kind in ALL_TYPES {
            assert_eq!(MessageType::try_from(kind.as_u8()), Ok(kind));
        }
    }

    #[test]
    fn rejects_retired_and_unassigned_message_types() {
        for value in [0, 2, 10, 255] {
            assert_eq!(
                MessageType::try_from(value),
                Err(WireError::UnknownMessageType(value))
            );
        }
    }

    #[test]
    fn only_data_and_keepalives_are_traffic() {
        let traffic: Vec<MessageType> = ALL_TYPES
            .into_iter()
            .filter(|kind| kind.is_traffic())
            .collect();

        assert_eq!(
            traffic,
            [
                MessageType::Data,
                MessageType::Keepalive,
                MessageType::KeepaliveResponse
            ]
        );
    }

    #[test]
    fn encodes_fields_in_network_byte_order() {
        let header = Header::new(MessageType::Data, 0x0102_0304, 0x0506_0708_090a_0b0c, 2).unwrap();

        assert_eq!(
            header.to_datagram(&[0xde, 0xad]),
            [
                0x02, 0x01, // version and type
                0x01, 0x02, 0x03, 0x04, // receiver ID
                0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // counter
                0x00, 0x02, // payload length
                0xde, 0xad, // payload
            ]
        );
    }

    #[test]
    fn datagram_round_trips() {
        let header = Header::new(MessageType::Keepalive, 7, 42, 3).unwrap();
        let datagram = header.to_datagram(&[1, 2, 3]);

        let (decoded, payload) = decode_datagram(&datagram).unwrap();

        assert_eq!(decoded, header);
        assert_eq!(payload, [1, 2, 3]);
    }

    #[test]
    fn accepts_the_largest_datagram() {
        let header = Header::new(MessageType::Data, 1, 1, MAX_PAYLOAD_SIZE).unwrap();
        let datagram = header.to_datagram(&vec![0xaa; MAX_PAYLOAD_SIZE]);

        assert_eq!(datagram.len(), MAX_DATAGRAM_SIZE);
        assert!(decode_datagram(&datagram).is_ok());
    }

    #[test]
    fn header_rejects_an_oversized_payload() {
        assert_eq!(
            Header::new(MessageType::Data, 1, 1, MAX_PAYLOAD_SIZE + 1),
            Err(WireError::PayloadTooLarge {
                actual: MAX_PAYLOAD_SIZE + 1,
                maximum: MAX_PAYLOAD_SIZE,
            })
        );
    }

    #[test]
    #[should_panic(expected = "payload length must match")]
    fn to_datagram_refuses_a_payload_of_the_wrong_length() {
        let header = Header::new(MessageType::Data, 1, 1, 2).unwrap();

        let _ = header.to_datagram(&[1, 2, 3]);
    }

    #[test]
    fn rejects_a_datagram_shorter_than_the_header() {
        assert_eq!(
            decode_datagram(&[PROTOCOL_VERSION; HEADER_SIZE - 1]),
            Err(WireError::DatagramTooShort {
                actual: HEADER_SIZE - 1,
                minimum: HEADER_SIZE,
            })
        );
    }

    #[test]
    fn rejects_a_datagram_larger_than_the_maximum() {
        assert_eq!(
            decode_datagram(&vec![0_u8; MAX_DATAGRAM_SIZE + 1]),
            Err(WireError::DatagramTooLarge {
                actual: MAX_DATAGRAM_SIZE + 1,
                maximum: MAX_DATAGRAM_SIZE,
            })
        );
    }

    #[test]
    fn rejects_version_one_datagrams() {
        let mut datagram = Header::new(MessageType::Data, 1, 1, 0)
            .unwrap()
            .to_datagram(&[]);
        datagram[0] = 1;

        assert_eq!(
            decode_datagram(&datagram),
            Err(WireError::UnsupportedVersion { received: 1 })
        );
    }

    #[test]
    fn rejects_an_unknown_message_type() {
        let mut datagram = Header::new(MessageType::Data, 1, 1, 0)
            .unwrap()
            .to_datagram(&[]);
        datagram[1] = 2;

        assert_eq!(
            decode_datagram(&datagram),
            Err(WireError::UnknownMessageType(2))
        );
    }

    #[test]
    fn rejects_a_length_field_that_disagrees_with_the_datagram() {
        let mut datagram = Header::new(MessageType::Data, 1, 1, 2)
            .unwrap()
            .to_datagram(&[1, 2]);
        datagram[14..16].copy_from_slice(&3_u16.to_be_bytes());

        assert_eq!(
            decode_datagram(&datagram),
            Err(WireError::PayloadLengthMismatch {
                declared: 3,
                actual: 2,
            })
        );

        datagram.push(0);
        datagram.push(0);

        assert_eq!(
            decode_datagram(&datagram),
            Err(WireError::PayloadLengthMismatch {
                declared: 3,
                actual: 4,
            })
        );
    }
}
