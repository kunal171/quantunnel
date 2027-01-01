//! The pair of directional traffic keys a handshake produces.
//!
//! The keys themselves are derived by the key schedule in `crypto::schedule`.
//! This module only holds them and answers which one a given role sends or
//! receives with, so the two directions can never be confused.

use zeroize::{Zeroize, ZeroizeOnDrop};

/// ChaCha20-Poly1305 accepts a 256-bit (32-byte) key.
pub const SESSION_KEY_LENGTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Selects which directional key a local endpoint sends and receives with.
pub enum SessionRole {
    /// Initiates ClientHello and sends with the client-to-server key.
    Client,
    /// Responds to ClientHello and sends with the server-to-client key.
    Server,
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
/// The two independent traffic keys belonging to one session.
///
/// `Debug` is intentionally not derived, which reduces accidental key logging.
/// The key bytes are overwritten when the value is explicitly zeroized or dropped.
pub struct SessionKeys {
    client_to_server: [u8; SESSION_KEY_LENGTH],
    server_to_client: [u8; SESSION_KEY_LENGTH],
}

impl SessionKeys {
    /// Wraps two keys that a key schedule has already derived and separated.
    pub(crate) const fn from_directional_keys(
        client_to_server: [u8; SESSION_KEY_LENGTH],
        server_to_client: [u8; SESSION_KEY_LENGTH],
    ) -> Self {
        Self {
            client_to_server,
            server_to_client,
        }
    }

    /// Returns the key used for packets travelling from client to server.
    pub fn client_to_server(&self) -> &[u8; SESSION_KEY_LENGTH] {
        &self.client_to_server
    }

    /// Returns the key used for packets travelling from server to client.
    pub fn server_to_client(&self) -> &[u8; SESSION_KEY_LENGTH] {
        &self.server_to_client
    }

    /// Chooses the key this local role must use to send a packet.
    pub fn send_key(&self, role: SessionRole) -> &[u8; SESSION_KEY_LENGTH] {
        match role {
            SessionRole::Client => &self.client_to_server,
            SessionRole::Server => &self.server_to_client,
        }
    }

    /// Chooses the key this local role must use to receive a packet.
    pub fn receive_key(&self, role: SessionRole) -> &[u8; SESSION_KEY_LENGTH] {
        match role {
            SessionRole::Client => &self.server_to_client,
            SessionRole::Server => &self.client_to_server,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SESSION_KEY_LENGTH, SessionKeys, SessionRole};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    fn keys() -> SessionKeys {
        SessionKeys::from_directional_keys([1_u8; SESSION_KEY_LENGTH], [2_u8; SESSION_KEY_LENGTH])
    }

    #[test]
    fn keeps_the_two_directions_apart() {
        let keys = keys();

        assert_eq!(keys.client_to_server(), &[1_u8; SESSION_KEY_LENGTH]);
        assert_eq!(keys.server_to_client(), &[2_u8; SESSION_KEY_LENGTH]);
    }

    #[test]
    fn client_send_key_matches_server_receive_key() {
        let keys = keys();

        assert_eq!(
            keys.send_key(SessionRole::Client),
            keys.receive_key(SessionRole::Server),
        );
        assert_eq!(keys.send_key(SessionRole::Client), keys.client_to_server());
    }

    #[test]
    fn server_send_key_matches_client_receive_key() {
        let keys = keys();

        assert_eq!(
            keys.send_key(SessionRole::Server),
            keys.receive_key(SessionRole::Client),
        );
        assert_eq!(keys.send_key(SessionRole::Server), keys.server_to_client());
    }

    #[test]
    fn each_role_uses_different_keys_for_sending_and_receiving() {
        let keys = keys();

        assert_ne!(
            keys.send_key(SessionRole::Client),
            keys.receive_key(SessionRole::Client),
        );
        assert_ne!(
            keys.send_key(SessionRole::Server),
            keys.receive_key(SessionRole::Server),
        );
    }

    #[test]
    fn zeroize_erases_both_directional_keys() {
        let mut keys = keys();

        keys.zeroize();

        assert_eq!(keys.client_to_server(), &[0_u8; SESSION_KEY_LENGTH]);
        assert_eq!(keys.server_to_client(), &[0_u8; SESSION_KEY_LENGTH]);
    }

    #[test]
    fn session_keys_are_zeroized_on_drop() {
        fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        requires_zeroize_on_drop::<SessionKeys>();
    }
}
