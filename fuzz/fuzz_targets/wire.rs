#![no_main]

use libfuzzer_sys::fuzz_target;
use quantunnel::net::packet;
use quantunnel::wire::{
    header::{Header, MessageType, decode_datagram},
    messages::{ClientAuthBody, ClientHello, CookieReply, ServerAuthBody, ServerHello},
};

fuzz_target!(|bytes: &[u8]| {
    if let Ok((header, payload)) = decode_datagram(bytes) {
        assert_eq!(header.to_datagram(payload), bytes);
    }
    if let Some((&kind, payload)) = bytes.split_first()
        && let Ok(kind) = MessageType::try_from(kind)
        && let Ok(header) = Header::new(kind, 1, 1, payload.len())
    {
        let framed = header.to_datagram(payload);
        assert_eq!(decode_datagram(&framed).unwrap().1, payload);
    }

    let _ = ClientHello::decode(bytes);
    let _ = ServerHello::decode(bytes);
    let _ = ClientAuthBody::decode(bytes);
    let _ = ServerAuthBody::decode(bytes);
    let _ = CookieReply::decode(bytes);
    let _ = packet::addresses(bytes);
});
