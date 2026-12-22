//! Transport layer generic messages ([RFC 4253] sections 10 and 11).
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-10

use crate::msg;
use crate::wire::{read_text, ssh_message, wire_code};

wire_code! {
    /// Reason code of `SSH_MSG_DISCONNECT` ([RFC 4250] section 4.2.2).
    ///
    /// [RFC 4250]: https://www.rfc-editor.org/rfc/rfc4250#section-4.2.2
    pub struct DisconnectReason {
        HOST_NOT_ALLOWED_TO_CONNECT = 1,
        PROTOCOL_ERROR = 2,
        KEY_EXCHANGE_FAILED = 3,
        RESERVED = 4,
        MAC_ERROR = 5,
        COMPRESSION_ERROR = 6,
        SERVICE_NOT_AVAILABLE = 7,
        PROTOCOL_VERSION_NOT_SUPPORTED = 8,
        HOST_KEY_NOT_VERIFIABLE = 9,
        CONNECTION_LOST = 10,
        BY_APPLICATION = 11,
        TOO_MANY_CONNECTIONS = 12,
        AUTH_CANCELLED_BY_USER = 13,
        NO_MORE_AUTH_METHODS_AVAILABLE = 14,
        ILLEGAL_USER_NAME = 15,
    }
}

ssh_message! {
    /// `SSH_MSG_DISCONNECT`: terminates the connection.
    pub struct Disconnect = msg::DISCONNECT;
    {
        pub reason_code: DisconnectReason,
        pub description: String => read_text,
        pub language_tag: String,
    }
}

ssh_message! {
    /// `SSH_MSG_IGNORE`: ignored by the receiver, usable against traffic analysis.
    pub struct Ignore = msg::IGNORE;
    {
        pub data: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_UNIMPLEMENTED`: reply to a message whose number the peer does not know.
    pub struct Unimplemented = msg::UNIMPLEMENTED;
    {
        /// Sequence number of the rejected packet.
        pub sequence_number: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_DEBUG`.
    pub struct DebugMessage = msg::DEBUG;
    {
        pub always_display: bool,
        pub message: String => read_text,
        pub language_tag: String,
    }
}

ssh_message! {
    /// `SSH_MSG_SERVICE_REQUEST`, sent after the key exchange (for `ssh-userauth`).
    pub struct ServiceRequest = msg::SERVICE_REQUEST;
    {
        pub service_name: String,
    }
}

ssh_message! {
    /// `SSH_MSG_SERVICE_ACCEPT`.
    pub struct ServiceAccept = msg::SERVICE_ACCEPT;
    {
        pub service_name: String,
    }
}

/// The `ssh-userauth` service ([RFC 4252]).
///
/// [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252
pub const SERVICE_USERAUTH: &str = "ssh-userauth";
/// The `ssh-connection` service ([RFC 4254]).
///
/// [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254
pub const SERVICE_CONNECTION: &str = "ssh-connection";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    #[test]
    fn disconnect() {
        let message = Disconnect {
            reason_code: DisconnectReason::BY_APPLICATION,
            description: "bye".to_owned(),
            language_tag: String::new(),
        };
        roundtrip(&message, Some(&hex("01 0000000b 00000003 627965 00000000")));
        assert_eq!(format!("{:?}", message.reason_code), "DisconnectReason::BY_APPLICATION");
        assert_eq!(format!("{:?}", DisconnectReason(99)), "DisconnectReason(99)");
    }

    #[test]
    fn service_request() {
        let message = ServiceRequest {
            service_name: SERVICE_USERAUTH.to_owned(),
        };
        roundtrip(&message, Some(b"\x05\x00\x00\x00\x0cssh-userauth"));
        roundtrip(
            &ServiceAccept {
                service_name: SERVICE_USERAUTH.to_owned(),
            },
            Some(b"\x06\x00\x00\x00\x0cssh-userauth"),
        );
    }

    #[test]
    fn small_messages() {
        roundtrip(&Ignore { data: vec![1, 2, 3] }, Some(&hex("02 00000003 010203")));
        roundtrip(&Unimplemented { sequence_number: 7 }, Some(&hex("03 00000007")));
        roundtrip(
            &DebugMessage {
                always_display: true,
                message: "hi".to_owned(),
                language_tag: "en".to_owned(),
            },
            Some(&hex("04 01 00000002 6869 00000002 656e")),
        );
    }

    #[test]
    fn wrong_number() {
        let err = ironssh_core::decode_exact::<ServiceAccept>(b"\x05\x00\x00\x00\x00").unwrap_err();
        assert!(!err.is_incomplete());
    }
}
