//! Any SSH message: the payload of a binary packet.

use ironssh_core::{Decode, DecodeResult, Encode, EncodeResult, ReadCursor, Size, WriteBuf, decode_exact};

use crate::{
    ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelFailure, ChannelOpen, ChannelOpenConfirmation,
    ChannelOpenFailure, ChannelRequest, ChannelSuccess, ChannelWindowAdjust, DebugMessage, Disconnect, ExtInfo,
    GlobalRequest, Ignore, KexInit, RequestSuccess, ServiceAccept, ServiceRequest, Unimplemented, UserauthBanner,
    UserauthFailure, UserauthRequest, msg,
};

/// A message whose meaning depends on context (key exchange or authentication method) or is unknown. `Debug` does not print the data.
#[derive(Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub number: u8,
    /// The payload after the message number.
    pub data: Vec<u8>,
}

impl core::fmt::Debug for RawMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RawMessage")
            .field("number", &self.number)
            .field("data", &Size(&self.data))
            .finish()
    }
}

impl RawMessage {
    /// Decodes this message as `T`, such as [`KexEcdhReply`](crate::KexEcdhReply) for the negotiated key
    /// exchange method.
    pub fn decode_as<T: for<'a> Decode<'a>>(&self) -> DecodeResult<T> {
        let mut payload = Vec::with_capacity(1 + self.data.len());
        payload.push(self.number);
        payload.extend_from_slice(&self.data);
        decode_exact(&payload)
    }
}

/// An SSH message.
///
/// Decoding needs no state except for the key exchange (30 to 49) and authentication method (60 to 79)
/// numbers, which become [`Message::KexMethod`] and [`Message::UserauthMethod`]: decode those with
/// [`RawMessage::decode_as`]. Numbers this crate does not know become [`Message::Unknown`], to which an
/// implementation replies with `SSH_MSG_UNIMPLEMENTED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Disconnect(Disconnect),
    Ignore(Ignore),
    Unimplemented(Unimplemented),
    Debug(DebugMessage),
    ServiceRequest(ServiceRequest),
    ServiceAccept(ServiceAccept),
    ExtInfo(ExtInfo),
    /// `SSH_MSG_NEWCOMPRESS` ([RFC 8308] section 3.2).
    ///
    /// [RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308#section-3.2
    NewCompress,
    KexInit(KexInit),
    NewKeys,
    /// Numbers 30 to 49.
    KexMethod(RawMessage),
    UserauthRequest(UserauthRequest),
    UserauthFailure(UserauthFailure),
    UserauthSuccess,
    UserauthBanner(UserauthBanner),
    /// Numbers 60 to 79.
    UserauthMethod(RawMessage),
    GlobalRequest(GlobalRequest),
    RequestSuccess(RequestSuccess),
    RequestFailure,
    ChannelOpen(ChannelOpen),
    ChannelOpenConfirmation(ChannelOpenConfirmation),
    ChannelOpenFailure(ChannelOpenFailure),
    ChannelWindowAdjust(ChannelWindowAdjust),
    ChannelData(ChannelData),
    ChannelExtendedData(ChannelExtendedData),
    ChannelEof(ChannelEof),
    ChannelClose(ChannelClose),
    ChannelRequest(ChannelRequest),
    ChannelSuccess(ChannelSuccess),
    ChannelFailure(ChannelFailure),
    Unknown(RawMessage),
}

impl Message {
    const NAME: &'static str = "Message";

    /// The message number.
    pub fn number(&self) -> u8 {
        match self {
            Self::Disconnect(_) => msg::DISCONNECT,
            Self::Ignore(_) => msg::IGNORE,
            Self::Unimplemented(_) => msg::UNIMPLEMENTED,
            Self::Debug(_) => msg::DEBUG,
            Self::ServiceRequest(_) => msg::SERVICE_REQUEST,
            Self::ServiceAccept(_) => msg::SERVICE_ACCEPT,
            Self::ExtInfo(_) => msg::EXT_INFO,
            Self::NewCompress => msg::NEWCOMPRESS,
            Self::KexInit(_) => msg::KEXINIT,
            Self::NewKeys => msg::NEWKEYS,
            Self::UserauthRequest(_) => msg::USERAUTH_REQUEST,
            Self::UserauthFailure(_) => msg::USERAUTH_FAILURE,
            Self::UserauthSuccess => msg::USERAUTH_SUCCESS,
            Self::UserauthBanner(_) => msg::USERAUTH_BANNER,
            Self::GlobalRequest(_) => msg::GLOBAL_REQUEST,
            Self::RequestSuccess(_) => msg::REQUEST_SUCCESS,
            Self::RequestFailure => msg::REQUEST_FAILURE,
            Self::ChannelOpen(_) => msg::CHANNEL_OPEN,
            Self::ChannelOpenConfirmation(_) => msg::CHANNEL_OPEN_CONFIRMATION,
            Self::ChannelOpenFailure(_) => msg::CHANNEL_OPEN_FAILURE,
            Self::ChannelWindowAdjust(_) => msg::CHANNEL_WINDOW_ADJUST,
            Self::ChannelData(_) => msg::CHANNEL_DATA,
            Self::ChannelExtendedData(_) => msg::CHANNEL_EXTENDED_DATA,
            Self::ChannelEof(_) => msg::CHANNEL_EOF,
            Self::ChannelClose(_) => msg::CHANNEL_CLOSE,
            Self::ChannelRequest(_) => msg::CHANNEL_REQUEST,
            Self::ChannelSuccess(_) => msg::CHANNEL_SUCCESS,
            Self::ChannelFailure(_) => msg::CHANNEL_FAILURE,
            Self::KexMethod(raw) | Self::UserauthMethod(raw) | Self::Unknown(raw) => raw.number,
        }
    }

    /// Decodes a whole packet payload; trailing bytes are an error.
    pub fn decode_payload(payload: &[u8]) -> DecodeResult<Self> {
        decode_exact(payload)
    }
}

impl Encode for Message {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::Disconnect(m) => m.encode(dst),
            Self::Ignore(m) => m.encode(dst),
            Self::Unimplemented(m) => m.encode(dst),
            Self::Debug(m) => m.encode(dst),
            Self::ServiceRequest(m) => m.encode(dst),
            Self::ServiceAccept(m) => m.encode(dst),
            Self::ExtInfo(m) => m.encode(dst),
            Self::KexInit(m) => m.encode(dst),
            Self::UserauthRequest(m) => m.encode(dst),
            Self::UserauthFailure(m) => m.encode(dst),
            Self::UserauthBanner(m) => m.encode(dst),
            Self::GlobalRequest(m) => m.encode(dst),
            Self::RequestSuccess(m) => m.encode(dst),
            Self::ChannelOpen(m) => m.encode(dst),
            Self::ChannelOpenConfirmation(m) => m.encode(dst),
            Self::ChannelOpenFailure(m) => m.encode(dst),
            Self::ChannelWindowAdjust(m) => m.encode(dst),
            Self::ChannelData(m) => m.encode(dst),
            Self::ChannelExtendedData(m) => m.encode(dst),
            Self::ChannelEof(m) => m.encode(dst),
            Self::ChannelClose(m) => m.encode(dst),
            Self::ChannelRequest(m) => m.encode(dst),
            Self::ChannelSuccess(m) => m.encode(dst),
            Self::ChannelFailure(m) => m.encode(dst),
            Self::NewCompress | Self::NewKeys | Self::UserauthSuccess | Self::RequestFailure => {
                dst.write_u8(self.number());
                Ok(())
            }
            Self::KexMethod(raw) | Self::UserauthMethod(raw) | Self::Unknown(raw) => {
                dst.write_u8(raw.number);
                dst.write_slice(&raw.data);
                Ok(())
            }
        }
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for Message {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let number = src.peek_u8()?;
        let raw = |src: &mut ReadCursor<'_>| -> DecodeResult<RawMessage> {
            src.advance(1)?;
            Ok(RawMessage {
                number,
                data: src.read_remaining().to_vec(),
            })
        };
        let unit = |src: &mut ReadCursor<'_>, message: Self| -> DecodeResult<Self> {
            src.advance(1)?;
            Ok(message)
        };
        Ok(match number {
            msg::DISCONNECT => Self::Disconnect(Disconnect::decode(src)?),
            msg::IGNORE => Self::Ignore(Ignore::decode(src)?),
            msg::UNIMPLEMENTED => Self::Unimplemented(Unimplemented::decode(src)?),
            msg::DEBUG => Self::Debug(DebugMessage::decode(src)?),
            msg::SERVICE_REQUEST => Self::ServiceRequest(ServiceRequest::decode(src)?),
            msg::SERVICE_ACCEPT => Self::ServiceAccept(ServiceAccept::decode(src)?),
            msg::EXT_INFO => Self::ExtInfo(ExtInfo::decode(src)?),
            msg::NEWCOMPRESS => unit(src, Self::NewCompress)?,
            msg::KEXINIT => Self::KexInit(KexInit::decode(src)?),
            msg::NEWKEYS => unit(src, Self::NewKeys)?,
            n if msg::KEX_METHOD_SPECIFIC.contains(&n) => Self::KexMethod(raw(src)?),
            msg::USERAUTH_REQUEST => Self::UserauthRequest(UserauthRequest::decode(src)?),
            msg::USERAUTH_FAILURE => Self::UserauthFailure(UserauthFailure::decode(src)?),
            msg::USERAUTH_SUCCESS => unit(src, Self::UserauthSuccess)?,
            msg::USERAUTH_BANNER => Self::UserauthBanner(UserauthBanner::decode(src)?),
            n if msg::USERAUTH_METHOD_SPECIFIC.contains(&n) => Self::UserauthMethod(raw(src)?),
            msg::GLOBAL_REQUEST => Self::GlobalRequest(GlobalRequest::decode(src)?),
            msg::REQUEST_SUCCESS => Self::RequestSuccess(RequestSuccess::decode(src)?),
            msg::REQUEST_FAILURE => unit(src, Self::RequestFailure)?,
            msg::CHANNEL_OPEN => Self::ChannelOpen(ChannelOpen::decode(src)?),
            msg::CHANNEL_OPEN_CONFIRMATION => Self::ChannelOpenConfirmation(ChannelOpenConfirmation::decode(src)?),
            msg::CHANNEL_OPEN_FAILURE => Self::ChannelOpenFailure(ChannelOpenFailure::decode(src)?),
            msg::CHANNEL_WINDOW_ADJUST => Self::ChannelWindowAdjust(ChannelWindowAdjust::decode(src)?),
            msg::CHANNEL_DATA => Self::ChannelData(ChannelData::decode(src)?),
            msg::CHANNEL_EXTENDED_DATA => Self::ChannelExtendedData(ChannelExtendedData::decode(src)?),
            msg::CHANNEL_EOF => Self::ChannelEof(ChannelEof::decode(src)?),
            msg::CHANNEL_CLOSE => Self::ChannelClose(ChannelClose::decode(src)?),
            msg::CHANNEL_REQUEST => Self::ChannelRequest(ChannelRequest::decode(src)?),
            msg::CHANNEL_SUCCESS => Self::ChannelSuccess(ChannelSuccess::decode(src)?),
            msg::CHANNEL_FAILURE => Self::ChannelFailure(ChannelFailure::decode(src)?),
            _ => Self::Unknown(raw(src)?),
        })
    }
}

macro_rules! impl_from {
    ($($variant:ident($ty:ty)),* $(,)?) => {
        $(
            impl From<$ty> for Message {
                fn from(message: $ty) -> Self {
                    Self::$variant(message)
                }
            }
        )*
    };
}

impl_from! {
    Disconnect(Disconnect),
    Ignore(Ignore),
    Unimplemented(Unimplemented),
    Debug(DebugMessage),
    ServiceRequest(ServiceRequest),
    ServiceAccept(ServiceAccept),
    ExtInfo(ExtInfo),
    KexInit(KexInit),
    UserauthRequest(UserauthRequest),
    UserauthFailure(UserauthFailure),
    UserauthBanner(UserauthBanner),
    GlobalRequest(GlobalRequest),
    RequestSuccess(RequestSuccess),
    ChannelOpen(ChannelOpen),
    ChannelOpenConfirmation(ChannelOpenConfirmation),
    ChannelOpenFailure(ChannelOpenFailure),
    ChannelWindowAdjust(ChannelWindowAdjust),
    ChannelData(ChannelData),
    ChannelExtendedData(ChannelExtendedData),
    ChannelEof(ChannelEof),
    ChannelClose(ChannelClose),
    ChannelRequest(ChannelRequest),
    ChannelSuccess(ChannelSuccess),
    ChannelFailure(ChannelFailure),
}

#[cfg(test)]
mod tests {
    use ironssh_core::{Mpint, NameList, encode_vec};

    use super::*;
    use crate::wire::test_util::roundtrip;
    use crate::{
        AuthMethod, ChannelRequestKind, ChannelType, KexDhReply, KexEcdhInit, KexEcdhReply, UserauthInfoRequest,
        UserauthPkOk,
    };

    #[test]
    fn unit_messages() {
        for (message, byte) in [
            (Message::NewKeys, 21),
            (Message::UserauthSuccess, 52),
            (Message::RequestFailure, 82),
            (Message::NewCompress, 8),
        ] {
            roundtrip(&message, Some(&[byte]));
            assert_eq!(message.number(), byte);
        }
        assert!(Message::decode_payload(&[21, 0]).is_err());
    }

    #[test]
    fn dispatch() {
        let messages: Vec<Message> = vec![
            ServiceRequest {
                service_name: "ssh-userauth".to_owned(),
            }
            .into(),
            KexInit {
                kex_algorithms: NameList::from(["curve25519-sha256"]),
                ..KexInit::default()
            }
            .into(),
            UserauthRequest {
                user_name: "u".to_owned(),
                service_name: "ssh-connection".to_owned(),
                method: AuthMethod::None,
            }
            .into(),
            ChannelOpen {
                sender_channel: 0,
                initial_window_size: 1,
                maximum_packet_size: 2,
                channel_type: ChannelType::Session,
            }
            .into(),
            ChannelRequest {
                recipient_channel: 0,
                want_reply: true,
                request: ChannelRequestKind::Shell,
            }
            .into(),
            ChannelData {
                recipient_channel: 0,
                data: b"x".to_vec(),
            }
            .into(),
            ExtInfo::default().into(),
        ];
        for message in messages {
            let bytes = roundtrip(&message, None);
            assert_eq!(bytes[0], message.number());
        }
    }

    #[test]
    fn kex_method_messages() {
        let init = KexEcdhInit {
            client_public_key: vec![7; 32],
        };
        let message = Message::decode_payload(&encode_vec(&init).unwrap()).unwrap();
        let Message::KexMethod(raw) = &message else {
            panic!("expected a key exchange method message, got {message:?}");
        };
        assert_eq!(raw.number, 30);
        assert_eq!(raw.decode_as::<KexEcdhInit>().unwrap(), init);
        roundtrip(&message, None);

        let reply = KexDhReply {
            host_key: vec![1],
            f: Mpint::from_unsigned_be(&[5]),
            signature: vec![2],
        };
        let Message::KexMethod(raw) = Message::decode_payload(&encode_vec(&reply).unwrap()).unwrap() else {
            panic!("expected a key exchange method message");
        };
        assert_eq!(raw.decode_as::<KexDhReply>().unwrap(), reply);
        // The number does not say which method: the caller picks the type of the negotiated one.
        assert_eq!(raw.decode_as::<KexEcdhReply>().unwrap().server_public_key, [5]);
    }

    #[test]
    fn userauth_method_messages() {
        let pk_ok = UserauthPkOk {
            algorithm: "ssh-ed25519".to_owned(),
            public_key: vec![1],
        };
        let Message::UserauthMethod(raw) = Message::decode_payload(&encode_vec(&pk_ok).unwrap()).unwrap() else {
            panic!("expected an authentication method message");
        };
        assert_eq!(raw.decode_as::<UserauthPkOk>().unwrap(), pk_ok);

        let info = UserauthInfoRequest::default();
        let Message::UserauthMethod(raw) = Message::decode_payload(&encode_vec(&info).unwrap()).unwrap() else {
            panic!("expected an authentication method message");
        };
        assert_eq!(raw.decode_as::<UserauthInfoRequest>().unwrap(), info);
    }

    #[test]
    fn unknown_message() {
        let message = Message::decode_payload(&[192, 1, 2]).unwrap();
        assert_eq!(
            message,
            Message::Unknown(RawMessage {
                number: 192,
                data: vec![1, 2],
            })
        );
        roundtrip(&message, Some(&[192, 1, 2]));
        assert!(Message::decode_payload(&[]).unwrap_err().is_incomplete());
    }

    /// What a login, a session or a program's input may hold: sizes only.
    #[test]
    fn debug_output_has_no_secrets() {
        use crate::{AuthMethod, ChannelRequestKind, UserauthGssapiToken, UserauthInfoResponse};

        let secret = b"hunter2".to_vec();
        let answers = encode_vec(&UserauthInfoResponse {
            responses: vec!["hunter2".to_owned()],
        })
        .unwrap();
        let request = |request| {
            Message::ChannelRequest(ChannelRequest {
                recipient_channel: 0,
                want_reply: false,
                request,
            })
        };
        let mut buffer = WriteBuf::new();
        buffer.write_slice(&secret);
        for shown in [
            format!("{:?}", Message::decode_payload(&answers).unwrap()),
            format!("{:?}", UserauthGssapiToken { token: secret.clone() }),
            format!(
                "{:?}",
                AuthMethod::Other {
                    name: "token".to_owned(),
                    data: secret.clone()
                }
            ),
            format!(
                "{:?}",
                Message::ChannelData(ChannelData {
                    recipient_channel: 0,
                    data: secret.clone()
                })
            ),
            format!(
                "{:?}",
                request(ChannelRequestKind::X11 {
                    single_connection: false,
                    auth_protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
                    auth_cookie: "hunter2".to_owned(),
                    screen_number: 0,
                })
            ),
            format!(
                "{:?}",
                request(ChannelRequestKind::Env {
                    name: "TOKEN".to_owned(),
                    value: "hunter2".to_owned(),
                })
            ),
            format!("{:?}", ReadCursor::new(&secret)),
            format!("{buffer:?}"),
            format!(
                "{:?}",
                crate::Packet {
                    payload: &secret,
                    padding: &[],
                    mac: &[],
                }
            ),
        ] {
            assert!(!shown.contains("hunter2") && !shown.contains("104, 117"), "{shown}");
        }
    }
}
