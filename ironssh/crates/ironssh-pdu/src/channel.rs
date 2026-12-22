//! Channel messages ([RFC 4254] sections 5 to 7), except channel requests.
//!
//! [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-5

use ironssh_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

use crate::msg;
use crate::wire::{expect_number, read_text, ssh_message, wire_code};

pub const CHANNEL_SESSION: &str = "session";
pub const CHANNEL_X11: &str = "x11";
pub const CHANNEL_FORWARDED_TCPIP: &str = "forwarded-tcpip";
pub const CHANNEL_DIRECT_TCPIP: &str = "direct-tcpip";
pub const CHANNEL_DIRECT_STREAMLOCAL: &str = "direct-streamlocal@openssh.com";
pub const CHANNEL_FORWARDED_STREAMLOCAL: &str = "forwarded-streamlocal@openssh.com";

/// `data_type_code` of `SSH_MSG_CHANNEL_EXTENDED_DATA` for standard error.
pub const EXTENDED_DATA_STDERR: u32 = 1;

/// The type of `SSH_MSG_CHANNEL_OPEN` and its type specific fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelType {
    /// `session`: a shell, a command or a subsystem.
    Session,
    /// `x11`: an X11 connection forwarded by the server.
    X11 {
        originator_address: String,
        originator_port: u32,
    },
    /// `forwarded-tcpip`: a connection to a port forwarded with `tcpip-forward` (remote forwarding).
    ForwardedTcpip {
        connected_address: String,
        connected_port: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// `direct-tcpip`: a connection the server makes on behalf of the client (local forwarding).
    DirectTcpip {
        host_to_connect: String,
        port_to_connect: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// `direct-streamlocal@openssh.com`: a connection the server makes to a Unix socket of its own on behalf
    /// of the client (OpenSSH `PROTOCOL`, section 2.4).
    DirectStreamlocal { socket_path: String },
    /// `forwarded-streamlocal@openssh.com`: a connection to a Unix socket forwarded with
    /// `streamlocal-forward@openssh.com`.
    ForwardedStreamlocal { socket_path: String },
    /// Any other type, with its fields undecoded.
    Other { name: String, data: Vec<u8> },
}

impl ChannelType {
    pub fn name(&self) -> &str {
        match self {
            Self::Session => CHANNEL_SESSION,
            Self::X11 { .. } => CHANNEL_X11,
            Self::ForwardedTcpip { .. } => CHANNEL_FORWARDED_TCPIP,
            Self::DirectTcpip { .. } => CHANNEL_DIRECT_TCPIP,
            Self::DirectStreamlocal { .. } => CHANNEL_DIRECT_STREAMLOCAL,
            Self::ForwardedStreamlocal { .. } => CHANNEL_FORWARDED_STREAMLOCAL,
            Self::Other { name, .. } => name,
        }
    }
}

/// `SSH_MSG_CHANNEL_OPEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOpen {
    pub sender_channel: u32,
    pub initial_window_size: u32,
    pub maximum_packet_size: u32,
    pub channel_type: ChannelType,
}

impl ChannelOpen {
    pub const NUMBER: u8 = msg::CHANNEL_OPEN;
    const NAME: &'static str = "ChannelOpen";
}

impl Encode for ChannelOpen {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_utf8(self.channel_type.name())?;
        dst.write_u32(self.sender_channel);
        dst.write_u32(self.initial_window_size);
        dst.write_u32(self.maximum_packet_size);
        match &self.channel_type {
            ChannelType::Session => {}
            ChannelType::X11 {
                originator_address,
                originator_port,
            } => {
                dst.write_utf8(originator_address)?;
                dst.write_u32(*originator_port);
            }
            ChannelType::ForwardedTcpip {
                connected_address: address,
                connected_port: port,
                originator_address,
                originator_port,
            }
            | ChannelType::DirectTcpip {
                host_to_connect: address,
                port_to_connect: port,
                originator_address,
                originator_port,
            } => {
                dst.write_utf8(address)?;
                dst.write_u32(*port);
                dst.write_utf8(originator_address)?;
                dst.write_u32(*originator_port);
            }
            // The reserved fields: a string and a uint32 for direct, a string for forwarded.
            ChannelType::DirectStreamlocal { socket_path } => {
                dst.write_utf8(socket_path)?;
                dst.write_utf8("")?;
                dst.write_u32(0);
            }
            ChannelType::ForwardedStreamlocal { socket_path } => {
                dst.write_utf8(socket_path)?;
                dst.write_utf8("")?;
            }
            ChannelType::Other { data, .. } => dst.write_slice(data),
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl ChannelType {
    /// Whether this is a known type whose fields did not decode. It must be refused, and never passed on: a
    /// check on the known types would not see it.
    pub fn is_malformed(&self) -> bool {
        matches!(self, Self::Other { name, data } if !matches!(Self::decode_known(name, data), Ok(None)))
    }

    /// The fields of a known type; `None` for an unknown one.
    fn decode_known(name: &str, data: &[u8]) -> DecodeResult<Option<Self>> {
        let src = &mut ReadCursor::new(data);
        let channel_type = match name {
            CHANNEL_SESSION => ChannelType::Session,
            CHANNEL_X11 => ChannelType::X11 {
                originator_address: src.read_utf8()?.to_owned(),
                originator_port: src.read_u32()?,
            },
            CHANNEL_FORWARDED_TCPIP => ChannelType::ForwardedTcpip {
                connected_address: src.read_utf8()?.to_owned(),
                connected_port: src.read_u32()?,
                originator_address: src.read_utf8()?.to_owned(),
                originator_port: src.read_u32()?,
            },
            CHANNEL_DIRECT_TCPIP => ChannelType::DirectTcpip {
                host_to_connect: src.read_utf8()?.to_owned(),
                port_to_connect: src.read_u32()?,
                originator_address: src.read_utf8()?.to_owned(),
                originator_port: src.read_u32()?,
            },
            CHANNEL_DIRECT_STREAMLOCAL | CHANNEL_FORWARDED_STREAMLOCAL => {
                let socket_path = src.read_utf8()?.to_owned();
                // The reserved fields are skipped, whatever they hold.
                src.read_slice(src.remaining().len())?;
                if name == CHANNEL_DIRECT_STREAMLOCAL {
                    ChannelType::DirectStreamlocal { socket_path }
                } else {
                    ChannelType::ForwardedStreamlocal { socket_path }
                }
            }
            _ => return Ok(None),
        };
        if !src.is_empty() {
            return Err(DecodeError::invalid_field(
                ChannelOpen::NAME,
                "channel type",
                "trailing bytes",
            ));
        }
        Ok(Some(channel_type))
    }
}

impl Decode<'_> for ChannelOpen {
    /// A known channel type whose fields do not decode (such as a socket path that is not UTF-8) becomes a
    /// [`ChannelType::Other`] with that name, which [`ChannelType::is_malformed`] tells: it concerns one
    /// channel, to refuse, not the connection.
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let name = src.read_utf8()?;
        let sender_channel = src.read_u32()?;
        let initial_window_size = src.read_u32()?;
        let maximum_packet_size = src.read_u32()?;
        let data = src.read_remaining();
        let channel_type = match ChannelType::decode_known(name, data) {
            Ok(Some(channel_type)) => channel_type,
            Ok(None) | Err(_) => ChannelType::Other {
                name: name.to_owned(),
                data: data.to_vec(),
            },
        };
        Ok(Self {
            sender_channel,
            initial_window_size,
            maximum_packet_size,
            channel_type,
        })
    }
}

/// `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelOpenConfirmation {
    pub recipient_channel: u32,
    pub sender_channel: u32,
    pub initial_window_size: u32,
    pub maximum_packet_size: u32,
    /// Channel type specific data (none for the standard types).
    pub data: Vec<u8>,
}

impl ChannelOpenConfirmation {
    pub const NUMBER: u8 = msg::CHANNEL_OPEN_CONFIRMATION;
    const NAME: &'static str = "ChannelOpenConfirmation";
}

impl Encode for ChannelOpenConfirmation {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_u32(self.recipient_channel);
        dst.write_u32(self.sender_channel);
        dst.write_u32(self.initial_window_size);
        dst.write_u32(self.maximum_packet_size);
        dst.write_slice(&self.data);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for ChannelOpenConfirmation {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        Ok(Self {
            recipient_channel: src.read_u32()?,
            sender_channel: src.read_u32()?,
            initial_window_size: src.read_u32()?,
            maximum_packet_size: src.read_u32()?,
            data: src.read_remaining().to_vec(),
        })
    }
}

wire_code! {
    /// Reason code of `SSH_MSG_CHANNEL_OPEN_FAILURE` ([RFC 4250] section 4.3).
    ///
    /// [RFC 4250]: https://www.rfc-editor.org/rfc/rfc4250#section-4.3
    pub struct ChannelOpenFailureReason {
        ADMINISTRATIVELY_PROHIBITED = 1,
        CONNECT_FAILED = 2,
        UNKNOWN_CHANNEL_TYPE = 3,
        RESOURCE_SHORTAGE = 4,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_OPEN_FAILURE`.
    pub struct ChannelOpenFailure = msg::CHANNEL_OPEN_FAILURE;
    {
        pub recipient_channel: u32,
        pub reason_code: ChannelOpenFailureReason,
        pub description: String => read_text,
        pub language_tag: String,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
    pub struct ChannelWindowAdjust = msg::CHANNEL_WINDOW_ADJUST;
    {
        pub recipient_channel: u32,
        pub bytes_to_add: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_DATA`.
    pub struct ChannelData = msg::CHANNEL_DATA;
    {
        pub recipient_channel: u32,
        pub data: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_EXTENDED_DATA`, such as standard error ([`EXTENDED_DATA_STDERR`]).
    pub struct ChannelExtendedData = msg::CHANNEL_EXTENDED_DATA;
    {
        pub recipient_channel: u32,
        pub data_type_code: u32,
        pub data: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_EOF`.
    pub struct ChannelEof = msg::CHANNEL_EOF;
    {
        pub recipient_channel: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_CLOSE`.
    pub struct ChannelClose = msg::CHANNEL_CLOSE;
    {
        pub recipient_channel: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_SUCCESS`: reply to a channel request with `want_reply`.
    pub struct ChannelSuccess = msg::CHANNEL_SUCCESS;
    {
        pub recipient_channel: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_CHANNEL_FAILURE`.
    pub struct ChannelFailure = msg::CHANNEL_FAILURE;
    {
        pub recipient_channel: u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    #[test]
    fn open_session() {
        roundtrip(
            &ChannelOpen {
                sender_channel: 0,
                initial_window_size: 0x0020_0000,
                maximum_packet_size: 0x8000,
                channel_type: ChannelType::Session,
            },
            Some(&hex("5a 00000007 73657373696f6e 00000000 00200000 00008000")),
        );
    }

    #[test]
    fn open_tcpip() {
        roundtrip(
            &ChannelOpen {
                sender_channel: 3,
                initial_window_size: 1,
                maximum_packet_size: 2,
                channel_type: ChannelType::DirectTcpip {
                    host_to_connect: "db".to_owned(),
                    port_to_connect: 5432,
                    originator_address: "127.0.0.1".to_owned(),
                    originator_port: 50000,
                },
            },
            Some(&hex("5a 0000000c 6469726563742d7463706970 00000003 00000001 00000002
                 00000002 6462 00001538 00000009 3132372e302e302e31 0000c350")),
        );
        for channel_type in [
            ChannelType::ForwardedTcpip {
                connected_address: "0.0.0.0".to_owned(),
                connected_port: 80,
                originator_address: "10.0.0.1".to_owned(),
                originator_port: 1234,
            },
            ChannelType::X11 {
                originator_address: "::1".to_owned(),
                originator_port: 6000,
            },
            ChannelType::Other {
                name: "auth-agent@openssh.com".to_owned(),
                data: vec![],
            },
            ChannelType::DirectStreamlocal {
                socket_path: "/var/run/docker.sock".to_owned(),
            },
            ChannelType::ForwardedStreamlocal {
                socket_path: "/tmp/s".to_owned(),
            },
        ] {
            roundtrip(
                &ChannelOpen {
                    sender_channel: 1,
                    initial_window_size: 2,
                    maximum_packet_size: 3,
                    channel_type,
                },
                None,
            );
        }
    }

    #[test]
    fn open_replies() {
        roundtrip(
            &ChannelOpenConfirmation {
                recipient_channel: 0,
                sender_channel: 7,
                initial_window_size: 0x0020_0000,
                maximum_packet_size: 0x8000,
                data: vec![],
            },
            Some(&hex("5b 00000000 00000007 00200000 00008000")),
        );
        let failure = ChannelOpenFailure {
            recipient_channel: 0,
            reason_code: ChannelOpenFailureReason::CONNECT_FAILED,
            description: "refused".to_owned(),
            language_tag: String::new(),
        };
        roundtrip(
            &failure,
            Some(&hex("5c 00000000 00000002 00000007 72656675736564 00000000")),
        );
        assert_eq!(failure.reason_code.as_str(), Some("CONNECT_FAILED"));
    }

    #[test]
    fn data_and_flow() {
        roundtrip(
            &ChannelData {
                recipient_channel: 1,
                data: b"ls\n".to_vec(),
            },
            Some(&hex("5e 00000001 00000003 6c730a")),
        );
        roundtrip(
            &ChannelExtendedData {
                recipient_channel: 1,
                data_type_code: EXTENDED_DATA_STDERR,
                data: b"err".to_vec(),
            },
            Some(&hex("5f 00000001 00000001 00000003 657272")),
        );
        roundtrip(
            &ChannelWindowAdjust {
                recipient_channel: 1,
                bytes_to_add: 0x1000,
            },
            Some(&hex("5d 00000001 00001000")),
        );
        roundtrip(&ChannelEof { recipient_channel: 2 }, Some(&hex("60 00000002")));
        roundtrip(&ChannelClose { recipient_channel: 2 }, Some(&hex("61 00000002")));
        roundtrip(&ChannelSuccess { recipient_channel: 2 }, Some(&hex("63 00000002")));
        roundtrip(&ChannelFailure { recipient_channel: 2 }, Some(&hex("64 00000002")));
    }
}
