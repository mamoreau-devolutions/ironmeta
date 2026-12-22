//! Global requests ([RFC 4254] sections 4 and 7).
//!
//! [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-4

use ironssh_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf};

use crate::msg;
use crate::wire::expect_number;

pub const TCPIP_FORWARD: &str = "tcpip-forward";
pub const CANCEL_TCPIP_FORWARD: &str = "cancel-tcpip-forward";
pub const STREAMLOCAL_FORWARD: &str = "streamlocal-forward@openssh.com";
pub const CANCEL_STREAMLOCAL_FORWARD: &str = "cancel-streamlocal-forward@openssh.com";

/// The request of `SSH_MSG_GLOBAL_REQUEST` and its request specific fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GlobalRequestKind {
    /// `tcpip-forward`: asks the server to listen and forward connections (remote port forwarding).
    TcpipForward {
        address_to_bind: String,
        /// 0 lets the server choose; it then replies with the port in `SSH_MSG_REQUEST_SUCCESS`.
        port_to_bind: u32,
    },
    /// `cancel-tcpip-forward`.
    CancelTcpipForward { address_to_bind: String, port_to_bind: u32 },
    /// `streamlocal-forward@openssh.com`: asks the server to listen on its Unix socket `socket_path` and
    /// forward connections as `forwarded-streamlocal@openssh.com` channels (OpenSSH `PROTOCOL` section 2.4).
    StreamlocalForward { socket_path: String },
    /// `cancel-streamlocal-forward@openssh.com`.
    CancelStreamlocalForward { socket_path: String },
    /// Any other request, such as `keepalive@openssh.com` or `hostkeys-00@openssh.com`, undecoded.
    Other { name: String, data: Vec<u8> },
}

impl GlobalRequestKind {
    pub fn name(&self) -> &str {
        match self {
            Self::TcpipForward { .. } => TCPIP_FORWARD,
            Self::CancelTcpipForward { .. } => CANCEL_TCPIP_FORWARD,
            Self::StreamlocalForward { .. } => STREAMLOCAL_FORWARD,
            Self::CancelStreamlocalForward { .. } => CANCEL_STREAMLOCAL_FORWARD,
            Self::Other { name, .. } => name,
        }
    }
}

/// `SSH_MSG_GLOBAL_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalRequest {
    pub want_reply: bool,
    pub request: GlobalRequestKind,
}

impl GlobalRequest {
    pub const NUMBER: u8 = msg::GLOBAL_REQUEST;
    const NAME: &'static str = "GlobalRequest";
}

impl Encode for GlobalRequest {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_utf8(self.request.name())?;
        dst.write_bool(self.want_reply);
        match &self.request {
            GlobalRequestKind::TcpipForward {
                address_to_bind,
                port_to_bind,
            }
            | GlobalRequestKind::CancelTcpipForward {
                address_to_bind,
                port_to_bind,
            } => {
                dst.write_utf8(address_to_bind)?;
                dst.write_u32(*port_to_bind);
            }
            GlobalRequestKind::StreamlocalForward { socket_path }
            | GlobalRequestKind::CancelStreamlocalForward { socket_path } => dst.write_utf8(socket_path)?,
            GlobalRequestKind::Other { data, .. } => dst.write_slice(data),
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl GlobalRequestKind {
    /// Whether this is a request of a known type whose fields did not decode. It must be refused, and never
    /// passed on: a check on the known types would not see it.
    pub fn is_malformed(&self) -> bool {
        matches!(self, Self::Other { name, data } if !matches!(Self::decode_known(name, data), Ok(None)))
    }

    /// The fields of a request of a known type; `None` for an unknown one.
    fn decode_known(name: &str, data: &[u8]) -> DecodeResult<Option<Self>> {
        let src = &mut ReadCursor::new(data);
        let request = match name {
            TCPIP_FORWARD => GlobalRequestKind::TcpipForward {
                address_to_bind: src.read_utf8()?.to_owned(),
                port_to_bind: src.read_u32()?,
            },
            CANCEL_TCPIP_FORWARD => GlobalRequestKind::CancelTcpipForward {
                address_to_bind: src.read_utf8()?.to_owned(),
                port_to_bind: src.read_u32()?,
            },
            STREAMLOCAL_FORWARD => GlobalRequestKind::StreamlocalForward {
                socket_path: src.read_utf8()?.to_owned(),
            },
            CANCEL_STREAMLOCAL_FORWARD => GlobalRequestKind::CancelStreamlocalForward {
                socket_path: src.read_utf8()?.to_owned(),
            },
            _ => return Ok(None),
        };
        if !src.is_empty() {
            return Err(DecodeError::invalid_field(
                GlobalRequest::NAME,
                "request",
                "trailing bytes",
            ));
        }
        Ok(Some(request))
    }
}

impl Decode<'_> for GlobalRequest {
    /// A request of a known type whose fields do not decode (such as a socket path that is not UTF-8) becomes
    /// a [`GlobalRequestKind::Other`] with that name, which [`GlobalRequestKind::is_malformed`] tells: it is to
    /// be refused, not to end the connection.
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let name = src.read_utf8()?;
        let want_reply = src.read_bool()?;
        let data = src.read_remaining();
        let request = match GlobalRequestKind::decode_known(name, data) {
            Ok(Some(request)) => request,
            Ok(None) | Err(_) => GlobalRequestKind::Other {
                name: name.to_owned(),
                data: data.to_vec(),
            },
        };
        Ok(Self { want_reply, request })
    }
}

/// `SSH_MSG_REQUEST_SUCCESS`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestSuccess {
    /// Request specific data, such as the bound port of a `tcpip-forward` request for port 0.
    pub data: Vec<u8>,
}

impl RequestSuccess {
    pub const NUMBER: u8 = msg::REQUEST_SUCCESS;
    const NAME: &'static str = "RequestSuccess";

    /// The reply to a `tcpip-forward` request for port 0.
    pub fn with_bound_port(port: u32) -> Self {
        Self {
            data: port.to_be_bytes().to_vec(),
        }
    }

    /// The port in the reply to a `tcpip-forward` request for port 0.
    pub fn bound_port(&self) -> DecodeResult<u32> {
        ReadCursor::new(&self.data).read_u32()
    }
}

impl Encode for RequestSuccess {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_slice(&self.data);
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for RequestSuccess {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        Ok(Self {
            data: src.read_remaining().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    #[test]
    fn tcpip_forward() {
        roundtrip(
            &GlobalRequest {
                want_reply: true,
                request: GlobalRequestKind::TcpipForward {
                    address_to_bind: "0.0.0.0".to_owned(),
                    port_to_bind: 8080,
                },
            },
            Some(&hex(
                "50 0000000d 74637069702d666f7277617264 01 00000007 302e302e302e30 00001f90",
            )),
        );
        roundtrip(
            &GlobalRequest {
                want_reply: false,
                request: GlobalRequestKind::CancelTcpipForward {
                    address_to_bind: String::new(),
                    port_to_bind: 1,
                },
            },
            None,
        );
    }

    #[test]
    fn streamlocal_forward() {
        for request in [
            GlobalRequestKind::StreamlocalForward {
                socket_path: "/tmp/s".to_owned(),
            },
            GlobalRequestKind::CancelStreamlocalForward {
                socket_path: "/tmp/s".to_owned(),
            },
        ] {
            roundtrip(
                &GlobalRequest {
                    want_reply: true,
                    request,
                },
                None,
            );
        }
    }

    #[test]
    fn other_request() {
        let keepalive = GlobalRequest {
            want_reply: true,
            request: GlobalRequestKind::Other {
                name: "keepalive@openssh.com".to_owned(),
                data: vec![],
            },
        };
        roundtrip(&keepalive, None);
        assert_eq!(keepalive.request.name(), "keepalive@openssh.com");
    }

    #[test]
    fn request_success() {
        let reply = RequestSuccess::with_bound_port(40000);
        roundtrip(&reply, Some(&hex("51 00009c40")));
        assert_eq!(reply.bound_port().unwrap(), 40000);
        roundtrip(&RequestSuccess::default(), Some(&[0x51]));
    }
}
