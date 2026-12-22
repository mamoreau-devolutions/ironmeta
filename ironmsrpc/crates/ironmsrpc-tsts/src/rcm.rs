//! The stubs of the remote connection manager, `RCMPublic` ([MS-TSTS] 3.5.4.1): the client of a session.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

use crate::stubs::utf16z;

/// `RCMPublic` v1.0.
pub const RCM_PUBLIC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xBDE9_5FDF,
        0xEEE0,
        0x45DE,
        [0x9E, 0x12, 0xE5, 0xA6, 0x1C, 0xD0, 0xD4, 0xFE],
    ),
    1,
    0,
);
/// The named pipe of [`RCM_PUBLIC`].
pub const RCM_PIPE: &str = "TermSrv_API_service";

/// `RCMPublic` opnums. Their requests are a session ID: [`session_id_stub`](crate::session_id_stub).
pub const OPNUM_GET_CLIENT_DATA: u16 = 0;
pub const OPNUM_GET_LAST_INPUT_TIME: u16 = 3;
pub const OPNUM_GET_REMOTE_ADDRESS: u16 = 4;

/// The client connected to a session: the start of `WINSTATIONCLIENT` ([MS-TSTS] 2.2.2.19), a C structure in a
/// buffer. The password it may hold is not read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionClient {
    /// The name of the client's computer.
    pub computer_name: String,
    pub domain: String,
    pub user_name: String,
    pub working_directory: String,
    pub initial_program: String,
    /// The address that the client gives as its own, which may be a private one behind a NAT.
    pub address: String,
    pub horizontal_resolution: u16,
    pub vertical_resolution: u16,
    pub color_depth: u16,
    /// 0 for the console, 2 for RDP.
    pub protocol_type: u16,
}

impl SessionClient {
    const CTX: &'static str = "WINSTATIONCLIENT";
    /// The size up to `ProtocolType`, with the padding of the C structure.
    const MIN_SIZE: usize = 1268;

    /// Reads the structure.
    pub fn from_bytes(buffer: &[u8]) -> DecodeResult<Self> {
        if buffer.len() < Self::MIN_SIZE {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "size",
                format!("{} bytes, below {}", buffer.len(), Self::MIN_SIZE),
            ));
        }
        let units = |offset: usize, length: usize| -> Vec<u16> {
            buffer
                .as_chunks::<2>()
                .0
                .iter()
                .skip(offset / 2)
                .take(length)
                .map(|&pair| u16::from_le_bytes(pair))
                .collect()
        };
        let text = |offset, length| utf16z(&units(offset, length));
        let number = |offset| units(offset, 1).first().copied().unwrap_or_default();
        Ok(Self {
            computer_name: text(4, 21),
            domain: text(46, 18),
            user_name: text(82, 21),
            working_directory: text(154, 257),
            initial_program: text(668, 257),
            address: text(1196, 31),
            horizontal_resolution: number(1258),
            vertical_resolution: number(1260),
            color_depth: number(1262),
            protocol_type: number(1264),
        })
    }
}

/// `RpcGetClientData` response: the buffer, for [`SessionClient::from_bytes`], and the HRESULT.
pub fn get_client_data_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<u8>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<Vec<u8>> = d.read_value()?;
    let _length: u32 = d.read_value()?;
    Ok((buffer.unwrap_or_default(), d.read_value()?))
}

/// `RpcGetLastInputTime` response: a FILETIME (100 ns since 1601-01-01 UTC), and the HRESULT.
pub fn get_last_input_time_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(i64, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `sockaddr_in` without its family. The port is in network byte order.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SockaddrIn {
        port: u16,
        address: u32,
        zero: [u8; 8],
    }
}

ndr_struct! {
    /// `sockaddr_in6` without its family. The port is in network byte order.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SockaddrIn6 {
        port: u16,
        flow_info: u32,
        address: [u16; 8],
        scope_id: u32,
    }
}

ndr_union! {
    /// `RCM_REMOTEADDRESS`, by address family.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RemoteAddress: u16 {
        2 => V4(SockaddrIn),
        23 => V6(SockaddrIn6),
    }
}

/// `RpcGetRemoteAddress` response: the address and the HRESULT.
pub fn get_remote_address_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(SocketAddr, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let address = match d.read_value()? {
        RemoteAddress::V4(v4) => {
            SocketAddrV4::new(Ipv4Addr::from(v4.address.to_le_bytes()), v4.port.swap_bytes()).into()
        }
        RemoteAddress::V6(v6) => SocketAddrV6::new(
            Ipv6Addr::from(v6.address.map(u16::swap_bytes)),
            v6.port.swap_bytes(),
            v6.flow_info,
            v6.scope_id,
        )
        .into(),
    };
    Ok((address, d.read_value()?))
}

/// Encodes the response of `RpcGetRemoteAddress`, for tests and servers.
pub fn encode_remote_address(syntax: NdrSyntax, address: SocketAddr, status: u32) -> EncodeResult<Vec<u8>> {
    let address = match address {
        SocketAddr::V4(v4) => RemoteAddress::V4(SockaddrIn {
            port: v4.port().swap_bytes(),
            address: u32::from_le_bytes(v4.ip().octets()),
            zero: [0; 8],
        }),
        SocketAddr::V6(v6) => RemoteAddress::V6(SockaddrIn6 {
            port: v6.port().swap_bytes(),
            flow_info: v6.flowinfo(),
            address: v6.ip().segments().map(u16::swap_bytes),
            scope_id: v6.scope_id(),
        }),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&address)?;
    e.write_value(&status)?;
    Ok(e.into_inner())
}
