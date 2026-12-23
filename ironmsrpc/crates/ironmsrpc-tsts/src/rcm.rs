//! The stubs of the remote connection manager, `RCMPublic` ([MS-TSTS] 3.5.4.1): the client of a session.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum, NdrSyntax, NdrType, ndr_struct,
    ndr_union,
};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{hresult_response, request};
use crate::text::{FileTime, FixedText, utf16z};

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
/// buffer. The password it may hold is not read. [`ClientInformation`](crate::ClientInformation) is all of it.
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

impl From<RemoteAddress> for SocketAddr {
    fn from(address: RemoteAddress) -> Self {
        match address {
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
        }
    }
}

impl From<SocketAddr> for RemoteAddress {
    fn from(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(v4) => Self::V4(SockaddrIn {
                port: v4.port().swap_bytes(),
                address: u32::from_le_bytes(v4.ip().octets()),
                zero: [0; 8],
            }),
            SocketAddr::V6(v6) => Self::V6(SockaddrIn6 {
                port: v6.port().swap_bytes(),
                flow_info: v6.flowinfo(),
                address: v6.ip().segments().map(u16::swap_bytes),
                scope_id: v6.scope_id(),
            }),
        }
    }
}

/// `RCM_REMOTEADDRESS` and `TSVIP_SOCKADDR`: an address with its family in front. Any other family than IPv4 and
/// IPv6 is an error, for the IDL has no arm for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketAddress(pub SocketAddr);

/// The unspecified IPv4 address.
impl Default for SocketAddress {
    fn default() -> Self {
        Self(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
    }
}

impl NdrType for SocketAddress {
    fn alignment(syntax: NdrSyntax) -> usize {
        RemoteAddress::alignment(syntax)
    }
}

impl NdrEncode for SocketAddress {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        RemoteAddress::from(self.0).encode_inline(e)
    }
}

impl NdrDecode for SocketAddress {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        RemoteAddress::decode_inline(d).map(|address| Self(address.into()))
    }
}

/// `RpcGetRemoteAddress` response: the address and the HRESULT.
pub fn get_remote_address_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(SocketAddr, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let SocketAddress(address) = d.read_value()?;
    Ok((address, d.read_value()?))
}

/// Encodes the response of `RpcGetRemoteAddress`, for tests and servers.
pub fn encode_remote_address(syntax: NdrSyntax, address: SocketAddr, status: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&SocketAddress(address))?;
    e.write_value(&status)?;
    Ok(e.into_inner())
}

request! {
    RCM_PUBLIC, OPNUM_GET_CLIENT_DATA, "RpcGetClientData" => BufferResponse;
    /// The buffer of the response is a `WINSTATIONCLIENT`: [`ClientInformation`](crate::ClientInformation).
    GetClientDataRequest {
        pub session_id: u32,
    }
}

hresult_response! {
    /// The response of a method that returns a C structure in a buffer.
    BufferResponse {
        pub buffer: Option<Vec<u8>>,
        count length => buffer,
    }
}

request! {
    RCM_PUBLIC, 1, "RpcGetConfigData" => BufferResponse;
    /// [`WinStationConfig::from_config_data`](crate::WinStationConfig::from_config_data) reads the buffer of the
    /// response.
    GetConfigDataRequest {
        pub session_id: u32,
    }
}

/// `PROTOCOLSTATUS_INFO_TYPE`.
pub mod protocol_status_type {
    /// The answer is a [`ProtocolStatus`](crate::ProtocolStatus).
    pub const BASIC: u16 = 0;
    /// The answer is a [`ProtocolStatusEx`](crate::ProtocolStatusEx).
    pub const EXTENDED: u16 = 1;
}

request! {
    RCM_PUBLIC, 2, "RpcGetProtocolStatus" => BufferResponse;
    GetProtocolStatusRequest {
        pub session_id: u32,
        /// One of [`protocol_status_type`].
        pub info_type: NdrEnum,
    }
}

request! {
    RCM_PUBLIC, OPNUM_GET_LAST_INPUT_TIME, "RpcGetLastInputTime" => GetLastInputTimeResponse;
    GetLastInputTimeRequest {
        pub session_id: u32,
    }
}

hresult_response! {
    /// `RpcGetLastInputTime` response.
    GetLastInputTimeResponse {
        pub last_input_time: FileTime,
    }
}

request! {
    RCM_PUBLIC, OPNUM_GET_REMOTE_ADDRESS, "RpcGetRemoteAddress" => GetRemoteAddressResponse;
    GetRemoteAddressRequest {
        pub session_id: u32,
    }
}

hresult_response! {
    /// `RpcGetRemoteAddress` response.
    GetRemoteAddressResponse {
        pub address: SocketAddress,
    }
}

ndr_struct! {
    /// `LISTENERENUM_LEVEL1`: a listener of the server.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Listener {
        pub id: i32,
        /// Not 0 when it takes connections.
        pub listening: u32,
        /// `RDP-Tcp`, usually.
        pub name: FixedText<33>,
    }
}

/// `LISTENERENUM`. Its union has a default arm, which is empty, so another level is no error: `listener` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListenerEnum {
    pub level: u32,
    /// The arm of level 1.
    pub listener: Option<Listener>,
}

impl From<Listener> for ListenerEnum {
    fn from(listener: Listener) -> Self {
        Self {
            level: 1,
            listener: Some(listener),
        }
    }
}

impl NdrType for ListenerEnum {
    fn alignment(syntax: NdrSyntax) -> usize {
        Listener::alignment(syntax)
    }
}

// By hand, for `ndr_union!` has no default arm. All the members are aligned to 4 in both syntaxes.
impl NdrEncode for ListenerEnum {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if (self.level == 1) != self.listener.is_some() {
            return Err(EncodeError::invalid_field(
                "LISTENERENUM",
                "level",
                "not that of the data",
            ));
        }
        e.write_u32(self.level);
        e.write_u32(self.level);
        self.listener.iter().try_for_each(|listener| listener.encode_inline(e))
    }
}

impl NdrDecode for ListenerEnum {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let level = d.read_u32()?;
        let arm = d.read_u32()?;
        if arm != level {
            return Err(DecodeError::invalid_field(
                "LISTENERENUM",
                "discriminant",
                format!("{arm} at level {level}"),
            ));
        }
        let listener = if arm == 1 {
            Some(Listener::decode_inline(d)?)
        } else {
            None
        };
        Ok(Self { level, listener })
    }
}

request! {
    RCM_PUBLIC, 8, "RpcGetAllListeners" => GetAllListenersResponse;
    GetAllListenersRequest {
        /// 1 is the only one.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetAllListeners` response.
    GetAllListenersResponse {
        pub listeners: Option<Vec<ListenerEnum>>,
        count entries => listeners,
    }
}

request! {
    RCM_PUBLIC, 9, "RpcGetSessionProtocolLastInputTime" => GetSessionProtocolLastInputTimeResponse;
    GetSessionProtocolLastInputTimeRequest {
        pub session_id: u32,
        /// One of [`protocol_status_type`].
        pub info_type: NdrEnum,
    }
}

hresult_response! {
    /// `RpcGetSessionProtocolLastInputTime` response.
    GetSessionProtocolLastInputTimeResponse {
        /// By the type of the request, a `PROTOCOLSTATUS` or a `PROTOCOLSTATUSEX`.
        pub protocol_status: Option<Vec<u8>>,
        count length => protocol_status,
        pub last_input_time: FileTime,
    }
}

request! {
    RCM_PUBLIC, 10, "RpcGetUserCertificates" => GetUserCertificatesResponse;
    GetUserCertificatesRequest {
        pub session_id: u32,
    }
}

hresult_response! {
    /// `RpcGetUserCertificates` response.
    GetUserCertificatesResponse {
        /// The number of certificates in `certificates`.
        pub certificate_count: u32,
        pub certificates: Option<Vec<u8>>,
        count length => certificates,
    }
}

/// `QUERY_SESSION_DATA_TYPE`.
pub mod session_data {
    /// The binaries of the protocol.
    pub const MODULE: u16 = 0;
    /// A [`WdConfig`](crate::WdConfig).
    pub const WDCONFIG: u16 = 1;
    /// A virtual channel, named by the input.
    pub const VIRTUALDATA: u16 = 2;
    pub const LICENSE: u16 = 3;
    pub const DEVICEID: u16 = 4;
    /// A [`ValidationInformation`](crate::ValidationInformation). It is larger than the 8192 bytes that the IDL
    /// allows for the answer, so a server that keeps to it cannot return one.
    pub const LICENSE_VALIDATION: u16 = 5;
}

/// The most bytes in each direction of `RpcQuerySessionData`.
pub const MAX_SESSION_DATA: u32 = 8192;

request! {
    RCM_PUBLIC, 11, "RpcQuerySessionData" => QuerySessionDataResponse;
    QuerySessionDataRequest {
        pub session_id: u32,
        /// One of [`session_data`].
        pub data_type: NdrEnum,
        pub input: Option<Vec<u8>>,
        count input_length => input max 8192,
        /// The size of the buffer for the answer.
        pub data_size: u32 = 0..=MAX_SESSION_DATA,
    }
}

hresult_response! {
    /// `RpcQuerySessionData` response.
    QuerySessionDataResponse {
        /// Its maximum count is the size of the request.
        pub data: ConformantVaryingArray<u8>,
        count return_length => data,
        /// The size that the data needs, also when the buffer was too small.
        pub required_size: u32,
    }
}
