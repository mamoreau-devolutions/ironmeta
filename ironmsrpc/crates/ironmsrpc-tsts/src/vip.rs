//! The `TSVIPPublic` method ([MS-TSTS] 3.9.4.1): the IP address that a session has of its own (IP virtualization).

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{VaryingArray, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{hresult_response, request};
use crate::rcm::SocketAddress;

/// `TSVIPPublic` v1.0.
pub const TSVIP_PUBLIC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x53B4_6B02,
        0xC73B,
        0x4A3E,
        [0x8D, 0xEE, 0xB1, 0x6B, 0x80, 0x67, 0x2F, 0xC0],
    ),
    1,
    0,
);
/// The named pipe of [`TSVIP_PUBLIC`].
pub const TSVIP_PIPE: &str = "TSVIP_Service";

/// `AF_INET`, the only address family of `RpcGetSessionIP`.
pub const ADDRESS_FAMILY_INET: u16 = 2;

request! {
    TSVIP_PUBLIC, 0, "RpcGetSessionIP" => GetSessionIpResponse;
    GetSessionIpRequest {
        /// [`ADDRESS_FAMILY_INET`].
        pub family: u16,
        pub session_id: u32,
    }
}

ndr_struct! {
    /// `TSVIPAddress`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionAddress {
        pub version: u32,
        /// The address. Its port means nothing.
        pub address: SocketAddress,
        /// The mask of an IPv4 address, in network byte order.
        pub prefix_or_subnet_mask: u32,
        /// The length of `physical_address`: use that of the array instead.
        pub physical_address_length: u32,
        pub physical_address: VaryingArray<u8, 16>,
        /// The times of the DHCP lease.
        pub lease_expires: u32,
        pub t1: u32,
        pub t2: u32,
    }
}

ndr_struct! {
    /// `TSVIPSession`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionIp {
        pub version: u32,
        pub session_id: u32,
        pub session_ip: SessionAddress,
    }
}

hresult_response! {
    /// `RpcGetSessionIP` response.
    GetSessionIpResponse {
        pub session: SessionIp,
    }
}
