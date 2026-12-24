//! The NDR structures of [MS-DHCPM] 2.2 for DHCPv6.

use std::fmt;
use std::net::Ipv6Addr;

use ironmsrpc_ndr::{
    DecodeResult, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum, NdrSyntax, NdrType, WideString,
    ndr_struct, ndr_union,
};

use crate::array::MemberArray;
use crate::structures::{BinaryData, DateTime};

/// `DHCP_IPV6_ADDRESS`: the high half as a number, then the low half.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address6(pub Ipv6Addr);

impl fmt::Debug for Address6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for Address6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Default for Address6 {
    fn default() -> Self {
        Self(Ipv6Addr::UNSPECIFIED)
    }
}

impl From<Ipv6Addr> for Address6 {
    fn from(address: Ipv6Addr) -> Self {
        Self(address)
    }
}

impl From<Address6> for Ipv6Addr {
    fn from(address: Address6) -> Self {
        address.0
    }
}

ndr_struct! {
    struct Halves {
        high: u64,
        low: u64,
    }
}

impl NdrType for Address6 {
    fn alignment(syntax: NdrSyntax) -> usize {
        Halves::alignment(syntax)
    }
}

impl NdrEncode for Address6 {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let [a, b, c, d, e0, f, g, h, low @ ..] = self.0.octets();
        Halves {
            high: u64::from_be_bytes([a, b, c, d, e0, f, g, h]),
            low: u64::from_be_bytes(low),
        }
        .encode_inline(e)
    }
}

impl NdrDecode for Address6 {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let Halves { high, low } = Halves::decode_inline(d)?;
        Ok(Self(((u128::from(high) << 64) | u128::from(low)).into()))
    }
}

/// `DHCP_SUBNET_ELEMENT_TYPE_V6`.
pub mod element_type6 {
    /// The server does not use it: a scope has all the addresses of its prefix.
    pub const IP_RANGES: u16 = 0;
    pub const RESERVED_IPS: u16 = 1;
    pub const EXCLUDED_IP_RANGES: u16 = 2;
}

ndr_struct! {
    /// `DHCP_SERVER_CONFIG_INFO_V6`. The times are in seconds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ServerConfig6 {
        pub unicast: u32,
        pub rapid_commit: u32,
        pub preferred_lifetime: u32,
        pub valid_lifetime: u32,
        pub t1: u32,
        pub t2: u32,
        pub preferred_lifetime_temporary: u32,
        pub valid_lifetime_temporary: u32,
        pub audit_log: u32,
    }
}

ndr_struct! {
    /// `DHCP_SUBNET_INFO_V6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SubnetInfo6 {
        pub prefix: Address6,
        pub prefix_length: u32,
        pub preference: u16,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        /// See [`subnet_state`](crate::subnet_state).
        pub state: u32,
        /// The server gives it.
        pub id: u32,
    }
}

ndr_struct! {
    /// `DHCP_IP_RANGE_V6`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IpRange6 {
        pub start: Address6,
        pub end: Address6,
    }
}

ndr_struct! {
    /// `DHCP_IP_RESERVATION_V6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct IpReservation6 {
        pub address: Address6,
        /// The DUID.
        pub client: Option<BinaryData>,
        /// The IAID.
        pub interface_id: u32,
    }
}

ndr_union! {
    /// `DHCP_SUBNET_ELEMENT_UNION_V6`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SubnetElementData6: NdrEnum {
        0 => Range(Option<IpRange6>),
        1 => Reservation(Option<IpReservation6>),
        2 => Exclusion(Option<IpRange6>),
    }
}

ndr_struct! {
    /// `DHCP_SUBNET_ELEMENT_DATA_V6`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SubnetElement6 {
        /// See [`element_type6`]. The same as the discriminant of the data.
        pub element_type: NdrEnum,
        pub data: SubnetElementData6,
    }
}

ndr_struct! {
    /// `DHCP_HOST_INFO_V6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct HostInfo6 {
        pub address: Address6,
        pub netbios_name: Option<WideString>,
        pub host_name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DHCP_CLIENT_INFO_V6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClientInfo6 {
        pub address: Address6,
        pub duid: BinaryData,
        /// 0 for a normal address, 1 for a temporary one.
        pub address_type: u32,
        pub iaid: u32,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        pub valid_until: DateTime,
        pub preferred_until: DateTime,
        pub owner: HostInfo6,
    }
}

ndr_union! {
    /// `DHCP_CLIENT_SEARCH_UNION_V6`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SearchData6: NdrEnum {
        0 => Address(Address6),
        1 => Duid(BinaryData),
        2 => Name(Option<WideString>),
    }
}

ndr_struct! {
    /// `DHCP_SEARCH_INFO_V6`: which lease.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SearchInfo6 {
        /// The same as the discriminant of the data.
        pub search_type: NdrEnum,
        pub data: SearchData6,
    }
}

impl From<Ipv6Addr> for SearchInfo6 {
    fn from(address: Ipv6Addr) -> Self {
        Self {
            search_type: NdrEnum(0),
            data: SearchData6::Address(address.into()),
        }
    }
}

ndr_struct! {
    /// `DHCP_RESERVED_SCOPE6`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReservedScope6 {
        pub address: Address6,
        pub prefix: Address6,
    }
}

ndr_union! {
    /// `DHCP_OPTION_SCOPE_UNION6`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OptionScopeData6: NdrEnum {
        0 => Default(()),
        1 => Subnet(Address6),
        2 => Reserved(ReservedScope6),
        3 => Global(()),
    }
}

ndr_struct! {
    /// `DHCP_OPTION_SCOPE_INFO6`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OptionScopeInfo6 {
        /// The same as the discriminant of the data.
        pub scope_type: NdrEnum,
        pub data: OptionScopeData6,
    }
}

ndr_struct! {
    /// `SCOPE_MIB_INFO_V6`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ScopeMibInfo6 {
        pub prefix: Address6,
        pub in_use: u64,
        pub free: u64,
        pub pending_advertises: u64,
    }
}

ndr_struct! {
    /// `DHCP_MIB_INFO_V6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct MibInfo6 {
        pub solicits: u32,
        pub advertises: u32,
        pub requests: u32,
        pub renews: u32,
        pub rebinds: u32,
        pub replies: u32,
        pub confirms: u32,
        pub declines: u32,
        pub releases: u32,
        pub informs: u32,
        pub start_time: DateTime,
        pub scopes: MemberArray<ScopeMibInfo6>,
    }
}
