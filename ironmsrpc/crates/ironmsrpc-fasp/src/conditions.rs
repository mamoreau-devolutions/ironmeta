//! The conditions of a rule: ports, addresses, ICMP types, platforms.

use std::net::{Ipv4Addr, Ipv6Addr};

use ironmsrpc_ndr::ndr_struct;

use crate::list::List;
use crate::values::{AddressKeywords, EnforcementState, PortKeywords};

/// The ports of one side. Traffic matches with one of the keywords or ranges; without any, all ports match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Ports {
    pub keywords: PortKeywords,
    pub ranges: Vec<PortRange>,
}

impl Ports {
    /// All ports.
    pub const ANY: Self = Self {
        keywords: PortKeywords(0),
        ranges: Vec::new(),
    };

    pub fn is_any(&self) -> bool {
        self.keywords.is_empty() && self.ranges.is_empty()
    }
}

impl From<u16> for Ports {
    fn from(port: u16) -> Self {
        PortRange::from(port).into()
    }
}

impl From<PortRange> for Ports {
    fn from(range: PortRange) -> Self {
        vec![range].into()
    }
}

impl From<Vec<PortRange>> for Ports {
    fn from(ranges: Vec<PortRange>) -> Self {
        Self {
            keywords: PortKeywords::default(),
            ranges,
        }
    }
}

impl From<PortKeywords> for Ports {
    fn from(keywords: PortKeywords) -> Self {
        Self {
            keywords,
            ranges: Vec::new(),
        }
    }
}

/// The ports from the first to the last, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl From<u16> for PortRange {
    fn from(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }
}

/// The addresses of one side. Traffic matches with one of the keywords, subnets or ranges; without any, all addresses
/// match. With conditions for IPv4 only, no IPv6 address matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Addresses {
    pub v4_keywords: AddressKeywords,
    pub v6_keywords: AddressKeywords,
    pub v4_subnets: Vec<Ipv4Subnet>,
    pub v4_ranges: Vec<Ipv4Range>,
    pub v6_subnets: Vec<Ipv6Subnet>,
    pub v6_ranges: Vec<Ipv6Range>,
}

impl Addresses {
    pub fn is_any(&self) -> bool {
        *self == Self::default()
    }
}

/// The mask is not always that of a prefix: it stays as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Subnet {
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Range {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Subnet {
    pub address: Ipv6Addr,
    /// 0 to 128.
    pub prefix_length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Range {
    pub first: Ipv6Addr,
    pub last: Ipv6Addr,
}

/// An ICMP type, with a code or all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IcmpType {
    pub kind: u8,
    /// 0 to 255, or [`ANY_CODE`](Self::ANY_CODE).
    pub code: u16,
}

impl IcmpType {
    pub const ANY_CODE: u16 = 0x100;
}

ndr_struct! {
    /// A version of Windows that a rule is for (`FW_OS_PLATFORM`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Platform {
        /// The platform (2 for Windows NT) in the low 3 bits, the comparison in the others.
        pub platform: u8,
        pub major: u8,
        pub minor: u8,
        pub reserved: u8,
    }
}

impl Platform {
    /// Whether the rule is also for later versions.
    pub const fn or_later(self) -> bool {
        self.platform >> 3 == 1
    }
}

/// What the server knows about a rule that it enforces ([`ListFlags::INCLUDE_METADATA`](crate::ListFlags)).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Metadata {
    /// The context of the filters of this rule in the Windows Filtering Platform.
    pub filter_context: u64,
    pub states: Vec<EnforcementState>,
}

// The layouts.

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct RangeLayout {
        first: u16,
        last: u16,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct PortsLayout {
        keywords: u16,
        ranges: List<RangeLayout>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct IcmpLayout {
        kind: u8,
        code: u16,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct PairLayout {
        first: u32,
        second: u32,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Subnet6Layout {
        address: [u8; 16],
        prefix_length: u32,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Range6Layout {
        first: [u8; 16],
        last: [u8; 16],
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct AddressesLayout {
        v4_keywords: u32,
        v6_keywords: u32,
        v4_subnets: List<PairLayout>,
        v4_ranges: List<PairLayout>,
        v6_subnets: List<Subnet6Layout>,
        v6_ranges: List<Range6Layout>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, Default)]
    pub(crate) struct MetadataLayout {
        filter_context: u64,
        states: List<ironmsrpc_ndr::NdrEnum>,
    }
}

pub(crate) fn list<A, B: From<A>>(items: Vec<A>) -> List<B> {
    items.into_iter().map(B::from).collect::<Vec<_>>().into()
}

pub(crate) fn items<A, B: From<A>>(list: List<A>) -> Vec<B> {
    list.into_vec().into_iter().map(B::from).collect()
}

macro_rules! same_as {
    ($($public:ident = $layout:ident { $($field:ident: $member:ident as $convert:expr, $back:expr;)* })*) => {$(
        impl From<$public> for $layout {
            fn from(value: $public) -> Self {
                Self { $($member: $convert(value.$field),)* }
            }
        }

        impl From<$layout> for $public {
            fn from(value: $layout) -> Self {
                Self { $($field: $back(value.$member),)* }
            }
        }
    )*};
}

fn v6(address: Ipv6Addr) -> [u8; 16] {
    address.octets()
}

same_as! {
    PortRange = RangeLayout {
        first: first as u16::from, u16::from;
        last: last as u16::from, u16::from;
    }
    Ports = PortsLayout {
        keywords: keywords as |k: PortKeywords| k.0, PortKeywords;
        ranges: ranges as list, items;
    }
    IcmpType = IcmpLayout {
        kind: kind as u8::from, u8::from;
        code: code as u16::from, u16::from;
    }
    Ipv4Subnet = PairLayout {
        address: first as u32::from, Ipv4Addr::from;
        mask: second as u32::from, Ipv4Addr::from;
    }
    Ipv4Range = PairLayout {
        first: first as u32::from, Ipv4Addr::from;
        last: second as u32::from, Ipv4Addr::from;
    }
    Ipv6Subnet = Subnet6Layout {
        address: address as v6, Ipv6Addr::from;
        prefix_length: prefix_length as u32::from, u32::from;
    }
    Ipv6Range = Range6Layout {
        first: first as v6, Ipv6Addr::from;
        last: last as v6, Ipv6Addr::from;
    }
    Addresses = AddressesLayout {
        v4_keywords: v4_keywords as |k: AddressKeywords| k.0, AddressKeywords;
        v6_keywords: v6_keywords as |k: AddressKeywords| k.0, AddressKeywords;
        v4_subnets: v4_subnets as list, items;
        v4_ranges: v4_ranges as list, items;
        v6_subnets: v6_subnets as list, items;
        v6_ranges: v6_ranges as list, items;
    }
    Metadata = MetadataLayout {
        filter_context: filter_context as u64::from, u64::from;
        states: states as list, items;
    }
}

impl From<EnforcementState> for ironmsrpc_ndr::NdrEnum {
    fn from(state: EnforcementState) -> Self {
        Self(state.0)
    }
}

impl From<ironmsrpc_ndr::NdrEnum> for EnforcementState {
    fn from(state: ironmsrpc_ndr::NdrEnum) -> Self {
        Self(state.0)
    }
}
