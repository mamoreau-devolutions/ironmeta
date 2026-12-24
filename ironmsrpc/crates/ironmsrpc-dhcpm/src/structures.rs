//! The NDR structures of [MS-DHCPM] 2.2 for DHCPv4, for policies and for failover, and their constants.

use std::fmt;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{
    DecodeResult, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum, NdrSyntax, NdrType, WideString,
    ndr_struct, ndr_union,
};
use ironmsrpc_pdu::SyntaxId;

use crate::array::{MemberArray, SizedArray};

/// `dhcpsrv` v1.0: the first calls.
pub const DHCPSRV: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x6BFF_D098,
        0xA112,
        0x3610,
        [0x98, 0x33, 0x46, 0xC3, 0xF8, 0x74, 0x53, 0x2D],
    ),
    1,
    0,
);
/// `dhcpsrv2` v1.0: the calls that came later, on the same endpoint.
pub const DHCPSRV2: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x5B82_1720,
        0xF63B,
        0x11D0,
        [0xAA, 0xD2, 0x00, 0xC0, 0x4F, 0xC3, 0x24, 0xDB],
    ),
    1,
    0,
);
/// The well-known named pipe. Windows Server 2008 and 2008 R2 serve the interfaces over TCP only.
pub const PIPE: &str = "DHCPSERVER";

/// The error codes of the calls: Win32 errors, those of DHCP among them ([MS-DHCPM] 3.1.4 and 3.2.4).
///
/// The specification gives some codes two names. Those have none here.
pub mod error {
    macro_rules! errors {
        ($($(#[$meta:meta])* $name:ident = $value:literal => $wire:literal;)*) => {
            $($(#[$meta])* pub const $name: u32 = $value;)*

            /// The name of an error in the Windows headers.
            pub fn name(status: u32) -> Option<&'static str> {
                match status {
                    $($value => Some($wire),)*
                    _ => None,
                }
            }
        };
    }

    errors! {
        SUCCESS = 0 => "ERROR_SUCCESS";
        FILE_NOT_FOUND = 2 => "ERROR_FILE_NOT_FOUND";
        ACCESS_DENIED = 5 => "ERROR_ACCESS_DENIED";
        NOT_SUPPORTED = 50 => "ERROR_NOT_SUPPORTED";
        INVALID_PARAMETER = 87 => "ERROR_INVALID_PARAMETER";
        CALL_NOT_IMPLEMENTED = 120 => "ERROR_CALL_NOT_IMPLEMENTED";
        /// More elements follow.
        MORE_DATA = 234 => "ERROR_MORE_DATA";
        /// The enumeration is at its end.
        NO_MORE_ITEMS = 259 => "ERROR_NO_MORE_ITEMS";
        SUBNET_NOT_PRESENT = 20005 => "ERROR_DHCP_SUBNET_NOT_PRESENT";
        ELEMENT_CANT_REMOVE = 20007 => "ERROR_DHCP_ELEMENT_CANT_REMOVE";
        OPTION_EXISTS = 20009 => "ERROR_DHCP_OPTION_EXITS";
        OPTION_NOT_PRESENT = 20010 => "ERROR_DHCP_OPTION_NOT_PRESENT";
        /// The database, also when it does not have the lease.
        JET_ERROR = 20013 => "ERROR_DHCP_JET_ERROR";
        CLIENT_EXISTS = 20014 => "ERROR_DHCP_CLIENT_EXISTS";
        NOT_RESERVED_CLIENT = 20018 => "ERROR_DHCP_NOT_RESERVED_CLIENT";
        RESERVED_CLIENT = 20019 => "ERROR_DHCP_RESERVED_CLIENT";
        RANGE_EXISTS = 20021 => "ERROR_DHCP_IPRANGE_EXITS";
        RESERVED_IP_EXISTS = 20022 => "ERROR_DHCP_RESERVEDIP_EXITS";
        INVALID_RANGE = 20023 => "ERROR_DHCP_INVALID_RANGE";
        CLASS_NOT_FOUND = 20044 => "ERROR_DHCP_CLASS_NOT_FOUND";
        CLASS_ALREADY_EXISTS = 20045 => "ERROR_DHCP_CLASS_ALREADY_EXISTS";
        SCOPE_NAME_TOO_LONG = 20046 => "ERROR_DHCP_SCOPE_NAME_TOO_LONG";
        RANGE_CONVERSION_ILLEGAL = 20049 => "ERROR_DHCP_IPRANGE_CONV_ILLEGAL";
        NETWORK_CHANGED = 20050 => "ERROR_DHCP_NETWORK_CHANGED";
        SUBNET_EXISTS = 20052 => "ERROR_DHCP_SUBNET_EXISTS";
        INVALID_PARAMETER_OPTION32 = 20057 => "ERROR_DHCP_INVALID_PARAMETER_OPTION32";
        DELETE_BUILTIN_CLASS = 20089 => "ERROR_DHCP_DELETE_BUILTIN_CLASS";
        INVALID_SUBNET_PREFIX = 20091 => "ERROR_DHCP_INVALID_SUBNET_PREFIX";
        INVALID_DELAY = 20092 => "ERROR_DHCP_INVALID_DELAY";
        LINKLAYER_ADDRESS_EXISTS = 20094 => "ERROR_DHCP_LINKLAYER_ADDRESS_EXISTS";
        LINKLAYER_ADDRESS_DOES_NOT_EXIST = 20095 => "ERROR_DHCP_LINKLAYER_ADDRESS_DOES_NOT_EXIST";
        HARDWARE_ADDRESS_TYPE_ALREADY_EXEMPT = 20101 => "ERROR_DHCP_HARDWARE_ADDRESS_TYPE_ALREADY_EXEMPT";
        UNDEFINED_HARDWARE_ADDRESS_TYPE = 20102 => "ERROR_DHCP_UNDEFINED_HARDWARE_ADDRESS_TYPE";
        POLICY_RANGE_EXISTS = 20106 => "ERROR_DHCP_POLICY_RANGE_EXISTS";
        POLICY_RANGE_BAD = 20107 => "ERROR_DHCP_POLICY_RANGE_BAD";
        RANGE_INVALID_IN_SERVER_POLICY = 20108 => "ERROR_DHCP_RANGE_INVALID_IN_SERVER_POLICY";
        INVALID_POLICY_EXPRESSION = 20109 => "ERROR_DHCP_INVALID_POLICY_EXPRESSION";
        INVALID_PROCESSING_ORDER = 20110 => "ERROR_DHCP_INVALID_PROCESSING_ORDER";
        POLICY_NOT_FOUND = 20111 => "ERROR_DHCP_POLICY_NOT_FOUND";
        /// Fewer free addresses than were asked for.
        REACHED_END_OF_SELECTION = 0x0002_0126 => "ERROR_DHCP_REACHED_END_OF_SELECTION";
    }
}

/// `DHCP_SUBNET_STATE`.
pub mod subnet_state {
    pub const ENABLED: u16 = 0;
    pub const DISABLED: u16 = 1;
    /// Enabled, and the default gateway of the clients is on their link.
    pub const ENABLED_SWITCHED: u16 = 2;
    pub const DISABLED_SWITCHED: u16 = 3;
}

/// `DHCP_SUBNET_ELEMENT_TYPE`.
pub mod element_type {
    pub const IP_RANGES: u16 = 0;
    pub const SECONDARY_HOSTS: u16 = 1;
    pub const RESERVED_IPS: u16 = 2;
    pub const EXCLUDED_IP_RANGES: u16 = 3;
    pub const IP_USED_CLUSTERS: u16 = 4;
    pub const IP_RANGES_DHCP_ONLY: u16 = 5;
    pub const IP_RANGES_DHCP_BOOTP: u16 = 6;
    pub const IP_RANGES_BOOTP_ONLY: u16 = 7;
}

/// `DHCP_FORCE_FLAG`.
pub mod force {
    /// Deletes with the leases.
    pub const FULL: u16 = 0;
    /// Refuses while there are leases.
    pub const NONE: u16 = 1;
    /// As [`FULL`], without the deletion of the DNS records. Windows Server 2012 R2 and later.
    pub const FAILOVER: u16 = 2;
}

/// The bits of `bClientType`.
pub mod client_type {
    pub const UNSPECIFIED: u8 = 0;
    pub const DHCP: u8 = 1;
    pub const BOOTP: u8 = 2;
    pub const BOTH: u8 = 3;
    /// There is a reservation for the client.
    pub const RESERVATION: u8 = 4;
}

/// The bits of the option calls: `DHCP_FLAGS_OPTION_IS_VENDOR`.
pub const OPTION_IS_VENDOR: u32 = 3;

/// The bits of `FieldsToSet` for a [`ServerConfig`].
pub mod config_fields {
    pub const API_PROTOCOL_SUPPORT: u32 = 0x0001;
    pub const DATABASE_NAME: u32 = 0x0002;
    pub const DATABASE_PATH: u32 = 0x0004;
    pub const BACKUP_PATH: u32 = 0x0008;
    pub const BACKUP_INTERVAL: u32 = 0x0010;
    pub const DATABASE_LOGGING: u32 = 0x0020;
    pub const RESTORE: u32 = 0x0040;
    pub const DATABASE_CLEANUP_INTERVAL: u32 = 0x0080;
    pub const DEBUG: u32 = 0x0100;
    pub const PING_RETRIES: u32 = 0x0200;
    pub const BOOT_FILE_TABLE: u32 = 0x0400;
    pub const AUDIT_LOG: u32 = 0x0800;
}

/// `DHCP_ATTRIB_ID`.
pub mod attribute_id {
    /// The server is not authorized in the directory.
    pub const IS_ROGUE: u32 = 1;
    pub const IS_DYNAMIC_BOOTP: u32 = 2;
    pub const IS_DOMAIN_MEMBER: u32 = 3;
    pub const IS_BINDING_AWARE: u32 = 4;
    /// The caller is an administrator of the server.
    pub const IS_ADMINISTRATOR: u32 = 5;
    pub const RESTORE_STATUS: u32 = 6;
}

/// `FSM_STATE`: the state of a failover relationship.
pub mod failover_state {
    pub const NONE: u16 = 0;
    pub const INIT: u16 = 1;
    pub const STARTUP: u16 = 2;
    pub const NORMAL: u16 = 3;
    pub const COMMUNICATION_INTERRUPTED: u16 = 4;
    pub const PARTNER_DOWN: u16 = 5;
    pub const POTENTIAL_CONFLICT: u16 = 6;
    pub const CONFLICT_DONE: u16 = 7;
    pub const RESOLUTION_INTERRUPTED: u16 = 8;
    pub const RECOVER: u16 = 9;
    pub const RECOVER_WAIT: u16 = 10;
    pub const RECOVER_DONE: u16 = 11;
}

/// `DHCP_FAILOVER_MODE`.
pub mod failover_mode {
    pub const LOAD_BALANCE: u16 = 0;
    pub const HOT_STANDBY: u16 = 1;
}

/// `DHCP_POL_ATTR_TYPE`: what a condition of a policy looks at.
pub mod policy_attribute {
    pub const HARDWARE_ADDRESS: u16 = 0;
    pub const OPTION: u16 = 1;
    pub const SUB_OPTION: u16 = 2;
    pub const FQDN: u16 = 3;
    pub const FQDN_SINGLE_LABEL: u16 = 4;
}

/// `DHCP_POL_COMPARATOR`.
pub mod policy_operator {
    pub const EQUAL: u16 = 0;
    pub const NOT_EQUAL: u16 = 1;
    pub const BEGINS_WITH: u16 = 2;
    pub const NOT_BEGINS_WITH: u16 = 3;
    pub const ENDS_WITH: u16 = 4;
    pub const NOT_ENDS_WITH: u16 = 5;
}

/// `DHCP_POL_LOGIC_OPER`.
pub mod policy_logic {
    pub const OR: u16 = 0;
    pub const AND: u16 = 1;
}

/// The text of a string pointer, `None` for null and for an empty string.
pub(crate) fn text(string: Option<WideString>) -> Option<String> {
    string.map(|s| s.0).filter(|s| !s.is_empty())
}

pub(crate) fn wide(text: Option<&str>) -> Option<WideString> {
    text.map(WideString::from)
}

/// `DHCP_IP_ADDRESS` and `DHCP_IP_MASK`: an address as a number, its first octet the high one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub Ipv4Addr);

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Default for Address {
    fn default() -> Self {
        Self(Ipv4Addr::UNSPECIFIED)
    }
}

impl From<Ipv4Addr> for Address {
    fn from(address: Ipv4Addr) -> Self {
        Self(address)
    }
}

impl From<Address> for Ipv4Addr {
    fn from(address: Address) -> Self {
        address.0
    }
}

impl NdrType for Address {
    fn alignment(syntax: NdrSyntax) -> usize {
        u32::alignment(syntax)
    }
}

impl NdrEncode for Address {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        u32::from(self.0).encode_inline(e)
    }
}

impl NdrDecode for Address {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self(u32::decode_inline(d)?.into()))
    }
}

/// 100 ns units between 1601 and 1970.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;

ndr_struct! {
    /// `DATE_TIME`: a `FILETIME`, in UTC.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct DateTime {
        pub low: u32,
        pub high: u32,
    }
}

impl DateTime {
    /// A lease that has no end: `DHCP_DATE_TIME_INFINIT_*`.
    pub const INFINITE: Self = Self {
        low: 0xFFFF_FFFF,
        high: 0x7FFF_FFFF,
    };

    /// Units of 100 ns since 1601.
    pub fn from_ticks(ticks: u64) -> Self {
        let [a, b, c, d, high @ ..] = ticks.to_le_bytes();
        Self {
            low: u32::from_le_bytes([a, b, c, d]),
            high: u32::from_le_bytes(high),
        }
    }

    pub fn ticks(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }

    /// The time, or `None` when it has no value: zero, no end, or beyond what the system can hold.
    pub fn time(self) -> Option<SystemTime> {
        let ticks = self.ticks();
        if ticks == 0 || self == Self::INFINITE {
            return None;
        }
        let duration = |ticks: u64| {
            let nanoseconds = u32::try_from(ticks % TICKS_PER_SECOND * 100).unwrap_or_default();
            Duration::new(ticks / TICKS_PER_SECOND, nanoseconds)
        };
        match ticks.checked_sub(UNIX_EPOCH_TICKS) {
            Some(after) => SystemTime::UNIX_EPOCH.checked_add(duration(after)),
            None => SystemTime::UNIX_EPOCH.checked_sub(duration(UNIX_EPOCH_TICKS - ticks)),
        }
    }
}

impl From<SystemTime> for DateTime {
    /// Times that the format cannot hold become its first or its last one.
    fn from(time: SystemTime) -> Self {
        let ticks = |duration: Duration| u64::try_from(duration.as_nanos() / 100).unwrap_or(u64::MAX);
        let ticks = match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => UNIX_EPOCH_TICKS.saturating_add(ticks(after)),
            Err(before) => UNIX_EPOCH_TICKS.saturating_sub(ticks(before.duration())),
        };
        Self::from_ticks(ticks.min(Self::INFINITE.ticks() - 1))
    }
}

/// `DHCP_BINARY_DATA` and `DHCP_CLIENT_UID`.
pub type BinaryData = SizedArray<u8>;

ndr_struct! {
    /// `DHCP_HOST_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct HostInfo {
        pub address: Address,
        pub netbios_name: Option<WideString>,
        pub host_name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DHCP_SUBNET_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SubnetInfo {
        pub address: Address,
        pub mask: Address,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        /// Nobody uses it.
        pub primary_host: HostInfo,
        /// See [`subnet_state`].
        pub state: NdrEnum,
    }
}

ndr_struct! {
    /// `DHCP_IP_RANGE`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IpRange {
        pub start: Address,
        pub end: Address,
    }
}

ndr_struct! {
    /// `DHCP_BOOTP_IP_RANGE`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BootpIpRange {
        pub start: Address,
        pub end: Address,
        pub bootp_allocated: u32,
        pub max_bootp_allowed: u32,
    }
}

ndr_struct! {
    /// `DHCP_IP_RESERVATION_V4`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct IpReservation {
        pub address: Address,
        pub client: Option<BinaryData>,
        /// See [`client_type`].
        pub allowed_client_types: u8,
    }
}

ndr_struct! {
    /// `DHCP_IP_CLUSTER`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IpCluster {
        pub address: Address,
        pub mask: u32,
    }
}

ndr_union! {
    /// `DHCP_SUBNET_ELEMENT_UNION_V5`. The four types of ranges share one arm.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SubnetElementData: NdrEnum {
        0 => Range(Option<BootpIpRange>),
        1 => SecondaryHost(Option<HostInfo>),
        2 => Reservation(Option<IpReservation>),
        3 => Exclusion(Option<IpRange>),
        4 => Cluster(Option<IpCluster>),
    }
}

ndr_struct! {
    /// `DHCP_SUBNET_ELEMENT_DATA_V5`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SubnetElement {
        /// See [`element_type`].
        pub element_type: NdrEnum,
        pub data: SubnetElementData,
    }
}

ndr_struct! {
    /// `DWORD_DWORD`: the high half comes first, as in `dhcpsapi.h`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DwordDword {
        pub first: u32,
        pub second: u32,
    }
}

ndr_union! {
    /// `DHCP_OPTION_ELEMENT_UNION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OptionElementData: NdrEnum {
        0 => Byte(u8),
        1 => Word(u16),
        2 => Dword(u32),
        3 => DwordDword(DwordDword),
        4 => Address(Address),
        5 => Text(Option<WideString>),
        6 => Binary(BinaryData),
        7 => Encapsulated(BinaryData),
        8 => Ipv6Address(Option<WideString>),
    }
}

ndr_struct! {
    /// `DHCP_OPTION_DATA_ELEMENT`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OptionElement {
        /// The same as the discriminant of the data.
        pub option_type: NdrEnum,
        pub data: OptionElementData,
    }
}

/// `DHCP_OPTION_DATA`.
pub type OptionData = SizedArray<OptionElement>;

ndr_struct! {
    /// `DHCP_OPTION`: the definition of an option.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OptionInfo {
        pub id: u32,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        pub default_value: OptionData,
        /// 0 for one element, 1 for an array.
        pub option_type: NdrEnum,
    }
}

ndr_struct! {
    /// `DHCP_OPTION_VALUE`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OptionValue {
        pub id: u32,
        pub value: OptionData,
    }
}

ndr_struct! {
    /// `DHCP_RESERVED_SCOPE`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReservedScope {
        pub address: Address,
        pub subnet: Address,
    }
}

ndr_union! {
    /// `DHCP_OPTION_SCOPE_UNION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OptionScopeData: NdrEnum {
        0 => Default(()),
        1 => Global(()),
        2 => Subnet(Address),
        3 => Reserved(ReservedScope),
        4 => Multicast(Option<WideString>),
    }
}

ndr_struct! {
    /// `DHCP_OPTION_SCOPE_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OptionScopeInfo {
        /// The same as the discriminant of the data.
        pub scope_type: NdrEnum,
        pub data: OptionScopeData,
    }
}

ndr_union! {
    /// `DHCP_CLIENT_SEARCH_UNION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SearchData: NdrEnum {
        0 => Address(Address),
        1 => Hardware(BinaryData),
        2 => Name(Option<WideString>),
    }
}

ndr_struct! {
    /// `DHCP_SEARCH_INFO`: which lease.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SearchInfo {
        /// The same as the discriminant of the data.
        pub search_type: NdrEnum,
        pub data: SearchData,
    }
}

impl From<Ipv4Addr> for SearchInfo {
    fn from(address: Ipv4Addr) -> Self {
        Self {
            search_type: NdrEnum(0),
            data: SearchData::Address(address.into()),
        }
    }
}

ndr_struct! {
    /// `DHCP_CLIENT_INFO_V4`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClientInfoV4 {
        pub address: Address,
        pub mask: Address,
        pub client_id: BinaryData,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        pub expires: DateTime,
        pub owner: HostInfo,
        pub client_type: u8,
    }
}

ndr_struct! {
    /// `DHCP_CLIENT_INFO_V5`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClientInfoV5 {
        pub address: Address,
        pub mask: Address,
        pub client_id: BinaryData,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        pub expires: DateTime,
        pub owner: HostInfo,
        pub client_type: u8,
        pub address_state: u8,
    }
}

ndr_struct! {
    /// `DHCP_CLIENT_INFO_PB`: the lease of Windows Server 2012 and later.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClientInfoPb {
        pub address: Address,
        pub mask: Address,
        pub client_id: BinaryData,
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        pub expires: DateTime,
        pub owner: HostInfo,
        /// See [`client_type`].
        pub client_type: u8,
        pub address_state: u8,
        /// `QuarantineStatus`, of a feature that is gone.
        pub quarantine_status: NdrEnum,
        pub probation_ends: DateTime,
        pub quarantine_capable: u32,
        /// `FILTER_STATUS_*`.
        pub filter_status: u32,
        pub policy: Option<WideString>,
    }
}

ndr_struct! {
    /// `DHCP_SUPER_SCOPE_TABLE_ENTRY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SuperScopeEntry {
        pub subnet: Address,
        /// 0 for a scope outside of any superscope.
        pub number: u32,
        pub next: u32,
        pub name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DHCP_SERVER_CONFIG_INFO_V4`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServerConfig {
        pub api_protocol_support: u32,
        pub database_name: Option<WideString>,
        pub database_path: Option<WideString>,
        pub backup_path: Option<WideString>,
        /// In minutes.
        pub backup_interval: u32,
        pub database_logging: u32,
        pub restore: u32,
        /// In minutes.
        pub database_cleanup_interval: u32,
        pub debug: u32,
        /// How many times the server pings an address before it offers it, at most 5.
        pub ping_retries: u32,
        /// `generic boot file,server,boot file` strings, each with its terminator.
        pub boot_table: MemberArray<u16>,
        pub audit_log: u32,
    }
}

ndr_struct! {
    /// `SCOPE_MIB_INFO_V5`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ScopeMibInfo {
        pub subnet: Address,
        pub in_use: u32,
        pub free: u32,
        pub pending_offers: u32,
    }
}

ndr_struct! {
    /// `DHCP_MIB_INFO_V5`: the statistics of Windows Server 2008 R2 and later.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct MibInfo {
        pub discovers: u32,
        pub offers: u32,
        pub requests: u32,
        pub acks: u32,
        pub naks: u32,
        pub declines: u32,
        pub releases: u32,
        pub start_time: DateTime,
        /// The seven counters of quarantine, a feature that is gone.
        pub quarantine: [u32; 7],
        pub delayed_offers: u32,
        pub scopes_with_delayed_offers: u32,
        pub scopes: MemberArray<ScopeMibInfo>,
    }
}

ndr_struct! {
    /// The two `[out]` parameters of `R_DhcpGetVersion`. See [`ServerVersion::release`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ServerVersion {
        pub major: u32,
        pub minor: u32,
    }
}

impl ServerVersion {
    /// The first Windows Server with this version ([MS-DHCPM] note 32).
    pub fn release(self) -> Option<&'static str> {
        Some(match (self.major, self.minor) {
            (5, 0 | 5) => "Windows 2000 Server",
            (5, 6) => "Windows Server 2003",
            (5, 7) => "Windows Server 2008",
            (6, 1) => "Windows Server 2008 R2",
            (6, 2) => "Windows Server 2012",
            (6, 3) => "Windows Server 2012 R2",
            (10, 0) => "Windows Server 2016",
            _ => return None,
        })
    }
}

ndr_union! {
    /// The value of a [`ServerAttribute`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttributeData: u32 {
        1 => Bool(u32),
        2 => Number(u32),
    }
}

ndr_struct! {
    /// `DHCP_ATTRIB`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ServerAttribute {
        /// See [`attribute_id`].
        pub id: u32,
        pub attribute_type: u32,
        pub data: AttributeData,
    }
}

ndr_struct! {
    /// The `[out]` parameters of `R_DhcpAuditLogGetParams`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AuditLog {
        /// The folder on the server.
        pub folder: Option<WideString>,
        /// After how many events the server looks at the disk.
        pub disk_check_interval: u32,
        /// In megabytes.
        pub max_size: u32,
        /// In megabytes.
        pub min_space_on_disk: u32,
    }
}

ndr_struct! {
    /// `DHCP_BIND_ELEMENT`: a network connection of the server.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Binding {
        /// 1 when the binding cannot change.
        pub flags: u32,
        pub is_bound: u32,
        pub address: Address,
        pub subnet: Address,
        pub description: Option<WideString>,
        pub interface_id: MemberArray<u8>,
    }
}

ndr_struct! {
    /// `DHCP_CLASS_INFO`: a user class or a vendor class.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClassInfo {
        pub name: Option<WideString>,
        pub comment: Option<WideString>,
        /// The length of `data`.
        pub data_length: u32,
        pub is_vendor: u32,
        pub flags: u32,
        /// What the clients of the class send.
        pub data: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// An element of `DHCP_ALL_OPTION_VALUES`: the values of one user class and vendor class.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ClassOptionValues {
        pub class_name: Option<WideString>,
        pub vendor_name: Option<WideString>,
        pub is_vendor: u32,
        pub values: Option<SizedArray<OptionValue>>,
    }
}

ndr_struct! {
    /// `DHCP_ALL_OPTION_VALUES`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AllOptionValues {
        pub flags: u32,
        pub options: MemberArray<ClassOptionValues>,
    }
}

pub(crate) const MAX_PATTERN: usize = 255;

ndr_struct! {
    /// `DHCP_ADDR_PATTERN`: a hardware address, or the first octets of some.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub struct AddressPattern {
        pub match_hardware_type: u32,
        pub hardware_type: u8,
        pub is_wildcard: u32,
        /// How many octets of `pattern` count.
        pub length: u8,
        pub pattern: [u8; MAX_PATTERN],
    }
}

impl Default for AddressPattern {
    fn default() -> Self {
        Self {
            match_hardware_type: 0,
            hardware_type: 0,
            is_wildcard: 0,
            length: 0,
            pattern: [0; MAX_PATTERN],
        }
    }
}

ndr_struct! {
    /// `DHCP_FILTER_ADD_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FilterAddInfo {
        pub pattern: AddressPattern,
        pub comment: Option<WideString>,
        /// 0 for the list that denies, 1 for the one that allows.
        pub list: NdrEnum,
    }
}

ndr_struct! {
    /// `DHCP_FILTER_GLOBAL_INFO`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FilterGlobalInfo {
        pub enforce_allow_list: u32,
        pub enforce_deny_list: u32,
    }
}

ndr_struct! {
    /// `DHCP_FILTER_RECORD`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FilterRecord {
        pub pattern: AddressPattern,
        pub comment: Option<WideString>,
    }
}

ndr_struct! {
    /// `DHCP_FAILOVER_RELATIONSHIP`. The server gives the shared secret to its administrators.
    #[derive(Clone, PartialEq, Eq, Default)]
    pub struct FailoverRelationshipInfo {
        pub primary_server: Address,
        pub secondary_server: Address,
        /// See [`failover_mode`].
        pub mode: NdrEnum,
        /// 0 when the server that answers is the primary one, 1 for the secondary.
        pub server_type: NdrEnum,
        /// See [`failover_state`].
        pub state: NdrEnum,
        pub previous_state: NdrEnum,
        /// In seconds.
        pub maximum_client_lead_time: u32,
        /// In seconds.
        pub safe_period: u32,
        pub name: Option<WideString>,
        pub primary_server_name: Option<WideString>,
        pub secondary_server_name: Option<WideString>,
        pub scopes: Option<SizedArray<Address>>,
        pub percentage: u8,
        pub shared_secret: Option<WideString>,
    }
}

impl fmt::Debug for FailoverRelationshipInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailoverRelationshipInfo")
            .field("name", &self.name)
            .field("primary_server", &self.primary_server)
            .field("secondary_server", &self.secondary_server)
            .field("mode", &self.mode)
            .field("state", &self.state)
            .field("scopes", &self.scopes)
            .field("has_shared_secret", &self.shared_secret.is_some())
            .finish_non_exhaustive()
    }
}

ndr_struct! {
    /// `DHCP_FAILOVER_STATISTICS`: the addresses of a scope, in all and for each partner.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FailoverStatistics {
        pub addresses: u32,
        pub free: u32,
        pub in_use: u32,
        pub partner_free: u32,
        pub this_free: u32,
        pub partner_in_use: u32,
        pub this_in_use: u32,
    }
}

ndr_struct! {
    /// `DHCP_POL_COND`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PolicyConditionInfo {
        /// The index of the expression that has this condition.
        pub parent: u32,
        /// See [`policy_attribute`].
        pub attribute: NdrEnum,
        pub option_id: u32,
        pub sub_option_id: u32,
        pub vendor_name: Option<WideString>,
        /// See [`policy_operator`].
        pub operator: NdrEnum,
        pub value: Option<Vec<u8>>,
        /// The length of `value`.
        pub value_length: u32,
    }
}

ndr_struct! {
    /// `DHCP_POL_EXPR`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PolicyExpression {
        /// The index of the expression around this one, 0 for the first one itself.
        pub parent: u32,
        /// See [`policy_logic`].
        pub operator: NdrEnum,
    }
}

ndr_struct! {
    /// `DHCP_POLICY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PolicyInfo {
        pub name: Option<WideString>,
        pub is_global: u32,
        pub subnet: Address,
        pub processing_order: u32,
        pub conditions: Option<SizedArray<PolicyConditionInfo>>,
        pub expressions: Option<SizedArray<PolicyExpression>>,
        pub ranges: Option<SizedArray<IpRange>>,
        pub description: Option<WideString>,
        pub enabled: u32,
    }
}
