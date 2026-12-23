//! The NDR structures of [MS-DNSP] 2.2 that the calls of this crate use, and their constants.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironmsrpc_core::{DecodeError, DecodeResult, Uuid};
use ironmsrpc_ndr::{NdrEnum, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

use crate::records::{DnsRecord, RecordData, record_type};
use crate::text::DnsText;

/// `DnsServer` v5.0.
pub const DNSSERVER: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x50AB_C2A4,
        0x574D,
        0x40B3,
        [0x9D, 0x66, 0xEE, 0x4F, 0xD5, 0xFB, 0xA0, 0x76],
    ),
    5,
    0,
);
/// The well-known named pipe. Windows Server 2008 and later serve the interface over TCP only, at the port that the
/// endpoint mapper gives.
pub const PIPE: &str = "DNSSERVER";

/// `DNS_CLIENT_VERSION_LONGHORN`: the structures of Windows Server 2008 and later.
pub const CLIENT_VERSION_LONGHORN: u32 = 0x0007_0000;

/// The error codes of the calls: Win32 errors, those of DNS among them ([MS-ERREF] 2.2).
///
/// [MS-ERREF]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/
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
        ACCESS_DENIED = 5 => "ERROR_ACCESS_DENIED";
        NOT_SUPPORTED = 50 => "ERROR_NOT_SUPPORTED";
        INVALID_PARAMETER = 87 => "ERROR_INVALID_PARAMETER";
        /// More nodes follow.
        MORE_DATA = 234 => "ERROR_MORE_DATA";
        INVALID_TYPE = 9551 => "DNS_ERROR_INVALID_TYPE";
        INVALID_IP_ADDRESS = 9552 => "DNS_ERROR_INVALID_IP_ADDRESS";
        INVALID_PROPERTY = 9553 => "DNS_ERROR_INVALID_PROPERTY";
        TRY_AGAIN_LATER = 9554 => "DNS_ERROR_TRY_AGAIN_LATER";
        NOT_UNIQUE = 9555 => "DNS_ERROR_NOT_UNIQUE";
        NON_RFC_NAME = 9556 => "DNS_ERROR_NON_RFC_NAME";
        INVALID_NAME_CHAR = 9560 => "DNS_ERROR_INVALID_NAME_CHAR";
        NUMERIC_NAME = 9561 => "DNS_ERROR_NUMERIC_NAME";
        NOT_ALLOWED_ON_ROOT_SERVER = 9562 => "DNS_ERROR_NOT_ALLOWED_ON_ROOT_SERVER";
        NOT_ALLOWED_UNDER_DELEGATION = 9563 => "DNS_ERROR_NOT_ALLOWED_UNDER_DELEGATION";
        CANNOT_FIND_ROOT_HINTS = 9564 => "DNS_ERROR_CANNOT_FIND_ROOT_HINTS";
        INCONSISTENT_ROOT_HINTS = 9565 => "DNS_ERROR_INCONSISTENT_ROOT_HINTS";
        DWORD_VALUE_TOO_SMALL = 9566 => "DNS_ERROR_DWORD_VALUE_TOO_SMALL";
        DWORD_VALUE_TOO_LARGE = 9567 => "DNS_ERROR_DWORD_VALUE_TOO_LARGE";
        BACKGROUND_LOADING = 9568 => "DNS_ERROR_BACKGROUND_LOADING";
        NOT_ALLOWED_ON_RODC = 9569 => "DNS_ERROR_NOT_ALLOWED_ON_RODC";
        ADDRESS_REQUIRED = 9573 => "DNS_ERROR_ADDRESS_REQUIRED";
        ZONE_DOES_NOT_EXIST = 9601 => "DNS_ERROR_ZONE_DOES_NOT_EXIST";
        NO_ZONE_INFO = 9602 => "DNS_ERROR_NO_ZONE_INFO";
        INVALID_ZONE_OPERATION = 9603 => "DNS_ERROR_INVALID_ZONE_OPERATION";
        ZONE_CONFIGURATION_ERROR = 9604 => "DNS_ERROR_ZONE_CONFIGURATION_ERROR";
        ZONE_HAS_NO_SOA_RECORD = 9605 => "DNS_ERROR_ZONE_HAS_NO_SOA_RECORD";
        ZONE_HAS_NO_NS_RECORDS = 9606 => "DNS_ERROR_ZONE_HAS_NO_NS_RECORDS";
        ZONE_LOCKED = 9607 => "DNS_ERROR_ZONE_LOCKED";
        ZONE_CREATION_FAILED = 9608 => "DNS_ERROR_ZONE_CREATION_FAILED";
        ZONE_ALREADY_EXISTS = 9609 => "DNS_ERROR_ZONE_ALREADY_EXISTS";
        AUTOZONE_ALREADY_EXISTS = 9610 => "DNS_ERROR_AUTOZONE_ALREADY_EXISTS";
        INVALID_ZONE_TYPE = 9611 => "DNS_ERROR_INVALID_ZONE_TYPE";
        SECONDARY_REQUIRES_MASTER_IP = 9612 => "DNS_ERROR_SECONDARY_REQUIRES_MASTER_IP";
        ZONE_NOT_SECONDARY = 9613 => "DNS_ERROR_ZONE_NOT_SECONDARY";
        NEED_SECONDARY_ADDRESSES = 9614 => "DNS_ERROR_NEED_SECONDARY_ADDRESSES";
        WINS_INIT_FAILED = 9615 => "DNS_ERROR_WINS_INIT_FAILED";
        NEED_WINS_SERVERS = 9616 => "DNS_ERROR_NEED_WINS_SERVERS";
        NBSTAT_INIT_FAILED = 9617 => "DNS_ERROR_NBSTAT_INIT_FAILED";
        SOA_DELETE_INVALID = 9618 => "DNS_ERROR_SOA_DELETE_INVALID";
        FORWARDER_ALREADY_EXISTS = 9619 => "DNS_ERROR_FORWARDER_ALREADY_EXISTS";
        ZONE_REQUIRES_MASTER_IP = 9620 => "DNS_ERROR_ZONE_REQUIRES_MASTER_IP";
        ZONE_IS_SHUTDOWN = 9621 => "DNS_ERROR_ZONE_IS_SHUTDOWN";
        PRIMARY_REQUIRES_DATAFILE = 9651 => "DNS_ERROR_PRIMARY_REQUIRES_DATAFILE";
        INVALID_DATAFILE_NAME = 9652 => "DNS_ERROR_INVALID_DATAFILE_NAME";
        DATAFILE_OPEN_FAILURE = 9653 => "DNS_ERROR_DATAFILE_OPEN_FAILURE";
        FILE_WRITEBACK_FAILED = 9654 => "DNS_ERROR_FILE_WRITEBACK_FAILED";
        DATAFILE_PARSING = 9655 => "DNS_ERROR_DATAFILE_PARSING";
        RECORD_DOES_NOT_EXIST = 9701 => "DNS_ERROR_RECORD_DOES_NOT_EXIST";
        RECORD_FORMAT = 9702 => "DNS_ERROR_RECORD_FORMAT";
        NODE_CREATION_FAILED = 9703 => "DNS_ERROR_NODE_CREATION_FAILED";
        UNKNOWN_RECORD_TYPE = 9704 => "DNS_ERROR_UNKNOWN_RECORD_TYPE";
        RECORD_TIMED_OUT = 9705 => "DNS_ERROR_RECORD_TIMED_OUT";
        NAME_NOT_IN_ZONE = 9706 => "DNS_ERROR_NAME_NOT_IN_ZONE";
        CNAME_LOOP = 9707 => "DNS_ERROR_CNAME_LOOP";
        NODE_IS_CNAME = 9708 => "DNS_ERROR_NODE_IS_CNAME";
        CNAME_COLLISION = 9709 => "DNS_ERROR_CNAME_COLLISION";
        RECORD_ONLY_AT_ZONE_ROOT = 9710 => "DNS_ERROR_RECORD_ONLY_AT_ZONE_ROOT";
        RECORD_ALREADY_EXISTS = 9711 => "DNS_ERROR_RECORD_ALREADY_EXISTS";
        SECONDARY_DATA = 9712 => "DNS_ERROR_SECONDARY_DATA";
        NO_CREATE_CACHE_DATA = 9713 => "DNS_ERROR_NO_CREATE_CACHE_DATA";
        NAME_DOES_NOT_EXIST = 9714 => "DNS_ERROR_NAME_DOES_NOT_EXIST";
        PTR_CREATE_FAILED = 9715 => "DNS_WARNING_PTR_CREATE_FAILED";
        DOMAIN_UNDELETED = 9716 => "DNS_WARNING_DOMAIN_UNDELETED";
        DS_UNAVAILABLE = 9717 => "DNS_ERROR_DS_UNAVAILABLE";
        DS_ZONE_ALREADY_EXISTS = 9718 => "DNS_ERROR_DS_ZONE_ALREADY_EXISTS";
        NO_BOOTFILE_IF_DS_ZONE = 9719 => "DNS_ERROR_NO_BOOTFILE_IF_DS_ZONE";
        DP_DOES_NOT_EXIST = 9901 => "DNS_ERROR_DP_DOES_NOT_EXIST";
        DP_ALREADY_EXISTS = 9902 => "DNS_ERROR_DP_ALREADY_EXISTS";
        DP_NOT_ENLISTED = 9903 => "DNS_ERROR_DP_NOT_ENLISTED";
        DP_ALREADY_ENLISTED = 9904 => "DNS_ERROR_DP_ALREADY_ENLISTED";
        DP_NOT_AVAILABLE = 9905 => "DNS_ERROR_DP_NOT_AVAILABLE";
        DP_FSMO_ERROR = 9906 => "DNS_ERROR_DP_FSMO_ERROR";
    }
}

/// `DNS_ZONE_TYPE` ([MS-DNSP] 2.2.5.1.1).
pub mod zone_type {
    pub const CACHE: u32 = 0;
    pub const PRIMARY: u32 = 1;
    pub const SECONDARY: u32 = 2;
    pub const STUB: u32 = 3;
    pub const FORWARDER: u32 = 4;
    pub const SECONDARY_CACHE: u32 = 5;
}

/// `DNS_RPC_ZONE_FLAGS` ([MS-DNSP] 2.2.5.2.2).
pub mod zone_flags {
    pub const PAUSED: u32 = 0x0001;
    pub const SHUTDOWN: u32 = 0x0002;
    pub const REVERSE: u32 = 0x0004;
    pub const AUTO_CREATED: u32 = 0x0008;
    pub const DS_INTEGRATED: u32 = 0x0010;
    pub const AGING: u32 = 0x0020;
    /// Two bits with a value of [`dynamic_update`](super::dynamic_update).
    pub const UPDATE_MASK: u32 = 0x00C0;
    pub const UPDATE_SHIFT: u32 = 6;
    pub const READ_ONLY: u32 = 0x0100;
}

/// `DNS_ZONE_UPDATE` ([MS-DNSP] 2.2.6.1.1): the dynamic updates that a zone takes.
pub mod dynamic_update {
    pub const OFF: u32 = 0;
    pub const UNSECURE: u32 = 1;
    pub const SECURE: u32 = 2;
}

/// `ZONE_REQUEST_FILTERS` ([MS-DNSP] 2.2.5.1.4): the zones to list, by type, by direction, by storage and by
/// directory partition. A group without a bit does not restrict.
pub mod zone_filter {
    pub const PRIMARY: u32 = 0x0001;
    pub const SECONDARY: u32 = 0x0002;
    pub const CACHE: u32 = 0x0004;
    pub const AUTO: u32 = 0x0008;
    pub const FORWARD: u32 = 0x0010;
    pub const REVERSE: u32 = 0x0020;
    pub const FORWARDER: u32 = 0x0040;
    pub const STUB: u32 = 0x0080;
    pub const DS: u32 = 0x0100;
    pub const NON_DS: u32 = 0x0200;
    pub const DOMAIN_PARTITION: u32 = 0x0400;
    pub const FOREST_PARTITION: u32 = 0x0800;
    pub const CUSTOM_PARTITION: u32 = 0x1000;
    pub const LEGACY_PARTITION: u32 = 0x2000;
    /// The zones that an administrator made: no cache and no zones that the server creates by itself.
    pub const CONFIGURED: u32 = PRIMARY | SECONDARY | FORWARDER | STUB;
}

/// `DNS_RPC_DP_FLAGS` ([MS-DNSP] 2.2.7.1.1): the directory partition of a zone.
pub mod partition_flags {
    pub const AUTO_CREATED: u32 = 0x01;
    pub const LEGACY: u32 = 0x02;
    pub const DOMAIN_DEFAULT: u32 = 0x04;
    pub const FOREST_DEFAULT: u32 = 0x08;
    pub const ENLISTED: u32 = 0x10;
    pub const DELETED: u32 = 0x20;
}

/// `TRUSTPOINT_STATE`.
pub mod trust_point_state {
    pub const INITIALIZED: u16 = 0;
    pub const DS_PENDING: u16 = 1;
    pub const ACTIVE: u16 = 2;
    pub const DELETE_PENDING: u16 = 3;
    pub const DELETED: u16 = 4;
}

/// `TRUSTANCHOR_STATE`.
pub mod trust_anchor_state {
    pub const INITIALIZED: u16 = 0;
    pub const DS_PENDING: u16 = 1;
    pub const DS_INVALID: u16 = 2;
    pub const ADD_PENDING: u16 = 3;
    pub const VALID: u16 = 4;
    pub const MISSING: u16 = 5;
    pub const REVOKED: u16 = 6;
    pub const DELETED: u16 = 7;
}

/// `DNS_RPC_TYPEID` ([MS-DNSP] 2.2.1.1.1): those of [`DnsData`].
pub mod type_id {
    pub const NULL: u32 = 0;
    pub const DWORD: u32 = 1;
    pub const LPSTR: u32 = 2;
    pub const LPWSTR: u32 = 3;
    pub const IPARRAY: u32 = 4;
    pub const NAME_AND_PARAM: u32 = 15;
    pub const ZONE: u32 = 21;
    pub const ZONE_LIST: u32 = 27;
    pub const ENUM_ZONES_FILTER: u32 = 33;
    pub const ADDRARRAY: u32 = 34;
    pub const SERVER_INFO: u32 = 35;
    pub const ZONE_INFO: u32 = 36;
    pub const ZONE_CREATE: u32 = 40;
    pub const UTF8_STRING_LIST: u32 = 43;
    pub const TRUST_POINT_LIST: u32 = 49;
    pub const TRUST_ANCHOR_LIST: u32 = 50;
}

ndr_struct! {
    /// `IP4_ARRAY`: IPv4 addresses, as Windows Server 2003 sends them.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Ip4Array {
        pub count: u32,
        /// The addresses in network byte order: the first octet is the low one.
        pub addresses: Vec<u32>,
    }
}

impl Ip4Array {
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.addresses
            .iter()
            .map(|a| IpAddr::V4(Ipv4Addr::from(a.to_le_bytes())))
            .collect()
    }
}

ndr_struct! {
    /// `DNS_ADDR`: an address with its port, in the layout of a socket address.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DnsAddress {
        /// `MaxSa`: the family, the port, then the address at an offset that depends on the family.
        pub socket_address: [u8; 32],
        /// `DnsAddrUserDword`: the length of the socket address, the length of a subnet, flags.
        pub user: [u32; 8],
    }
}

const FAMILY_IPV4: u16 = 2;
const FAMILY_IPV6: u16 = 0x17;

impl DnsAddress {
    /// The address, or `None` when the family is neither IPv4 nor IPv6.
    pub fn ip(&self) -> Option<IpAddr> {
        let [f0, f1, _, _, v4 @ .., _, _, _, _, _, _, _, _] = &self.socket_address;
        match u16::from_le_bytes([*f0, *f1]) {
            FAMILY_IPV4 => {
                let octets = v4.first_chunk::<4>()?;
                Some(IpAddr::V4(Ipv4Addr::from(*octets)))
            }
            FAMILY_IPV6 => {
                let octets = v4.last_chunk::<16>()?;
                Some(IpAddr::V6(Ipv6Addr::from(*octets)))
            }
            _ => None,
        }
    }
}

impl From<IpAddr> for DnsAddress {
    fn from(ip: IpAddr) -> Self {
        let mut bytes = Vec::with_capacity(32);
        let length = match ip {
            IpAddr::V4(ip) => {
                bytes.extend(FAMILY_IPV4.to_le_bytes());
                bytes.extend([0; 2]);
                bytes.extend(ip.octets());
                16
            }
            IpAddr::V6(ip) => {
                bytes.extend(FAMILY_IPV6.to_le_bytes());
                bytes.extend([0; 6]);
                bytes.extend(ip.octets());
                28
            }
        };
        let mut address = Self::default();
        for (to, from) in address.socket_address.iter_mut().zip(bytes) {
            *to = from;
        }
        let [first, ..] = &mut address.user;
        *first = length;
        address
    }
}

ndr_struct! {
    /// `DNS_ADDR_ARRAY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DnsAddressArray {
        pub max_count: u32,
        pub count: u32,
        pub tag: u32,
        /// The family of the addresses, 0 for any.
        pub family: u16,
        pub reserved: u16,
        pub flags: u32,
        pub match_flag: u32,
        pub reserved1: u32,
        pub reserved2: u32,
        pub addresses: Vec<DnsAddress>,
    }
}

impl DnsAddressArray {
    /// An array of these addresses. The counts stay in 32 bits: no caller has more addresses.
    pub fn new(addresses: &[IpAddr]) -> Self {
        let count = u32::try_from(addresses.len()).unwrap_or(u32::MAX);
        Self {
            max_count: count,
            count,
            addresses: addresses.iter().copied().map(DnsAddress::from).collect(),
            ..Self::default()
        }
    }

    /// The addresses of the families it knows.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.addresses.iter().filter_map(DnsAddress::ip).collect()
    }
}

ndr_struct! {
    /// `DNS_RPC_UTF8_STRING_LIST`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TextList {
        pub count: u32,
        pub strings: Vec<Option<DnsText>>,
    }
}

ndr_struct! {
    /// `DNS_RPC_NAME_AND_PARAM`: the name of a property or a node, and a number.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct NameAndParam {
        pub param: u32,
        pub name: Option<DnsText>,
    }
}

ndr_struct! {
    /// `DNS_RPC_ZONE_DOTNET`: a zone in a list.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Zone {
        pub structure_version: u32,
        pub reserved: u32,
        pub zone_name: Option<WideString>,
        /// See [`zone_flags`].
        pub flags: u32,
        /// See [`zone_type`].
        pub zone_type: u8,
        /// The version of the RPC structures of the server.
        pub version: u8,
        /// See [`partition_flags`].
        pub partition_flags: u32,
        /// The DNS name of the directory partition with the zone.
        pub partition: Option<DnsText>,
    }
}

impl Zone {
    pub fn name(&self) -> &str {
        self.zone_name.as_ref().map(|name| name.0.as_str()).unwrap_or_default()
    }

    pub fn is_paused(&self) -> bool {
        self.flags & zone_flags::PAUSED != 0
    }

    pub fn is_reverse(&self) -> bool {
        self.flags & zone_flags::REVERSE != 0
    }

    pub fn is_auto_created(&self) -> bool {
        self.flags & zone_flags::AUTO_CREATED != 0
    }

    pub fn is_ds_integrated(&self) -> bool {
        self.flags & zone_flags::DS_INTEGRATED != 0
    }

    pub fn is_read_only(&self) -> bool {
        self.flags & zone_flags::READ_ONLY != 0
    }

    /// A value of [`dynamic_update`].
    pub fn dynamic_update(&self) -> u32 {
        (self.flags & zone_flags::UPDATE_MASK) >> zone_flags::UPDATE_SHIFT
    }
}

ndr_struct! {
    /// `DNS_RPC_ZONE_LIST_DOTNET`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ZoneList {
        pub structure_version: u32,
        pub reserved: u32,
        pub count: u32,
        pub zones: Vec<Option<Zone>>,
    }
}

ndr_struct! {
    /// `DNS_RPC_ENUM_ZONES_FILTER`: which zones `EnumZones2` lists.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ZoneFilter {
        pub structure_version: u32,
        pub reserved: u32,
        /// See [`zone_filter`].
        pub filter: u32,
        /// The DNS name of a directory partition, for [`zone_filter::CUSTOM_PARTITION`].
        pub partition: Option<DnsText>,
        /// Reserved for future use.
        pub query: Option<DnsText>,
        pub reserved_strings: [Option<DnsText>; 6],
    }
}

impl ZoneFilter {
    /// The zones that match `filter`, a combination of [`zone_filter`].
    pub fn new(filter: u32) -> Self {
        Self {
            structure_version: 1,
            filter,
            ..Self::default()
        }
    }

    /// Only the zones of the directory partition of that DNS name.
    #[must_use]
    pub fn with_partition(mut self, partition: impl Into<DnsText>) -> Self {
        self.filter |= zone_filter::CUSTOM_PARTITION;
        self.partition = Some(partition.into());
        self
    }
}

ndr_struct! {
    /// `DNS_RPC_ZONE_INFO_LONGHORN`: the settings and the state of a zone.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ZoneInfo {
        pub structure_version: u32,
        pub reserved: u32,
        pub zone_name: Option<DnsText>,
        /// See [`zone_type`].
        pub zone_type: u32,
        pub is_reverse: u32,
        /// See [`dynamic_update`].
        pub allow_update: u32,
        pub is_paused: u32,
        pub is_shutdown: u32,
        pub is_auto_created: u32,
        /// The zone is in the directory.
        pub use_database: u32,
        pub data_file: Option<DnsText>,
        pub masters: Option<DnsAddressArray>,
        /// Who may transfer the zone: 0 anybody, 1 its name servers, 2 the secondaries of the list, 3 nobody.
        pub secure_secondaries: u32,
        /// Who hears of changes: 0 nobody, 1 all secondaries, 2 the servers of the list.
        pub notify_level: u32,
        pub secondaries: Option<DnsAddressArray>,
        pub notify: Option<DnsAddressArray>,
        pub use_wins: u32,
        pub use_nbstat: u32,
        pub aging: u32,
        /// In hours.
        pub no_refresh_interval: u32,
        /// In hours.
        pub refresh_interval: u32,
        /// In hours since 1601.
        pub available_for_scavenging: u32,
        pub scavenge_servers: Option<DnsAddressArray>,
        pub forwarder_timeout: u32,
        pub is_forwarder_slave: u32,
        pub local_masters: Option<DnsAddressArray>,
        /// See [`partition_flags`].
        pub partition_flags: u32,
        pub partition: Option<DnsText>,
        /// The distinguished name of the zone in the directory.
        pub zone_dn: Option<WideString>,
        /// A time stamp, as the other two times: by the specification, in hours since 1601.
        pub last_successful_soa_check: u32,
        pub last_successful_transfer: u32,
        pub is_queued_for_background_load: u32,
        pub is_background_load_in_progress: u32,
        pub is_read_only: u32,
        pub last_transfer_attempt: u32,
        /// A Win32 error.
        pub last_transfer_result: u32,
    }
}

ndr_struct! {
    /// `DNS_RPC_ZONE_CREATE_INFO_LONGHORN`. [`NewZone`](crate::NewZone) fills it in.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ZoneCreateInfo {
        pub structure_version: u32,
        pub reserved: u32,
        pub zone_name: Option<DnsText>,
        /// See [`zone_type`].
        pub zone_type: u32,
        /// See [`dynamic_update`].
        pub allow_update: u32,
        pub aging: u32,
        pub flags: u32,
        pub data_file: Option<DnsText>,
        pub is_ds_integrated: u32,
        pub load_existing: u32,
        pub admin: Option<DnsText>,
        pub masters: Option<DnsAddressArray>,
        pub secondaries: Option<DnsAddressArray>,
        pub secure_secondaries: u32,
        pub notify_level: u32,
        pub timeout: u32,
        pub recurse_after_forwarding: u32,
        /// See [`partition_flags`].
        pub partition_flags: u32,
        pub partition: Option<DnsText>,
        pub reserved_values: [u32; 32],
    }
}

ndr_struct! {
    /// `DNS_RPC_SERVER_INFO_LONGHORN`: the settings of the server.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServerInfo {
        pub structure_version: u32,
        pub reserved: u32,
        /// The version of Windows: major, minor, then the build in the high 16 bits.
        pub version: u32,
        pub boot_method: u8,
        pub is_admin_configured: u8,
        pub allow_update: u8,
        pub is_ds_available: u8,
        pub server_name: Option<DnsText>,
        pub ds_container: Option<WideString>,
        pub server_addresses: Option<DnsAddressArray>,
        pub listen_addresses: Option<DnsAddressArray>,
        pub forwarders: Option<DnsAddressArray>,
        pub log_filter: Option<DnsAddressArray>,
        pub log_file_path: Option<WideString>,
        pub domain_name: Option<DnsText>,
        pub forest_name: Option<DnsText>,
        pub domain_partition: Option<DnsText>,
        pub forest_partition: Option<DnsText>,
        pub extensions: [Option<DnsText>; 6],
        pub log_level: u32,
        pub debug_level: u32,
        pub forward_timeout: u32,
        pub rpc_protocol: u32,
        pub name_check_flag: u32,
        pub address_answer_limit: u32,
        pub recursion_retry: u32,
        pub recursion_timeout: u32,
        pub max_cache_ttl: u32,
        pub ds_polling_interval: u32,
        pub local_net_priority_net_mask: u32,
        pub scavenging_interval: u32,
        pub default_refresh_interval: u32,
        pub default_no_refresh_interval: u32,
        pub last_scavenge_time: u32,
        pub event_log_level: u32,
        pub log_file_max_size: u32,
        pub ds_forest_version: u32,
        pub ds_domain_version: u32,
        pub ds_dsa_version: u32,
        pub is_read_only_dc: u8,
        pub reserved_values: [u32; 3],
        pub auto_reverse_zones: u8,
        pub auto_cache_update: u8,
        pub recurse_after_forwarding: u8,
        pub forward_delegations: u8,
        pub no_recursion: u8,
        pub secure_responses: u8,
        pub round_robin: u8,
        pub local_net_priority: u8,
        pub bind_secondaries: u8,
        pub write_authority_ns: u8,
        pub strict_file_parsing: u8,
        pub loose_wildcarding: u8,
        pub default_aging_state: u8,
        pub reserved_flags: [u8; 15],
    }
}

ndr_struct! {
    /// `DNS_RPC_TRUST_POINT`: a name with trust anchors.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustPoint {
        pub structure_version: u32,
        pub reserved: u32,
        pub trust_point_name: Option<DnsText>,
        /// See [`trust_point_state`].
        pub state: NdrEnum,
        /// In units of 100 ns since 1601, as the other times.
        pub last_active_refresh: i64,
        pub next_active_refresh: i64,
        pub last_successful_active_refresh: i64,
        /// A Win32 error.
        pub last_active_refresh_result: u32,
        pub reserved1: u32,
    }
}

ndr_struct! {
    /// `DNS_RPC_TRUST_POINT_LIST`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustPointList {
        pub structure_version: u32,
        pub reserved: u32,
        pub count: u32,
        pub trust_points: Vec<Option<TrustPoint>>,
    }
}

ndr_struct! {
    /// `DNS_RPC_TRUST_ANCHOR`: a key, or the digest of one, that a trust point accepts.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustAnchor {
        pub structure_version: u32,
        pub reserved: u32,
        /// [`record_type::DNSKEY`] or [`record_type::DS`].
        pub anchor_type: u16,
        pub key_tag: u16,
        pub data_length: u16,
        /// See [`trust_anchor_state`].
        pub state: NdrEnum,
        /// In units of 100 ns since 1601.
        pub entered_state: i64,
        /// In units of 100 ns since 1601.
        pub next_state: i64,
        pub reserved1: u32,
        /// The data of a record of that type.
        pub data: Vec<u8>,
    }
}

impl TrustAnchor {
    /// The key or the digest.
    pub fn record(&self) -> RecordData {
        match self.anchor_type {
            record_type::DNSKEY | record_type::DS => RecordData::decode(self.anchor_type, 0, &self.data),
            _ => RecordData::Raw(self.data.clone()),
        }
    }
}

ndr_struct! {
    /// `DNS_RPC_TRUST_ANCHOR_LIST`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustAnchorList {
        pub structure_version: u32,
        pub reserved: u32,
        pub count: u32,
        pub trust_anchors: Vec<Option<TrustAnchor>>,
    }
}

ndr_struct! {
    /// `DNS_RPC_RECORD` as a parameter: the header that a buffer packs is an NDR structure there.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub(crate) struct RpcRecord {
        pub(crate) data_length: u16,
        pub(crate) record_type: u16,
        pub(crate) flags: u32,
        pub(crate) serial: u32,
        pub(crate) ttl: u32,
        pub(crate) time_stamp: u32,
        pub(crate) reserved: u32,
        pub(crate) data: Vec<u8>,
    }
}

impl RpcRecord {
    pub(crate) fn from_record(record: &DnsRecord) -> ironmsrpc_core::EncodeResult<Self> {
        let data = record.encode_data()?;
        Ok(Self {
            data_length: ironmsrpc_core::len_u16("DNS_RPC_RECORD", "wDataLength", data.len())?,
            record_type: record.record_type,
            flags: record.flags,
            serial: record.serial,
            ttl: record.ttl,
            time_stamp: record.time_stamp,
            reserved: record.reserved,
            data,
        })
    }

    pub(crate) fn into_record(self) -> DecodeResult<DnsRecord> {
        check_count("DNS_RPC_RECORD", self.data_length.into(), self.data.len())?;
        Ok(DnsRecord {
            record_type: self.record_type,
            flags: self.flags,
            serial: self.serial,
            ttl: self.ttl,
            time_stamp: self.time_stamp,
            reserved: self.reserved,
            data: RecordData::decode(self.record_type, self.flags, &self.data),
        })
    }
}

ndr_union! {
    /// The arms of `DNSSRV_RPC_UNION` that the calls of this crate use.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DnsData: u32 {
        0 => Null(Option<u8>),
        1 => Dword(u32),
        2 => Text(Option<DnsText>),
        3 => WideText(Option<WideString>),
        4 => Ip4Array(Option<Ip4Array>),
        15 => NameAndParam(Option<NameAndParam>),
        21 => Zone(Option<Zone>),
        27 => ZoneList(Option<ZoneList>),
        33 => ZoneFilter(Option<ZoneFilter>),
        34 => Addresses(Option<DnsAddressArray>),
        35 => ServerInfo(Option<Box<ServerInfo>>),
        36 => ZoneInfo(Option<Box<ZoneInfo>>),
        40 => ZoneCreate(Option<Box<ZoneCreateInfo>>),
        43 => TextList(Option<TextList>),
        49 => TrustPoints(Option<TrustPointList>),
        50 => TrustAnchors(Option<TrustAnchorList>),
    }
}

impl Default for DnsData {
    fn default() -> Self {
        Self::Null(None)
    }
}

/// Checks a count from the wire against the array it counts.
pub(crate) fn check_count(name: &'static str, count: u32, actual: usize) -> DecodeResult<()> {
    if usize::try_from(count).ok() == Some(actual) {
        Ok(())
    } else {
        Err(DecodeError::invalid_field(
            name,
            "count",
            format!("{count} for an array of {actual}"),
        ))
    }
}

fn check_addresses<'a>(arrays: impl IntoIterator<Item = &'a Option<DnsAddressArray>>) -> DecodeResult<()> {
    arrays
        .into_iter()
        .flatten()
        .try_for_each(|array| check_count("DNS_ADDR_ARRAY", array.count, array.addresses.len()))
}

impl DnsData {
    /// The type ID of the data, see [`type_id`].
    pub fn type_id(&self) -> u32 {
        match self {
            Self::Null(_) => type_id::NULL,
            Self::Dword(_) => type_id::DWORD,
            Self::Text(_) => type_id::LPSTR,
            Self::WideText(_) => type_id::LPWSTR,
            Self::Ip4Array(_) => type_id::IPARRAY,
            Self::NameAndParam(_) => type_id::NAME_AND_PARAM,
            Self::Zone(_) => type_id::ZONE,
            Self::ZoneList(_) => type_id::ZONE_LIST,
            Self::ZoneFilter(_) => type_id::ENUM_ZONES_FILTER,
            Self::Addresses(_) => type_id::ADDRARRAY,
            Self::ServerInfo(_) => type_id::SERVER_INFO,
            Self::ZoneInfo(_) => type_id::ZONE_INFO,
            Self::ZoneCreate(_) => type_id::ZONE_CREATE,
            Self::TextList(_) => type_id::UTF8_STRING_LIST,
            Self::TrustPoints(_) => type_id::TRUST_POINT_LIST,
            Self::TrustAnchors(_) => type_id::TRUST_ANCHOR_LIST,
        }
    }

    /// Whether the union has an arm for this type ID here.
    pub(crate) fn is_known(id: u32) -> bool {
        matches!(id, 0..=4 | 15 | 21 | 27 | 33..=36 | 40 | 43 | 49 | 50)
    }

    /// The counts next to the arrays, which NDR does not compare.
    pub(crate) fn check(&self) -> DecodeResult<()> {
        match self {
            Self::Ip4Array(Some(array)) => check_count("IP4_ARRAY", array.count, array.addresses.len()),
            Self::Addresses(array) => check_addresses([array]),
            Self::ZoneList(Some(list)) => check_count("DNS_RPC_ZONE_LIST", list.count, list.zones.len()),
            Self::TextList(Some(list)) => check_count("DNS_RPC_UTF8_STRING_LIST", list.count, list.strings.len()),
            Self::ServerInfo(Some(info)) => check_addresses([
                &info.server_addresses,
                &info.listen_addresses,
                &info.forwarders,
                &info.log_filter,
            ]),
            Self::ZoneInfo(Some(info)) => check_addresses([
                &info.masters,
                &info.secondaries,
                &info.notify,
                &info.scavenge_servers,
                &info.local_masters,
            ]),
            Self::ZoneCreate(Some(info)) => check_addresses([&info.masters, &info.secondaries]),
            Self::TrustPoints(Some(list)) => {
                check_count("DNS_RPC_TRUST_POINT_LIST", list.count, list.trust_points.len())
            }
            Self::TrustAnchors(Some(list)) => {
                check_count("DNS_RPC_TRUST_ANCHOR_LIST", list.count, list.trust_anchors.len())?;
                list.trust_anchors.iter().flatten().try_for_each(|anchor| {
                    check_count("DNS_RPC_TRUST_ANCHOR", anchor.data_length.into(), anchor.data.len())
                })
            }
            _ => Ok(()),
        }
    }
}
