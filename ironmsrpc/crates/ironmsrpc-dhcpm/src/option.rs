//! Options: their definitions, their values, and where a value is set.

use std::net::{Ipv4Addr, Ipv6Addr};

use ironmsrpc_core::{DecodeError, DecodeResult};
use ironmsrpc_ndr::{NdrEnum, WideString};

use crate::structures::{
    DwordDword, OptionData, OptionElement, OptionElementData, OptionInfo, OptionScopeData, OptionScopeInfo,
    OptionValue, ReservedScope, text,
};
use crate::structures6::{OptionScopeData6, OptionScopeInfo6, ReservedScope6};

/// The options that most scopes have ([RFC 2132], [RFC 3397] and [RFC 3442]), with the type that the server defines
/// them with.
///
/// [RFC 2132]: https://www.rfc-editor.org/rfc/rfc2132
/// [RFC 3397]: https://www.rfc-editor.org/rfc/rfc3397
/// [RFC 3442]: https://www.rfc-editor.org/rfc/rfc3442
pub mod option_id {
    /// Addresses.
    pub const ROUTERS: u32 = 3;
    /// Addresses.
    pub const DNS_SERVERS: u32 = 6;
    /// Text.
    pub const HOST_NAME: u32 = 12;
    /// Text.
    pub const DOMAIN_NAME: u32 = 15;
    /// Addresses.
    pub const NTP_SERVERS: u32 = 42;
    /// Encapsulated or binary.
    pub const VENDOR_SPECIFIC: u32 = 43;
    /// Addresses.
    pub const WINS_SERVERS: u32 = 44;
    /// A byte: 1 B-node, 2 P-node, 4 M-node, 8 H-node.
    pub const WINS_NODE_TYPE: u32 = 46;
    /// Seconds in a double word, 0xFFFFFFFF for no end.
    pub const LEASE_TIME: u32 = 51;
    /// Text.
    pub const BOOT_SERVER: u32 = 66;
    /// Text.
    pub const BOOT_FILE: u32 = 67;
    /// A double word of flags: how the server registers its clients in DNS ([MS-DHCPM] 3.3.1).
    pub const DYNAMIC_DNS: u32 = 81;
    /// Binary, see [`ClasslessRoute`](super::ClasslessRoute).
    pub const CLASSLESS_ROUTES: u32 = 121;

    /// DHCPv6: addresses.
    pub const DNS_SERVERS6: u32 = 23;
    /// DHCPv6: text.
    pub const DOMAIN_SEARCH_LIST6: u32 = 24;
}

/// One element of the value of an option.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OptionItem {
    Byte(u8),
    Word(u16),
    Dword(u32),
    DwordDword(u64),
    Address(Ipv4Addr),
    Text(String),
    Binary(Vec<u8>),
    /// Bytes that are options themselves.
    Encapsulated(Vec<u8>),
    Address6(Ipv6Addr),
}

impl OptionItem {
    fn from_wire(element: OptionElement) -> DecodeResult<Self> {
        const NAME: &str = "DHCP_OPTION_DATA_ELEMENT";

        if u64::from(element.option_type.0) != element.data.discriminant() {
            return Err(DecodeError::invalid_field(
                NAME,
                "OptionType",
                format!(
                    "{} with a value of type {}",
                    element.option_type.0,
                    element.data.discriminant()
                ),
            ));
        }
        let string = |text: Option<WideString>| text.map(|text| text.0).unwrap_or_default();
        Ok(match element.data {
            OptionElementData::Byte(value) => Self::Byte(value),
            OptionElementData::Word(value) => Self::Word(value),
            OptionElementData::Dword(value) => Self::Dword(value),
            OptionElementData::DwordDword(DwordDword { first, second }) => {
                Self::DwordDword((u64::from(first) << 32) | u64::from(second))
            }
            OptionElementData::Address(address) => Self::Address(address.0),
            OptionElementData::Text(text) => Self::Text(string(text)),
            OptionElementData::Binary(data) => Self::Binary(data.into_vec()),
            OptionElementData::Encapsulated(data) => Self::Encapsulated(data.into_vec()),
            OptionElementData::Ipv6Address(text) => {
                let text = string(text);
                let address = text
                    .parse()
                    .map_err(|_| DecodeError::invalid_field(NAME, "Ipv6AddressDataOption", format!("{text:?}")))?;
                Self::Address6(address)
            }
        })
    }

    fn to_wire(&self) -> OptionElement {
        let data = match self {
            Self::Byte(value) => OptionElementData::Byte(*value),
            Self::Word(value) => OptionElementData::Word(*value),
            Self::Dword(value) => OptionElementData::Dword(*value),
            Self::DwordDword(value) => {
                let [a, b, c, d, low @ ..] = value.to_be_bytes();
                OptionElementData::DwordDword(DwordDword {
                    first: u32::from_be_bytes([a, b, c, d]),
                    second: u32::from_be_bytes(low),
                })
            }
            Self::Address(address) => OptionElementData::Address((*address).into()),
            Self::Text(text) => OptionElementData::Text(Some(text.as_str().into())),
            Self::Binary(data) => OptionElementData::Binary(data.clone().into()),
            Self::Encapsulated(data) => OptionElementData::Encapsulated(data.clone().into()),
            Self::Address6(address) => OptionElementData::Ipv6Address(Some(address.to_string().into())),
        };
        OptionElement {
            // The discriminants are 0 to 8.
            option_type: NdrEnum(u16::try_from(data.discriminant()).unwrap_or_default()),
            data,
        }
    }
}

pub(crate) fn items(data: OptionData) -> DecodeResult<Vec<OptionItem>> {
    data.into_vec().into_iter().map(OptionItem::from_wire).collect()
}

pub(crate) fn option_data(items: &[OptionItem]) -> OptionData {
    items.iter().map(OptionItem::to_wire).collect::<Vec<_>>().into()
}

/// The definition of an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionDefinition {
    pub id: u32,
    pub name: Option<String>,
    pub comment: Option<String>,
    /// Whether a value may have more than one element.
    pub is_array: bool,
    /// The default value, which also gives the type of the elements. The server refuses a definition without one.
    pub default_value: Vec<OptionItem>,
}

impl TryFrom<OptionInfo> for OptionDefinition {
    type Error = DecodeError;

    fn try_from(info: OptionInfo) -> DecodeResult<Self> {
        Ok(Self {
            id: info.id,
            name: text(info.name),
            comment: text(info.comment),
            is_array: info.option_type.0 != 0,
            default_value: items(info.default_value)?,
        })
    }
}

impl From<&OptionDefinition> for OptionInfo {
    fn from(definition: &OptionDefinition) -> Self {
        Self {
            id: definition.id,
            name: definition.name.as_deref().map(WideString::from),
            comment: definition.comment.as_deref().map(WideString::from),
            default_value: option_data(&definition.default_value),
            option_type: NdrEnum(definition.is_array.into()),
        }
    }
}

/// An option with a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionSetting {
    /// See [`option_id`].
    pub id: u32,
    pub value: Vec<OptionItem>,
}

impl OptionSetting {
    pub fn new(id: u32, value: Vec<OptionItem>) -> Self {
        Self { id, value }
    }

    fn with_addresses(id: u32, addresses: &[Ipv4Addr]) -> Self {
        Self::new(id, addresses.iter().copied().map(OptionItem::Address).collect())
    }

    /// The default gateways of the clients, the preferred one first.
    pub fn routers(addresses: &[Ipv4Addr]) -> Self {
        Self::with_addresses(option_id::ROUTERS, addresses)
    }

    pub fn dns_servers(addresses: &[Ipv4Addr]) -> Self {
        Self::with_addresses(option_id::DNS_SERVERS, addresses)
    }

    pub fn ntp_servers(addresses: &[Ipv4Addr]) -> Self {
        Self::with_addresses(option_id::NTP_SERVERS, addresses)
    }

    pub fn wins_servers(addresses: &[Ipv4Addr]) -> Self {
        Self::with_addresses(option_id::WINS_SERVERS, addresses)
    }

    pub fn domain_name(name: impl Into<String>) -> Self {
        Self::new(option_id::DOMAIN_NAME, vec![OptionItem::Text(name.into())])
    }

    /// How long a lease lasts, `None` for no end.
    pub fn lease_time(seconds: Option<u32>) -> Self {
        Self::new(
            option_id::LEASE_TIME,
            vec![OptionItem::Dword(seconds.unwrap_or(u32::MAX))],
        )
    }

    /// The name or the address of the server that machines start from.
    pub fn boot_server(name: impl Into<String>) -> Self {
        Self::new(option_id::BOOT_SERVER, vec![OptionItem::Text(name.into())])
    }

    pub fn boot_file(name: impl Into<String>) -> Self {
        Self::new(option_id::BOOT_FILE, vec![OptionItem::Text(name.into())])
    }

    pub fn classless_routes(routes: &[ClasslessRoute]) -> Self {
        Self::new(
            option_id::CLASSLESS_ROUTES,
            vec![OptionItem::Binary(ClasslessRoute::encode(routes))],
        )
    }

    pub fn dns_servers6(addresses: &[Ipv6Addr]) -> Self {
        let value = addresses.iter().copied().map(OptionItem::Address6).collect();
        Self::new(option_id::DNS_SERVERS6, value)
    }

    /// The addresses, when all the elements are IPv4 addresses.
    pub fn addresses(&self) -> Option<Vec<Ipv4Addr>> {
        self.value
            .iter()
            .map(|item| match item {
                OptionItem::Address(address) => Some(*address),
                _ => None,
            })
            .collect()
    }

    /// The addresses, when all the elements are IPv6 addresses.
    pub fn addresses6(&self) -> Option<Vec<Ipv6Addr>> {
        self.value
            .iter()
            .map(|item| match item {
                OptionItem::Address6(address) => Some(*address),
                _ => None,
            })
            .collect()
    }

    /// The text, when there is one element and it is text.
    pub fn text(&self) -> Option<&str> {
        match self.value.as_slice() {
            [OptionItem::Text(text)] => Some(text),
            _ => None,
        }
    }

    /// The number, when there is one element and it is a number.
    pub fn number(&self) -> Option<u64> {
        match self.value.as_slice() {
            [OptionItem::Byte(value)] => Some((*value).into()),
            [OptionItem::Word(value)] => Some((*value).into()),
            [OptionItem::Dword(value)] => Some((*value).into()),
            [OptionItem::DwordDword(value)] => Some(*value),
            _ => None,
        }
    }

    /// The bytes, when there is one element and it is binary.
    pub fn bytes(&self) -> Option<&[u8]> {
        match self.value.as_slice() {
            [OptionItem::Binary(bytes) | OptionItem::Encapsulated(bytes)] => Some(bytes),
            _ => None,
        }
    }
}

impl TryFrom<OptionValue> for OptionSetting {
    type Error = DecodeError;

    fn try_from(value: OptionValue) -> DecodeResult<Self> {
        Ok(Self {
            id: value.id,
            value: items(value.value)?,
        })
    }
}

/// A route of [`option_id::CLASSLESS_ROUTES`] ([RFC 3442]).
///
/// [RFC 3442]: https://www.rfc-editor.org/rfc/rfc3442
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClasslessRoute {
    pub destination: Ipv4Addr,
    /// At most 32.
    pub prefix_length: u8,
    pub router: Ipv4Addr,
}

impl ClasslessRoute {
    /// The octets of a prefix that the option has.
    fn octets(prefix_length: u8) -> usize {
        usize::from(prefix_length.min(32)).div_ceil(8)
    }

    /// The value of the option.
    pub fn encode(routes: &[Self]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for route in routes {
            bytes.push(route.prefix_length.min(32));
            bytes.extend(
                route
                    .destination
                    .octets()
                    .into_iter()
                    .take(Self::octets(route.prefix_length)),
            );
            bytes.extend(route.router.octets());
        }
        bytes
    }

    pub fn decode(mut bytes: &[u8]) -> DecodeResult<Vec<Self>> {
        const NAME: &str = "classless static routes";

        let mut routes = Vec::new();
        while let Some((&prefix_length, rest)) = bytes.split_first() {
            if prefix_length > 32 {
                return Err(DecodeError::invalid_field(
                    NAME,
                    "prefix length",
                    format!("{prefix_length}"),
                ));
            }
            let length = Self::octets(prefix_length);
            let short = || DecodeError::not_enough_bytes(NAME, rest.len(), length + 4);
            let (prefix, rest_of_route) = rest.split_at_checked(length).ok_or_else(short)?;
            let (router, next) = rest_of_route.split_first_chunk::<4>().ok_or_else(short)?;
            let mut destination = [0; 4];
            for (to, from) in destination.iter_mut().zip(prefix) {
                *to = *from;
            }
            routes.push(Self {
                destination: destination.into(),
                prefix_length,
                router: (*router).into(),
            });
            bytes = next;
        }
        Ok(routes)
    }
}

/// Where the value of an IPv4 option is set. A client gets the one closest to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionLevel {
    /// The default value of the definition.
    Default,
    Server,
    Scope(Ipv4Addr),
    Reservation {
        scope: Ipv4Addr,
        address: Ipv4Addr,
    },
}

impl From<OptionLevel> for OptionScopeInfo {
    fn from(level: OptionLevel) -> Self {
        let (scope_type, data) = match level {
            OptionLevel::Default => (0, OptionScopeData::Default(())),
            OptionLevel::Server => (1, OptionScopeData::Global(())),
            OptionLevel::Scope(scope) => (2, OptionScopeData::Subnet(scope.into())),
            OptionLevel::Reservation { scope, address } => (
                3,
                OptionScopeData::Reserved(ReservedScope {
                    address: address.into(),
                    subnet: scope.into(),
                }),
            ),
        };
        Self {
            scope_type: NdrEnum(scope_type),
            data,
        }
    }
}

/// Where the value of an IPv6 option is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionLevel6 {
    /// The default value of the definition.
    Default,
    Server,
    /// The scope with this prefix.
    Scope(Ipv6Addr),
    Reservation {
        scope: Ipv6Addr,
        address: Ipv6Addr,
    },
}

impl From<OptionLevel6> for OptionScopeInfo6 {
    fn from(level: OptionLevel6) -> Self {
        let (scope_type, data) = match level {
            OptionLevel6::Default => (0, OptionScopeData6::Default(())),
            OptionLevel6::Server => (3, OptionScopeData6::Global(())),
            OptionLevel6::Scope(scope) => (1, OptionScopeData6::Subnet(scope.into())),
            OptionLevel6::Reservation { scope, address } => (
                2,
                OptionScopeData6::Reserved(ReservedScope6 {
                    address: address.into(),
                    prefix: scope.into(),
                }),
            ),
        };
        Self {
            scope_type: NdrEnum(scope_type),
            data,
        }
    }
}
