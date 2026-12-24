//! Leases, and the identifiers of their clients.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use crate::structures::{
    BinaryData, ClientInfoPb, ClientInfoV5, DateTime, HostInfo, SearchData, SearchInfo, client_type, text,
};
use crate::structures6::{ClientInfo6, HostInfo6};

/// The Ethernet hardware type.
pub(crate) const ETHERNET: u8 = 1;

/// What identifies a client: usually its hardware address, or a DUID for DHCPv6.
///
/// The server knows an IPv4 client by its *client-identifier*, and keeps leases under a *unique ID*, which has the scope
/// and the hardware type in front of it ([MS-DHCPM] 2.2.1.2.5). [`ClientId::hardware_address`] reads both.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ClientId(pub Vec<u8>);

impl ClientId {
    /// The unique ID of this client-identifier in a scope.
    pub fn unique(&self, scope: Ipv4Addr) -> Self {
        let mut bytes = u32::from(scope).to_le_bytes().to_vec();
        bytes.push(ETHERNET);
        bytes.extend(&self.0);
        Self(bytes)
    }

    /// The Ethernet address: six octets, alone, after their type, or after a scope and their type.
    pub fn hardware_address(&self) -> Option<[u8; 6]> {
        match self.0.as_slice() {
            address if address.len() == 6 => address.try_into().ok(),
            [ETHERNET, address @ ..] if address.len() == 6 => address.try_into().ok(),
            [_, _, _, _, ETHERNET, address @ ..] if address.len() == 6 => address.try_into().ok(),
            _ => None,
        }
    }

    /// The client-identifier: without the scope and the hardware type, when they are those of `scope`.
    pub fn without_scope(&self, scope: Ipv4Addr) -> &[u8] {
        match self.0.split_first_chunk::<5>() {
            Some(([a, b, c, d, ETHERNET], id)) if u32::from_le_bytes([*a, *b, *c, *d]) == u32::from(scope) => id,
            _ => &self.0,
        }
    }
}

impl From<[u8; 6]> for ClientId {
    fn from(hardware_address: [u8; 6]) -> Self {
        Self(hardware_address.to_vec())
    }
}

impl From<Vec<u8>> for ClientId {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<BinaryData> for ClientId {
    fn from(data: BinaryData) -> Self {
        Self(data.into_vec())
    }
}

impl From<&ClientId> for BinaryData {
    fn from(id: &ClientId) -> Self {
        id.0.clone().into()
    }
}

/// Hexadecimal, with dashes. The hardware address alone when there is one.
impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let address = self.hardware_address();
        let bytes = address.as_ref().map_or(self.0.as_slice(), |address| address.as_slice());
        for (i, byte) in bytes.iter().enumerate() {
            write!(f, "{}{byte:02X}", if i == 0 { "" } else { "-" })?;
        }
        Ok(())
    }
}

impl fmt::Debug for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientId({self})")
    }
}

/// When a lease ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseEnd {
    /// There is no lease: the address is reserved, and its client does not use it.
    Inactive,
    Never,
    At(SystemTime),
    /// A time that the system cannot hold.
    Unknown(DateTime),
}

impl From<DateTime> for LeaseEnd {
    fn from(time: DateTime) -> Self {
        if time == DateTime::default() {
            Self::Inactive
        } else if time == DateTime::INFINITE {
            Self::Never
        } else {
            time.time().map_or(Self::Unknown(time), Self::At)
        }
    }
}

/// The state of the address of a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressState {
    Offered,
    Active,
    /// The client found another machine at the address: the server does not offer it for a while.
    Declined,
    /// The lease is about to be deleted.
    Doomed,
}

impl AddressState {
    /// From `AddressState`, whose other bits are about DNS.
    pub fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0 => Self::Offered,
            1 => Self::Active,
            2 => Self::Declined,
            _ => Self::Doomed,
        }
    }
}

/// The server that gave a lease.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Host<A> {
    pub address: A,
    pub netbios_name: Option<String>,
    pub host_name: Option<String>,
}

impl From<HostInfo> for Host<Ipv4Addr> {
    fn from(host: HostInfo) -> Self {
        Self {
            address: host.address.0,
            netbios_name: text(host.netbios_name),
            host_name: text(host.host_name),
        }
    }
}

impl From<HostInfo6> for Host<Ipv6Addr> {
    fn from(host: HostInfo6) -> Self {
        Self {
            address: host.address.0,
            netbios_name: text(host.netbios_name),
            host_name: text(host.host_name),
        }
    }
}

/// An IPv4 lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub client: ClientId,
    pub name: Option<String>,
    pub comment: Option<String>,
    pub ends: LeaseEnd,
    pub server: Host<Ipv4Addr>,
    /// See [`client_type`].
    pub client_type: u8,
    pub state: AddressState,
    /// The bits of the state that are about DNS: `ADDRESS_BIT_*`.
    pub dns_bits: u8,
    /// `FILTER_STATUS_*`, when the server gives it.
    pub filter_status: Option<u32>,
    /// The policy that chose the address.
    pub policy: Option<String>,
}

impl Lease {
    /// The scope of the address.
    pub fn scope(&self) -> Ipv4Addr {
        self.address & self.subnet_mask
    }

    pub fn is_reservation(&self) -> bool {
        self.client_type & client_type::RESERVATION != 0
    }
}

impl From<ClientInfoPb> for Lease {
    fn from(info: ClientInfoPb) -> Self {
        Self {
            address: info.address.0,
            subnet_mask: info.mask.0,
            client: info.client_id.into(),
            name: text(info.name),
            comment: text(info.comment),
            ends: info.expires.into(),
            server: info.owner.into(),
            client_type: info.client_type,
            state: AddressState::from_bits(info.address_state),
            dns_bits: info.address_state & !3,
            filter_status: Some(info.filter_status),
            policy: text(info.policy),
        }
    }
}

impl From<ClientInfoV5> for Lease {
    fn from(info: ClientInfoV5) -> Self {
        Self {
            address: info.address.0,
            subnet_mask: info.mask.0,
            client: info.client_id.into(),
            name: text(info.name),
            comment: text(info.comment),
            ends: info.expires.into(),
            server: info.owner.into(),
            client_type: info.client_type,
            state: AddressState::from_bits(info.address_state),
            dns_bits: info.address_state & !3,
            filter_status: None,
            policy: None,
        }
    }
}

impl SearchInfo {
    /// The lease of a client in a scope, by its client-identifier.
    pub fn client(client: &ClientId, scope: Ipv4Addr) -> Self {
        Self {
            search_type: ironmsrpc_ndr::NdrEnum(1),
            data: SearchData::Hardware((&client.unique(scope)).into()),
        }
    }

    /// The first lease with this name of a client.
    pub fn name(name: &str) -> Self {
        Self {
            search_type: ironmsrpc_ndr::NdrEnum(2),
            data: SearchData::Name(Some(name.into())),
        }
    }
}

/// An IPv6 lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease6 {
    pub address: Ipv6Addr,
    /// The DUID.
    pub client: ClientId,
    pub iaid: u32,
    pub is_temporary: bool,
    pub name: Option<String>,
    pub comment: Option<String>,
    pub valid_until: LeaseEnd,
    pub preferred_until: LeaseEnd,
    pub server: Host<Ipv6Addr>,
}

impl From<ClientInfo6> for Lease6 {
    fn from(info: ClientInfo6) -> Self {
        Self {
            address: info.address.0,
            client: info.duid.into(),
            iaid: info.iaid,
            is_temporary: info.address_type != 0,
            name: text(info.name),
            comment: text(info.comment),
            valid_until: info.valid_until.into(),
            preferred_until: info.preferred_until.into(),
            server: info.owner.into(),
        }
    }
}
