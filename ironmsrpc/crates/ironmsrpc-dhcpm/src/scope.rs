//! Scopes with what they are made of, and the settings and statistics of the server.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use ironmsrpc_core::{DecodeError, DecodeResult};
use ironmsrpc_ndr::NdrEnum;

use crate::lease::ClientId;
use crate::structures::{
    BootpIpRange, IpRange, IpReservation, MibInfo, ScopeMibInfo, ServerConfig, SubnetElement, SubnetElementData,
    SubnetInfo, SuperScopeEntry, client_type, element_type, subnet_state, text, wide,
};
use crate::structures6::{
    IpRange6, IpReservation6, MibInfo6, ScopeMibInfo6, SubnetElement6, SubnetElementData6, SubnetInfo6, element_type6,
};

fn wrong_element(expected: &str) -> DecodeError {
    DecodeError::invalid_field(
        "DHCP_SUBNET_ELEMENT_DATA",
        "ElementType",
        format!("an element that is not {expected}"),
    )
}

/// An IPv4 scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub address: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub name: Option<String>,
    pub comment: Option<String>,
    /// See [`subnet_state`].
    pub state: u16,
}

impl Scope {
    /// Whether the server gives addresses of the scope.
    pub fn is_active(&self) -> bool {
        matches!(self.state, subnet_state::ENABLED | subnet_state::ENABLED_SWITCHED)
    }

    /// Changes the state and leaves whether the gateway of the clients is on their link.
    pub fn set_active(&mut self, active: bool) {
        let is_switched = matches!(
            self.state,
            subnet_state::ENABLED_SWITCHED | subnet_state::DISABLED_SWITCHED
        );
        self.state = match (active, is_switched) {
            (true, false) => subnet_state::ENABLED,
            (false, false) => subnet_state::DISABLED,
            (true, true) => subnet_state::ENABLED_SWITCHED,
            (false, true) => subnet_state::DISABLED_SWITCHED,
        };
    }
}

impl From<SubnetInfo> for Scope {
    fn from(info: SubnetInfo) -> Self {
        Self {
            address: info.address.0,
            subnet_mask: info.mask.0,
            name: text(info.name),
            comment: text(info.comment),
            state: info.state.0,
        }
    }
}

impl From<&Scope> for SubnetInfo {
    fn from(scope: &Scope) -> Self {
        Self {
            address: scope.address.into(),
            mask: scope.subnet_mask.into(),
            name: wide(scope.name.as_deref()),
            comment: wide(scope.comment.as_deref()),
            primary_host: crate::structures::HostInfo::default(),
            state: NdrEnum(scope.state),
        }
    }
}

/// A scope to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScope(pub(crate) Scope);

impl NewScope {
    /// A scope that is not active: give it a range and its options first. The bits of `address` outside of the mask
    /// are cleared, since the server wants the address of the subnet.
    pub fn new(address: Ipv4Addr, subnet_mask: Ipv4Addr, name: impl Into<String>) -> Self {
        Self(Scope {
            address: address & subnet_mask,
            subnet_mask,
            name: Some(name.into()),
            comment: None,
            state: subnet_state::DISABLED,
        })
    }

    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.0.comment = Some(comment.into());
        self
    }

    /// Active from the start.
    #[must_use]
    pub fn active(mut self) -> Self {
        self.0.state = subnet_state::ENABLED;
        self
    }

    /// The address of the scope, which the other calls take.
    pub fn address(&self) -> Ipv4Addr {
        self.0.address
    }
}

/// A range of addresses with both its ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressRange<A = Ipv4Addr> {
    pub start: A,
    pub end: A,
}

impl<A> AddressRange<A> {
    pub fn new(start: A, end: A) -> Self {
        Self { start, end }
    }
}

impl<A: Copy + Into<Ipv4Addr>> AddressRange<A> {
    /// How many addresses the range has, 0 when its end is before its start.
    pub fn count(&self) -> u64 {
        let number = |address: A| u64::from(u32::from(address.into()));
        (number(self.end) + 1).saturating_sub(number(self.start))
    }
}

impl From<AddressRange> for IpRange {
    fn from(range: AddressRange) -> Self {
        Self {
            start: range.start.into(),
            end: range.end.into(),
        }
    }
}

impl From<IpRange> for AddressRange {
    fn from(range: IpRange) -> Self {
        Self::new(range.start.0, range.end.0)
    }
}

/// Which clients the addresses of a range are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RangeKind {
    #[default]
    Dhcp,
    Bootp,
    Both,
}

impl SubnetElement {
    pub fn range(range: AddressRange, kind: RangeKind) -> Self {
        let element_type = match kind {
            RangeKind::Dhcp => element_type::IP_RANGES,
            RangeKind::Bootp => element_type::IP_RANGES_BOOTP_ONLY,
            RangeKind::Both => element_type::IP_RANGES_DHCP_BOOTP,
        };
        Self {
            element_type: NdrEnum(element_type),
            data: SubnetElementData::Range(Some(BootpIpRange {
                start: range.start.into(),
                end: range.end.into(),
                bootp_allocated: 0,
                max_bootp_allowed: u32::MAX,
            })),
        }
    }

    pub fn exclusion(range: AddressRange) -> Self {
        Self {
            element_type: NdrEnum(element_type::EXCLUDED_IP_RANGES),
            data: SubnetElementData::Exclusion(Some(range.into())),
        }
    }

    /// The range in the element, an error when it has another type.
    pub fn as_range(&self) -> DecodeResult<(AddressRange, RangeKind)> {
        let SubnetElementData::Range(Some(range)) = &self.data else {
            return Err(wrong_element("a range"));
        };
        let kind = match self.element_type.0 {
            element_type::IP_RANGES | element_type::IP_RANGES_DHCP_ONLY => RangeKind::Dhcp,
            element_type::IP_RANGES_BOOTP_ONLY => RangeKind::Bootp,
            element_type::IP_RANGES_DHCP_BOOTP => RangeKind::Both,
            _ => return Err(wrong_element("a range")),
        };
        Ok((AddressRange::new(range.start.0, range.end.0), kind))
    }

    /// The exclusion in the element, an error when it has another type.
    pub fn as_exclusion(&self) -> DecodeResult<AddressRange> {
        match &self.data {
            SubnetElementData::Exclusion(Some(range)) => Ok((*range).into()),
            _ => Err(wrong_element("an exclusion")),
        }
    }
}

/// An address that is always for the same client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub address: Ipv4Addr,
    pub client: ClientId,
    /// See [`client_type`].
    pub client_types: u8,
}

impl Reservation {
    /// For DHCP and BOOTP, as the console makes it.
    pub fn new(address: Ipv4Addr, client: impl Into<ClientId>) -> Self {
        Self {
            address,
            client: client.into(),
            client_types: client_type::BOTH,
        }
    }

    pub fn element(&self) -> SubnetElement {
        SubnetElement {
            element_type: NdrEnum(element_type::RESERVED_IPS),
            data: SubnetElementData::Reservation(Some(IpReservation {
                address: self.address.into(),
                client: Some((&self.client).into()),
                allowed_client_types: self.client_types,
            })),
        }
    }

    /// The reservation in an element of a scope, an error when it has another type. A server puts the scope in front
    /// of the client-identifier, which is left out.
    pub fn from_element(element: SubnetElement, scope: Ipv4Addr) -> DecodeResult<Self> {
        let SubnetElementData::Reservation(Some(reservation)) = element.data else {
            return Err(wrong_element("a reservation"));
        };
        let client = ClientId::from(reservation.client.unwrap_or_default());
        Ok(Self {
            address: reservation.address.0,
            client: client.without_scope(scope).to_vec().into(),
            client_types: reservation.allowed_client_types,
        })
    }
}

/// Scopes that serve one physical network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superscope {
    pub name: String,
    pub scopes: Vec<Ipv4Addr>,
}

impl Superscope {
    /// The superscopes of a table, in its order. The scopes outside of any are left out.
    pub fn from_table(table: Vec<SuperScopeEntry>) -> Vec<Self> {
        let mut superscopes: Vec<Self> = Vec::new();
        let mut at = std::collections::HashMap::new();
        for entry in table {
            let Some(name) = text(entry.name).filter(|_| entry.number != 0) else {
                continue;
            };
            let index = *at.entry(entry.number).or_insert_with(|| {
                superscopes.push(Self {
                    name,
                    scopes: Vec::new(),
                });
                superscopes.len() - 1
            });
            if let Some(superscope) = superscopes.get_mut(index) {
                superscope.scopes.push(entry.subnet.0);
            }
        }
        superscopes
    }
}

/// The settings of the server. The rest is in [`ServerConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSettings {
    pub database_name: Option<String>,
    pub database_path: Option<String>,
    pub backup_path: Option<String>,
    /// In minutes.
    pub backup_interval: u32,
    /// In minutes.
    pub database_cleanup_interval: u32,
    /// How many times the server pings an address before it offers it.
    pub conflict_detection_attempts: u32,
    pub audit_log: bool,
}

impl From<ServerConfig> for ServerSettings {
    fn from(config: ServerConfig) -> Self {
        Self {
            database_name: text(config.database_name),
            database_path: text(config.database_path),
            backup_path: text(config.backup_path),
            backup_interval: config.backup_interval,
            database_cleanup_interval: config.database_cleanup_interval,
            conflict_detection_attempts: config.ping_retries,
            audit_log: config.audit_log != 0,
        }
    }
}

/// How the addresses of a scope are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeStatistics {
    pub scope: Ipv4Addr,
    pub in_use: u32,
    pub free: u32,
    pub pending_offers: u32,
}

impl From<ScopeMibInfo> for ScopeStatistics {
    fn from(info: ScopeMibInfo) -> Self {
        Self {
            scope: info.subnet.0,
            in_use: info.in_use,
            free: info.free,
            pending_offers: info.pending_offers,
        }
    }
}

/// What the server counted since it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStatistics {
    pub started: Option<SystemTime>,
    pub discovers: u32,
    pub offers: u32,
    pub requests: u32,
    pub acks: u32,
    pub naks: u32,
    pub declines: u32,
    pub releases: u32,
    pub delayed_offers: u32,
    pub scopes: Vec<ScopeStatistics>,
}

impl From<MibInfo> for ServerStatistics {
    fn from(info: MibInfo) -> Self {
        Self {
            started: info.start_time.time(),
            discovers: info.discovers,
            offers: info.offers,
            requests: info.requests,
            acks: info.acks,
            naks: info.naks,
            declines: info.declines,
            releases: info.releases,
            delayed_offers: info.delayed_offers,
            scopes: info.scopes.into_vec().into_iter().map(Into::into).collect(),
        }
    }
}

/// An IPv6 scope: a prefix, all of whose addresses the server gives but for the exclusions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope6 {
    pub prefix: Ipv6Addr,
    pub prefix_length: u32,
    pub preference: u16,
    pub name: Option<String>,
    pub comment: Option<String>,
    pub is_active: bool,
    /// The server gives it.
    pub id: u32,
}

impl From<SubnetInfo6> for Scope6 {
    fn from(info: SubnetInfo6) -> Self {
        Self {
            prefix: info.prefix.0,
            prefix_length: info.prefix_length,
            preference: info.preference,
            name: text(info.name),
            comment: text(info.comment),
            is_active: info.state == u32::from(subnet_state::ENABLED),
            id: info.id,
        }
    }
}

impl From<&Scope6> for SubnetInfo6 {
    fn from(scope: &Scope6) -> Self {
        let state = if scope.is_active {
            subnet_state::ENABLED
        } else {
            subnet_state::DISABLED
        };
        Self {
            prefix: scope.prefix.into(),
            prefix_length: scope.prefix_length,
            preference: scope.preference,
            name: wide(scope.name.as_deref()),
            comment: wide(scope.comment.as_deref()),
            state: state.into(),
            id: scope.id,
        }
    }
}

/// An IPv6 scope to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewScope6(pub(crate) Scope6);

impl NewScope6 {
    /// A scope that is not active, for a prefix of 64 bits. The rest of `prefix` is cleared.
    pub fn new(prefix: Ipv6Addr, name: impl Into<String>) -> Self {
        Self(Scope6 {
            prefix: (u128::from(prefix) & !u128::from(u64::MAX)).into(),
            prefix_length: 64,
            preference: 0,
            name: Some(name.into()),
            comment: None,
            is_active: false,
            id: 0,
        })
    }

    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.0.comment = Some(comment.into());
        self
    }

    #[must_use]
    pub fn with_preference(mut self, preference: u16) -> Self {
        self.0.preference = preference;
        self
    }

    /// Active from the start.
    #[must_use]
    pub fn active(mut self) -> Self {
        self.0.is_active = true;
        self
    }

    /// The prefix of the scope, which the other calls take.
    pub fn prefix(&self) -> Ipv6Addr {
        self.0.prefix
    }
}

/// An IPv6 address that is always for the same client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation6 {
    pub address: Ipv6Addr,
    /// The DUID.
    pub client: ClientId,
    pub iaid: u32,
}

impl Reservation6 {
    pub fn element(&self) -> SubnetElement6 {
        SubnetElement6 {
            element_type: NdrEnum(element_type6::RESERVED_IPS),
            data: SubnetElementData6::Reservation(Some(IpReservation6 {
                address: self.address.into(),
                client: Some((&self.client).into()),
                interface_id: self.iaid,
            })),
        }
    }

    /// The reservation in an element, an error when it has another type.
    pub fn from_element(element: SubnetElement6) -> DecodeResult<Self> {
        match element.data {
            SubnetElementData6::Reservation(Some(reservation)) => Ok(Self {
                address: reservation.address.0,
                client: reservation.client.unwrap_or_default().into(),
                iaid: reservation.interface_id,
            }),
            _ => Err(wrong_element("a reservation")),
        }
    }
}

impl SubnetElement6 {
    pub fn exclusion(range: AddressRange<Ipv6Addr>) -> Self {
        Self {
            element_type: NdrEnum(element_type6::EXCLUDED_IP_RANGES),
            data: SubnetElementData6::Exclusion(Some(IpRange6 {
                start: range.start.into(),
                end: range.end.into(),
            })),
        }
    }

    /// The exclusion in the element, an error when it has another type.
    pub fn as_exclusion(&self) -> DecodeResult<AddressRange<Ipv6Addr>> {
        match &self.data {
            SubnetElementData6::Exclusion(Some(range)) => Ok(AddressRange::new(range.start.0, range.end.0)),
            _ => Err(wrong_element("an exclusion")),
        }
    }
}

/// How the addresses of an IPv6 scope are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeStatistics6 {
    pub scope: Ipv6Addr,
    pub in_use: u64,
    pub free: u64,
    pub pending_advertises: u64,
}

impl From<ScopeMibInfo6> for ScopeStatistics6 {
    fn from(info: ScopeMibInfo6) -> Self {
        Self {
            scope: info.prefix.0,
            in_use: info.in_use,
            free: info.free,
            pending_advertises: info.pending_advertises,
        }
    }
}

/// What the server counted for DHCPv6 since it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStatistics6 {
    pub started: Option<SystemTime>,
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
    pub scopes: Vec<ScopeStatistics6>,
}

impl From<MibInfo6> for ServerStatistics6 {
    fn from(info: MibInfo6) -> Self {
        Self {
            started: info.start_time.time(),
            solicits: info.solicits,
            advertises: info.advertises,
            requests: info.requests,
            renews: info.renews,
            rebinds: info.rebinds,
            replies: info.replies,
            confirms: info.confirms,
            declines: info.declines,
            releases: info.releases,
            informs: info.informs,
            scopes: info.scopes.into_vec().into_iter().map(Into::into).collect(),
        }
    }
}
