//! What decides which clients get an address: policies and link-layer filters. And the failover relationships.

use std::fmt;
use std::net::Ipv4Addr;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, len_u32};
use ironmsrpc_ndr::NdrEnum;

use crate::array::SizedArray;
use crate::lease::ETHERNET;
use crate::scope::AddressRange;
use crate::structures::{
    AddressPattern, FailoverRelationshipInfo, FilterGlobalInfo, FilterRecord, IpRange, MAX_PATTERN,
    PolicyConditionInfo, PolicyExpression, PolicyInfo, text, wide,
};

/// A condition of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCondition {
    /// The index of the expression that has this condition.
    pub parent: u32,
    /// See [`policy_attribute`](crate::policy_attribute).
    pub attribute: u16,
    pub option_id: u32,
    pub sub_option_id: u32,
    pub vendor_name: Option<String>,
    /// See [`policy_operator`](crate::policy_operator).
    pub operator: u16,
    pub value: Vec<u8>,
}

/// A policy: the clients that its conditions choose get the addresses of its ranges, and its options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub name: String,
    /// The scope of the policy, or `None` for one of the server.
    pub scope: Option<Ipv4Addr>,
    /// The server goes through the policies in this order, from 1.
    pub processing_order: u32,
    pub conditions: Vec<PolicyCondition>,
    /// How the conditions are put together: a tree, the first one at its top.
    pub expressions: Vec<PolicyExpression>,
    /// Only for the policy of a scope.
    pub ranges: Vec<AddressRange>,
    pub description: Option<String>,
    pub is_enabled: bool,
}

impl TryFrom<PolicyInfo> for Policy {
    type Error = DecodeError;

    fn try_from(info: PolicyInfo) -> DecodeResult<Self> {
        let conditions = info.conditions.unwrap_or_default().into_vec();
        Ok(Self {
            name: text(info.name).unwrap_or_default(),
            scope: (info.is_global == 0).then_some(info.subnet.0),
            processing_order: info.processing_order,
            conditions: conditions
                .into_iter()
                .map(|condition| {
                    let value = condition.value.unwrap_or_default();
                    if u32::try_from(value.len()) != Ok(condition.value_length) {
                        return Err(DecodeError::invalid_field(
                            "DHCP_POL_COND",
                            "ValueLength",
                            format!("{} for {} bytes", condition.value_length, value.len()),
                        ));
                    }
                    Ok(PolicyCondition {
                        parent: condition.parent,
                        attribute: condition.attribute.0,
                        option_id: condition.option_id,
                        sub_option_id: condition.sub_option_id,
                        vendor_name: text(condition.vendor_name),
                        operator: condition.operator.0,
                        value,
                    })
                })
                .collect::<DecodeResult<_>>()?,
            expressions: info.expressions.unwrap_or_default().into_vec(),
            ranges: info
                .ranges
                .unwrap_or_default()
                .into_vec()
                .into_iter()
                .map(Into::into)
                .collect(),
            description: text(info.description),
            is_enabled: info.enabled != 0,
        })
    }
}

impl TryFrom<&Policy> for PolicyInfo {
    type Error = EncodeError;

    fn try_from(policy: &Policy) -> EncodeResult<Self> {
        let conditions = policy
            .conditions
            .iter()
            .map(|condition| {
                Ok(PolicyConditionInfo {
                    parent: condition.parent,
                    attribute: NdrEnum(condition.attribute),
                    option_id: condition.option_id,
                    sub_option_id: condition.sub_option_id,
                    vendor_name: wide(condition.vendor_name.as_deref()),
                    operator: NdrEnum(condition.operator),
                    value: (!condition.value.is_empty()).then(|| condition.value.clone()),
                    value_length: len_u32("DHCP_POL_COND", "ValueLength", condition.value.len())?,
                })
            })
            .collect::<EncodeResult<Vec<_>>>()?;
        let ranges: Vec<IpRange> = policy.ranges.iter().copied().map(Into::into).collect();
        Ok(Self {
            name: wide(Some(&policy.name)),
            is_global: policy.scope.is_none().into(),
            subnet: policy.scope.unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
            processing_order: policy.processing_order,
            conditions: Some(conditions.into()),
            expressions: Some(policy.expressions.clone().into()),
            ranges: Some(ranges.into()),
            description: wide(policy.description.as_deref()),
            enabled: policy.is_enabled.into(),
        })
    }
}

/// Which list of filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterList {
    /// The server does not answer these clients.
    Deny,
    /// The server answers these clients only.
    Allow,
}

impl From<FilterList> for NdrEnum {
    fn from(list: FilterList) -> Self {
        Self(match list {
            FilterList::Deny => 0,
            FilterList::Allow => 1,
        })
    }
}

/// Whether the server uses its lists of filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterSettings {
    pub allow: bool,
    pub deny: bool,
}

impl From<FilterGlobalInfo> for FilterSettings {
    fn from(info: FilterGlobalInfo) -> Self {
        Self {
            allow: info.enforce_allow_list != 0,
            deny: info.enforce_deny_list != 0,
        }
    }
}

impl From<FilterSettings> for FilterGlobalInfo {
    fn from(settings: FilterSettings) -> Self {
        Self {
            enforce_allow_list: settings.allow.into(),
            enforce_deny_list: settings.deny.into(),
        }
    }
}

/// The hardware addresses that a filter is for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HardwarePattern {
    /// The only hardware type, or `None` for all.
    pub hardware_type: Option<u8>,
    /// Whether an address only has to start with these octets.
    pub is_prefix: bool,
    /// At most 255. Without any, a prefix is a hardware type that the filters let through.
    pub octets: Vec<u8>,
}

impl HardwarePattern {
    /// One Ethernet address.
    pub fn address(address: [u8; 6]) -> Self {
        Self {
            hardware_type: Some(ETHERNET),
            is_prefix: false,
            octets: address.to_vec(),
        }
    }

    /// The Ethernet addresses that start with these octets, such as those of one manufacturer.
    pub fn prefix(octets: &[u8]) -> Self {
        Self {
            hardware_type: Some(ETHERNET),
            is_prefix: true,
            octets: octets.to_vec(),
        }
    }
}

/// `00-15-5D-*`, or a whole address.
impl fmt::Display for HardwarePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, octet) in self.octets.iter().enumerate() {
            write!(f, "{}{octet:02X}", if i == 0 { "" } else { "-" })?;
        }
        match (self.is_prefix, self.octets.is_empty()) {
            (true, true) => f.write_str("*"),
            (true, false) => f.write_str("-*"),
            (false, _) => Ok(()),
        }
    }
}

impl From<&AddressPattern> for HardwarePattern {
    fn from(pattern: &AddressPattern) -> Self {
        let octets = pattern.pattern.iter().copied().take(pattern.length.into()).collect();
        Self {
            hardware_type: (pattern.match_hardware_type != 0).then_some(pattern.hardware_type),
            is_prefix: pattern.is_wildcard != 0,
            octets,
        }
    }
}

impl TryFrom<&HardwarePattern> for AddressPattern {
    type Error = EncodeError;

    fn try_from(from: &HardwarePattern) -> EncodeResult<Self> {
        let length = u8::try_from(from.octets.len()).map_err(|_| {
            EncodeError::invalid_field(
                "DHCP_ADDR_PATTERN",
                "Length",
                format!("{} octets, more than {MAX_PATTERN}", from.octets.len()),
            )
        })?;
        let mut pattern = [0; MAX_PATTERN];
        for (to, from) in pattern.iter_mut().zip(&from.octets) {
            *to = *from;
        }
        Ok(Self {
            match_hardware_type: from.hardware_type.is_some().into(),
            hardware_type: from.hardware_type.unwrap_or_default(),
            is_wildcard: from.is_prefix.into(),
            length,
            pattern,
        })
    }
}

/// A link-layer filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressFilter {
    pub pattern: HardwarePattern,
    pub comment: Option<String>,
}

impl From<FilterRecord> for AddressFilter {
    fn from(record: FilterRecord) -> Self {
        Self {
            pattern: (&record.pattern).into(),
            comment: text(record.comment),
        }
    }
}

/// Two servers that share scopes. The shared secret, which the server gives to its administrators, is left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverRelationship {
    pub name: String,
    pub primary_server: Ipv4Addr,
    pub primary_server_name: Option<String>,
    pub secondary_server: Ipv4Addr,
    pub secondary_server_name: Option<String>,
    /// Whether the server that answers is the primary one.
    pub is_primary: bool,
    /// See [`failover_mode`](crate::failover_mode).
    pub mode: u16,
    /// See [`failover_state`](crate::failover_state).
    pub state: u16,
    pub previous_state: u16,
    /// In seconds.
    pub maximum_client_lead_time: u32,
    /// How long, in seconds, a server without its partner waits before it takes over.
    pub safe_period: u32,
    /// The part of the clients that the primary server answers, or the part of the addresses that a standby server
    /// keeps.
    pub percentage: u8,
    pub scopes: Vec<Ipv4Addr>,
}

impl From<FailoverRelationshipInfo> for FailoverRelationship {
    fn from(info: FailoverRelationshipInfo) -> Self {
        let scopes: SizedArray<_> = info.scopes.unwrap_or_default();
        Self {
            name: text(info.name).unwrap_or_default(),
            primary_server: info.primary_server.0,
            primary_server_name: text(info.primary_server_name),
            secondary_server: info.secondary_server.0,
            secondary_server_name: text(info.secondary_server_name),
            is_primary: info.server_type.0 == 0,
            mode: info.mode.0,
            state: info.state.0,
            previous_state: info.previous_state.0,
            maximum_client_lead_time: info.maximum_client_lead_time,
            safe_period: info.safe_period,
            percentage: info.percentage,
            scopes: scopes.into_vec().into_iter().map(Into::into).collect(),
        }
    }
}
