//! The settings of the firewall: of a profile, and of the whole computer.

use core::fmt;

use ironmsrpc_core::Uuid;

/// The settings of the whole computer (`FW_GLOBAL_CONFIG`).
pub mod global_setting {
    /// The latest version of the protocol whose rules the server understands. Read only.
    pub const POLICY_VERSION_SUPPORTED: u16 = 1;
    /// The profiles in use. Only in the dynamic store, and read only.
    pub const CURRENT_PROFILE: u16 = 2;
    pub const DISABLE_STATEFUL_FTP: u16 = 3;
    pub const DISABLE_STATEFUL_PPTP: u16 = 4;
    /// In seconds.
    pub const SA_IDLE_TIME: u16 = 5;
    pub const PRESHARED_KEY_ENCODING: u16 = 6;
    pub const IPSEC_EXEMPT: u16 = 7;
    pub const CRL_CHECK: u16 = 8;
    pub const IPSEC_THROUGH_NAT: u16 = 9;
    /// The version of the policy in a store.
    pub const POLICY_VERSION: u16 = 10;
    /// The latest version of the protocol whose structures the server has. Read only, since 2.1.
    pub const BINARY_VERSION_SUPPORTED: u16 = 11;
    pub const OPPORTUNISTICALLY_MATCH_AUTH_SET: u16 = 14;
    pub const ENABLE_PACKET_QUEUE: u16 = 17;
}

/// Gives the default of a setting that a store does not have (`FW_CONFIG_FLAG_RETURN_DEFAULT_IF_NOT_FOUND`).
pub const DEFAULT_IF_NOT_SET: u32 = 1;

/// A setting of a profile (`FW_PROFILE_CONFIG`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum ProfileSetting {
    /// Whether the firewall is on.
    EnableFirewall = 1,
    DisableStealthMode = 2,
    /// Blocks all inbound traffic, whatever the rules allow.
    Shielded = 3,
    DisableUnicastResponses = 4,
    LogDroppedPackets = 5,
    LogSuccessfulConnections = 6,
    LogIgnoredRules = 7,
    /// In KB, 1 to 32767.
    LogMaxFileSize = 8,
    /// A text.
    LogFilePath = 9,
    DisableInboundNotifications = 10,
    AllowAuthorizedApplicationsMerge = 11,
    AllowGloballyOpenPortsMerge = 12,
    /// Whether the rules of the computer count beside those of the group policies.
    AllowLocalPolicyMerge = 13,
    AllowLocalIpsecPolicyMerge = 14,
    /// The interfaces without a firewall.
    DisabledInterfaces = 15,
    /// Outbound traffic that no rule matches: 0 to allow it, 1 to block it.
    DefaultOutboundAction = 16,
    /// Inbound traffic that no rule matches: 0 to allow it, 1 to block it.
    DefaultInboundAction = 17,
    DisableStealthModeIpsecExemption = 18,
}

impl ProfileSetting {
    pub const ALL: [Self; 18] = [
        Self::EnableFirewall,
        Self::DisableStealthMode,
        Self::Shielded,
        Self::DisableUnicastResponses,
        Self::LogDroppedPackets,
        Self::LogSuccessfulConnections,
        Self::LogIgnoredRules,
        Self::LogMaxFileSize,
        Self::LogFilePath,
        Self::DisableInboundNotifications,
        Self::AllowAuthorizedApplicationsMerge,
        Self::AllowGloballyOpenPortsMerge,
        Self::AllowLocalPolicyMerge,
        Self::AllowLocalIpsecPolicyMerge,
        Self::DisabledInterfaces,
        Self::DefaultOutboundAction,
        Self::DefaultInboundAction,
        Self::DisableStealthModeIpsecExemption,
    ];

    pub const fn id(self) -> u16 {
        self as u16
    }

    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|setting| setting.id() == id)
    }
}

/// What a setting is set to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SettingValue {
    Number(u32),
    Text(String),
    /// The GUIDs of interfaces.
    Interfaces(Vec<Uuid>),
}

impl SettingValue {
    pub const fn number(&self) -> Option<u32> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }

    /// Reads the buffer of a setting. `None` when it does not have the layout of the setting.
    pub fn decode(setting: ProfileSetting, bytes: &[u8]) -> Option<Self> {
        Some(match setting {
            ProfileSetting::LogFilePath => {
                let (units, []) = bytes.as_chunks::<2>() else {
                    return None;
                };
                let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
                let end = units.iter().position(|unit| *unit == 0)?;
                Self::Text(String::from_utf16(units.get(..end)?).ok()?)
            }
            ProfileSetting::DisabledInterfaces => Self::Interfaces(interfaces(bytes)?),
            _ => Self::Number(u32::from_le_bytes(bytes.try_into().ok()?)),
        })
    }

    /// The buffer of a setting, as a 64-bit server gives it.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Number(number) => number.to_le_bytes().to_vec(),
            Self::Text(text) => text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
            Self::Interfaces(ids) => {
                let count = u32::try_from(ids.len()).unwrap_or(u32::MAX);
                let mut bytes = u64::from(count).to_le_bytes().to_vec();
                bytes.extend(u64::from(!ids.is_empty()).to_le_bytes());
                bytes.extend(ids.iter().flat_map(Uuid::to_le_bytes));
                bytes
            }
        }
    }
}

/// `FW_INTERFACE_LUIDS` as it is in the memory of the server, whose pointers have 4 or 8 bytes: the count, the pointer,
/// then the GUIDs.
fn interfaces(bytes: &[u8]) -> Option<Vec<Uuid>> {
    let (count, _) = bytes.split_first_chunk::<4>()?;
    let count = usize::try_from(u32::from_le_bytes(*count)).ok()?;
    let ids = count.checked_mul(16)?;
    let header = [16, 8]
        .into_iter()
        .find(|header| bytes.len().checked_sub(*header) == Some(ids))?;
    let (ids, _) = bytes.get(header..)?.as_chunks::<16>();
    Some(ids.iter().map(|id| Uuid::from_le_bytes(*id)).collect())
}

impl fmt::Display for SettingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(number) => write!(f, "{number}"),
            Self::Text(text) => f.write_str(text),
            Self::Interfaces(ids) => {
                for (index, id) in ids.iter().enumerate() {
                    write!(f, "{}{id}", if index == 0 { "" } else { ", " })?;
                }
                Ok(())
            }
        }
    }
}

/// What happens to traffic that no rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefaultAction {
    Allow,
    Block,
    /// A value that the specification does not have.
    Other(u32),
}

impl From<u32> for DefaultAction {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Allow,
            1 => Self::Block,
            other => Self::Other(other),
        }
    }
}

/// The settings that a store has for a profile. `None` is what it does not set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileSettings {
    /// Whether the firewall is on.
    pub enabled: Option<bool>,
    pub default_inbound: Option<DefaultAction>,
    pub default_outbound: Option<DefaultAction>,
    /// All inbound traffic is blocked, whatever the rules allow.
    pub shielded: Option<bool>,
    pub stealth_mode_disabled: Option<bool>,
    pub stealth_mode_ipsec_exemption_disabled: Option<bool>,
    pub unicast_responses_disabled: Option<bool>,
    pub inbound_notifications_disabled: Option<bool>,
    pub log_dropped_packets: Option<bool>,
    pub log_successful_connections: Option<bool>,
    pub log_ignored_rules: Option<bool>,
    /// In KB.
    pub log_max_file_size: Option<u32>,
    pub log_file_path: Option<String>,
    pub allow_authorized_applications_merge: Option<bool>,
    pub allow_globally_open_ports_merge: Option<bool>,
    pub allow_local_policy_merge: Option<bool>,
    pub allow_local_ipsec_policy_merge: Option<bool>,
    /// The interfaces without a firewall.
    pub disabled_interfaces: Option<Vec<Uuid>>,
}

impl ProfileSettings {
    /// Takes in the value of one setting.
    pub fn set(&mut self, setting: ProfileSetting, value: SettingValue) {
        let number = value.number();
        let flag = number.map(|number| number != 0);
        match setting {
            ProfileSetting::EnableFirewall => self.enabled = flag,
            ProfileSetting::DisableStealthMode => self.stealth_mode_disabled = flag,
            ProfileSetting::Shielded => self.shielded = flag,
            ProfileSetting::DisableUnicastResponses => self.unicast_responses_disabled = flag,
            ProfileSetting::LogDroppedPackets => self.log_dropped_packets = flag,
            ProfileSetting::LogSuccessfulConnections => self.log_successful_connections = flag,
            ProfileSetting::LogIgnoredRules => self.log_ignored_rules = flag,
            ProfileSetting::LogMaxFileSize => self.log_max_file_size = number,
            ProfileSetting::LogFilePath => {
                self.log_file_path = match value {
                    SettingValue::Text(path) => Some(path),
                    _ => None,
                }
            }
            ProfileSetting::DisableInboundNotifications => self.inbound_notifications_disabled = flag,
            ProfileSetting::AllowAuthorizedApplicationsMerge => self.allow_authorized_applications_merge = flag,
            ProfileSetting::AllowGloballyOpenPortsMerge => self.allow_globally_open_ports_merge = flag,
            ProfileSetting::AllowLocalPolicyMerge => self.allow_local_policy_merge = flag,
            ProfileSetting::AllowLocalIpsecPolicyMerge => self.allow_local_ipsec_policy_merge = flag,
            ProfileSetting::DisabledInterfaces => {
                self.disabled_interfaces = match value {
                    SettingValue::Interfaces(ids) => Some(ids),
                    _ => None,
                }
            }
            ProfileSetting::DefaultOutboundAction => self.default_outbound = number.map(DefaultAction::from),
            ProfileSetting::DefaultInboundAction => self.default_inbound = number.map(DefaultAction::from),
            ProfileSetting::DisableStealthModeIpsecExemption => self.stealth_mode_ipsec_exemption_disabled = flag,
        }
    }
}
