//! Firewall rules, in each of the structures that the versions of the protocol have for them.

use core::fmt;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum,
    NdrSyntax, NdrType, Ref, WideString,
};

use crate::conditions::{
    Addresses, AddressesLayout, IcmpLayout, IcmpType, Metadata, MetadataLayout, Platform, Ports, PortsLayout, items,
    list,
};
use crate::list::List;
use crate::status::RuleStatus;
use crate::values::{
    Action, Direction, InterfaceTypes, ListFlags, Origin, Profiles, RuleFlags, RuleFlags2, TrustTuples,
};

/// The most rules in a list. The specification has no limit.
pub const MAX_RULES: usize = 1 << 16;
/// The most characters in a text of a rule.
const MAX_TEXT: usize = 10_000;
/// The most characters in the identifier of a rule.
const MAX_ID: usize = 511;
/// In [`Rule::reserved`]: the structure has metadata.
const HAS_METADATA: u32 = 1;

/// The structure that a rule has on the wire. Each one has the fields of the one before and more; the structures of
/// the later versions of the protocol are the same as the last one here before them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleFormat {
    /// `FW_RULE2_0`: Windows Vista and Windows Server 2008.
    V2_0,
    /// `FW_RULE2_10`: Windows 7 and Windows Server 2008 R2.
    V2_10,
    /// `FW_RULE2_20`: Windows 8, Windows Server 2012 and their R2. Local users and packages.
    V2_20,
    /// `FW_RULE2_24`: Windows 10. Network names.
    V2_24,
    /// `FW_RULE2_25`. More flags.
    V2_25,
    /// `FW_RULE2_26`: Windows Server 2016. Remote server names.
    V2_26,
    /// `FW_RULE2_27`: Windows 10 1703 to Windows Server 2019. Binary names and compartments.
    V2_27,
    /// `FW_RULE2_31`: Windows Server 2022 and Windows 11. Dynamic keyword addresses.
    V2_31,
    /// `FW_RULE`: Windows Server 2025. Package family names.
    V2_33,
}

/// The operations of a [`RuleFormat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleOperations {
    pub add: u16,
    pub set: u16,
    pub list: u16,
}

impl RuleFormat {
    pub const ALL: [Self; 9] = [
        Self::V2_0,
        Self::V2_10,
        Self::V2_20,
        Self::V2_24,
        Self::V2_25,
        Self::V2_26,
        Self::V2_27,
        Self::V2_31,
        Self::V2_33,
    ];

    /// The first version of the protocol with this structure.
    pub const fn version(self) -> u16 {
        match self {
            Self::V2_0 => 0x0200,
            Self::V2_10 => 0x020A,
            Self::V2_20 => 0x0214,
            Self::V2_24 => 0x0218,
            Self::V2_25 => 0x0219,
            Self::V2_26 => 0x021A,
            Self::V2_27 => 0x021B,
            Self::V2_31 => 0x021F,
            Self::V2_33 => 0x0221,
        }
    }

    /// The structure of a version of the protocol.
    pub fn for_version(version: u16) -> Option<Self> {
        Self::ALL.into_iter().rev().find(|format| format.version() <= version)
    }

    pub const fn operations(self) -> RuleOperations {
        let (add, set, list) = match self {
            Self::V2_0 => (5, 6, 9),
            Self::V2_10 => (46, 47, 48),
            Self::V2_20 => (66, 67, 68),
            Self::V2_24 => (70, 71, 72),
            Self::V2_25 => (74, 75, 76),
            Self::V2_26 => (78, 79, 80),
            Self::V2_27 => (82, 83, 84),
            Self::V2_31 => (86, 87, 88),
            Self::V2_33 => (90, 91, 92),
        };
        RuleOperations { add, set, list }
    }
}

/// `2.31`.
pub(crate) fn version_text(version: u16) -> String {
    format!("{}.{}", version >> 8, version & 0xFF)
}

impl fmt::Display for RuleFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&version_text(self.version()))
    }
}

/// The protocol of a rule, with the conditions that only this protocol has.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum Protocol {
    #[default]
    Any,
    Tcp {
        local: Ports,
        remote: Ports,
    },
    Udp {
        local: Ports,
        remote: Ports,
    },
    /// Without types, all of them.
    IcmpV4(Vec<IcmpType>),
    /// Without types, all of them.
    IcmpV6(Vec<IcmpType>),
    /// The number of another protocol.
    Other(u16),
}

impl Protocol {
    /// All protocols.
    pub const ANY_NUMBER: u16 = 256;

    pub fn tcp(local: impl Into<Ports>) -> Self {
        Self::Tcp {
            local: local.into(),
            remote: Ports::ANY,
        }
    }

    pub fn udp(local: impl Into<Ports>) -> Self {
        Self::Udp {
            local: local.into(),
            remote: Ports::ANY,
        }
    }

    /// The number of the protocol, 256 for all.
    pub const fn number(&self) -> u16 {
        match self {
            Self::Any => Self::ANY_NUMBER,
            Self::Tcp { .. } => 6,
            Self::Udp { .. } => 17,
            Self::IcmpV4(_) => 1,
            Self::IcmpV6(_) => 58,
            Self::Other(number) => *number,
        }
    }

    /// The local and the remote ports.
    pub const fn ports(&self) -> Option<(&Ports, &Ports)> {
        match self {
            Self::Tcp { local, remote } | Self::Udp { local, remote } => Some((local, remote)),
            _ => None,
        }
    }
}

/// How a server gave a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reading {
    /// What the structure could hold.
    pub format: RuleFormat,
    /// What the server was asked to replace.
    pub flags: ListFlags,
}

/// A firewall rule (`FW_RULE`).
///
/// All its conditions must match. An empty condition matches everything, so nothing that a server gives is left out
/// here: what has no name stays a number, and [`unseen`](Self::unseen) says when the server itself left something out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rule {
    /// The version of the protocol that the rule was written for. 0 in a new rule: the client fills it in.
    pub schema_version: u16,
    /// Names the rule in its store, often a GUID in braces.
    pub id: String,
    /// A text, or a reference to one such as `@FirewallAPI.dll,-28502`.
    pub name: Option<String>,
    pub description: Option<String>,
    pub profiles: Profiles,
    pub direction: Direction,
    pub protocol: Protocol,
    pub local_addresses: Addresses,
    pub remote_addresses: Addresses,
    /// The GUIDs of interfaces.
    pub interfaces: Vec<Uuid>,
    pub interface_types: InterfaceTypes,
    /// The path of the program, or `System`.
    pub application: Option<String>,
    /// The short name of a service, or `*` for any service.
    pub service: Option<String>,
    pub action: Action,
    pub flags: RuleFlags,
    /// The computers that may connect, in SDDL.
    pub remote_machines: Option<String>,
    /// The users that may connect, in SDDL.
    pub remote_users: Option<String>,
    /// The group that shows the rule with others (`wszEmbeddedContext`).
    pub group: Option<String>,
    /// The versions of Windows that enforce the rule. None is all of them.
    pub platforms: Vec<Platform>,
    pub status: RuleStatus,
    pub origin: Origin,
    /// The group policy object that the rule comes from.
    pub gpo_name: Option<String>,
    /// The flags of the structure itself. The first says that it has metadata.
    pub reserved: u32,

    // Since 2.10.
    pub metadata: Option<Metadata>,

    // Since 2.20.
    /// The users that the rule is for, in SDDL.
    pub local_users: Option<String>,
    /// The SID of an app package.
    pub package_id: Option<String>,
    /// The SID of the user that the rule belongs to.
    pub local_user_owner: Option<String>,
    pub trust_tuples: TrustTuples,

    // Since 2.24.
    /// The rule is only for these networks.
    pub network_names: Vec<String>,
    pub security_realm: Option<String>,

    // Since 2.25.
    pub flags2: RuleFlags2,

    // Since 2.26.
    pub remote_server_names: Vec<String>,

    // Since 2.27.
    /// The fully qualified name of a signed program.
    pub binary_name: Option<String>,
    /// The network compartment. 0 is any.
    pub compartment: u32,

    // Since 2.31.
    pub provider_context: Uuid,
    /// The identifiers of dynamic keyword addresses: remote addresses that are kept apart from the rule.
    pub remote_dynamic_keywords: Vec<Uuid>,

    // Since 2.33.
    pub package_family_name: Option<String>,

    /// Set in the rules that a server gives.
    pub reading: Option<Reading>,
}

impl Rule {
    /// A rule for all profiles that matches all traffic in one direction, to add conditions to. It is not
    /// [enabled](Self::enabled).
    pub fn new(id: impl Into<String>, name: impl Into<String>, direction: Direction, action: Action) -> Self {
        Self {
            id: id.into(),
            name: Some(name.into()),
            profiles: Profiles::ALL,
            direction,
            action,
            status: RuleStatus::OK,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn enabled(mut self) -> Self {
        self.set_enabled(true);
        self
    }

    /// Whether the rule is enabled. The computer may still not enforce it: its firewall is off, or a policy goes
    /// before. [`Metadata::states`] tells.
    pub const fn is_enabled(&self) -> bool {
        self.flags.contains(RuleFlags::ACTIVE)
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.flags = if enabled {
            self.flags.with(RuleFlags::ACTIVE)
        } else {
            self.flags.without(RuleFlags::ACTIVE)
        };
    }

    /// Why this may not be the whole rule, or not the rule as it is stored: empty when it is.
    ///
    /// A rule with such a reason may match less traffic than its conditions say. The client does not write it back.
    pub fn unseen(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        if matches!(self.status.class(), RuleStatus::PARTIALLY_IGNORED | RuleStatus::IGNORED) {
            reasons.push(format!("the server ignores a part of the rule ({})", self.status));
        }
        if let Some(reading) = self.reading {
            if RuleFormat::for_version(self.schema_version).is_some_and(|needed| needed > reading.format) {
                reasons.push(format!(
                    "a rule of version {}, read as version {}",
                    version_text(self.schema_version),
                    reading.format
                ));
            }
            let resolved = ListFlags::RESOLVE_NAME
                | ListFlags::RESOLVE_DESCRIPTION
                | ListFlags::RESOLVE_APPLICATION
                | ListFlags::RESOLVE_KEYWORD;
            if reading.flags.0 & resolved.0 != 0 {
                reasons.push("the server replaced references by what they stand for".to_owned());
            }
        }
        if self.texts().any(|(_, text)| text.contains(char::REPLACEMENT_CHARACTER)) {
            reasons.push("a text is not valid UTF-16".to_owned());
        }
        reasons
    }

    /// The values of the rule that have no name here. Its conditions are there, but what they mean is not known.
    pub fn unknown(&self) -> Vec<String> {
        let mut found = Vec::new();
        let mut check = |what: &str, bits: u32| {
            if bits != 0 {
                found.push(format!("{what} {bits:#x}"));
            }
        };
        check("profiles", self.profiles.unknown());
        check("flags", self.flags.unknown().into());
        check("flags2", self.flags2.unknown().into());
        check("interface types", self.interface_types.unknown());
        check("trust tuples", self.trust_tuples.unknown());
        for (side, addresses) in [("local", &self.local_addresses), ("remote", &self.remote_addresses)] {
            let keywords = addresses.v4_keywords | addresses.v6_keywords;
            check(&format!("{side} address keywords"), keywords.unknown());
        }
        if let Some((local, remote)) = self.protocol.ports() {
            check("local port keywords", local.keywords.unknown().into());
            check("remote port keywords", remote.keywords.unknown().into());
        }
        if self.direction.name().is_none() {
            found.push(format!("direction {}", self.direction));
        }
        if self.action.name().is_none() {
            found.push(format!("action {}", self.action));
        }
        found
    }

    /// The first structure that holds all of the rule, and the condition that needs it.
    fn needs(&self) -> (RuleFormat, &'static str) {
        let mut needs = (RuleFormat::V2_0, "");
        for (set, format, what) in [
            (self.metadata.is_some(), RuleFormat::V2_10, "metadata"),
            (self.local_users.is_some(), RuleFormat::V2_20, "local users"),
            (self.package_id.is_some(), RuleFormat::V2_20, "a package"),
            (self.local_user_owner.is_some(), RuleFormat::V2_20, "an owner"),
            (!self.trust_tuples.is_empty(), RuleFormat::V2_20, "trust tuples"),
            (!self.network_names.is_empty(), RuleFormat::V2_24, "network names"),
            (self.security_realm.is_some(), RuleFormat::V2_24, "a security realm"),
            (!self.flags2.is_empty(), RuleFormat::V2_25, "the second flags"),
            (
                !self.remote_server_names.is_empty(),
                RuleFormat::V2_26,
                "remote server names",
            ),
            (self.binary_name.is_some(), RuleFormat::V2_27, "a binary name"),
            (self.compartment != 0, RuleFormat::V2_27, "a compartment"),
            (!self.provider_context.is_nil(), RuleFormat::V2_31, "a provider context"),
            (
                !self.remote_dynamic_keywords.is_empty(),
                RuleFormat::V2_31,
                "dynamic keyword addresses",
            ),
            (
                self.package_family_name.is_some(),
                RuleFormat::V2_33,
                "a package family name",
            ),
        ] {
            if set && format > needs.0 {
                needs = (format, what);
            }
        }
        needs
    }

    /// The first structure that holds all of the rule.
    pub fn format(&self) -> RuleFormat {
        self.needs().0
    }

    fn texts(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let optional = [
            ("name", &self.name),
            ("description", &self.description),
            ("application", &self.application),
            ("service", &self.service),
            ("remote machines", &self.remote_machines),
            ("remote users", &self.remote_users),
            ("group", &self.group),
            ("GPO name", &self.gpo_name),
            ("local users", &self.local_users),
            ("package", &self.package_id),
            ("owner", &self.local_user_owner),
            ("security realm", &self.security_realm),
            ("binary name", &self.binary_name),
            ("package family name", &self.package_family_name),
        ];
        let networks = self.network_names.iter().map(|name| ("network name", name.as_str()));
        let servers = self
            .remote_server_names
            .iter()
            .map(|name| ("remote server name", name.as_str()));
        core::iter::once(("identifier", self.id.as_str()))
            .chain(
                optional
                    .into_iter()
                    .filter_map(|(what, text)| Some((what, text.as_deref()?))),
            )
            .chain(networks)
            .chain(servers)
    }

    /// Fails when the structure cannot hold all of the rule, or when a text would arrive as another one.
    fn check(&self, format: RuleFormat) -> EncodeResult<()> {
        let refuse = |field, reason: String| Err(EncodeError::invalid_field("Rule", field, reason));
        let (needed, what) = self.needs();
        if needed > format {
            return refuse(
                "version",
                format!("the rule has {what}, which needs version {needed}, and this is {format}"),
            );
        }
        if self.reserved & HAS_METADATA != u32::from(self.metadata.is_some()) {
            return refuse("reserved", "it must say whether there is metadata".to_owned());
        }
        for (what, text) in self.texts() {
            if text.contains(['\0', char::REPLACEMENT_CHARACTER]) {
                return refuse("text", format!("the {what} has a character that cannot be written"));
            }
            let most = if what == "identifier" { MAX_ID } else { MAX_TEXT };
            if text.encode_utf16().count() > most {
                return refuse("text", format!("the {what} has more than {most} characters"));
            }
        }
        Ok(())
    }

    /// The rule as a server takes it: checked, and without what only a server fills in.
    pub(crate) fn to_write(&self, version: u16) -> Result<Self, String> {
        if let Some(reason) = self.unseen().into_iter().next() {
            return Err(format!("this may not be the whole rule: {reason}"));
        }
        if self.schema_version > version {
            return Err(format!(
                "the rule is of version {}, and the server takes {}",
                version_text(self.schema_version),
                version_text(version)
            ));
        }
        if self.id.is_empty() {
            return Err("the rule has no identifier".to_owned());
        }
        // The server keeps a rule as text with this separator.
        for (what, text) in self.texts() {
            if matches!(what, "identifier" | "name" | "description" | "group") && text.contains('|') {
                return Err(format!("the {what} has a |"));
            }
        }
        Ok(Self {
            schema_version: match self.schema_version {
                0 => version,
                schema => schema.max(self.format().version()),
            },
            status: RuleStatus::OK,
            origin: Origin::INVALID,
            gpo_name: None,
            reserved: 0,
            metadata: None,
            reading: None,
            ..self.clone()
        })
    }
}

/// The union of a rule: a protocol number, then the conditions of this protocol.
#[derive(Debug, Clone)]
struct ProtocolLayout {
    number: u16,
    arm: Arm,
}

#[derive(Debug, Clone)]
enum Arm {
    Ports(PortsLayout, PortsLayout),
    Icmp(List<IcmpLayout>),
    Empty,
}

impl Default for ProtocolLayout {
    fn default() -> Self {
        Self {
            number: Protocol::ANY_NUMBER,
            arm: Arm::Empty,
        }
    }
}

impl From<Protocol> for ProtocolLayout {
    fn from(protocol: Protocol) -> Self {
        let number = protocol.number();
        let arm = match protocol {
            Protocol::Tcp { local, remote } | Protocol::Udp { local, remote } => {
                Arm::Ports(local.into(), remote.into())
            }
            Protocol::IcmpV4(types) | Protocol::IcmpV6(types) => Arm::Icmp(list(types)),
            Protocol::Any | Protocol::Other(_) => Arm::Empty,
        };
        Self { number, arm }
    }
}

impl From<ProtocolLayout> for Protocol {
    fn from(layout: ProtocolLayout) -> Self {
        match (layout.number, layout.arm) {
            (6, Arm::Ports(local, remote)) => Self::Tcp {
                local: local.into(),
                remote: remote.into(),
            },
            (_, Arm::Ports(local, remote)) => Self::Udp {
                local: local.into(),
                remote: remote.into(),
            },
            (1, Arm::Icmp(types)) => Self::IcmpV4(items(types)),
            (_, Arm::Icmp(types)) => Self::IcmpV6(items(types)),
            (Self::ANY_NUMBER, Arm::Empty) => Self::Any,
            (number, Arm::Empty) => Self::Other(number),
        }
    }
}

impl NdrType for ProtocolLayout {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for ProtocolLayout {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        // `Protocol::Other` with the number of a protocol that has conditions.
        if matches!(self.arm, Arm::Empty) && matches!(self.number, 1 | 6 | 17 | 58) || self.number > 256 {
            return Err(EncodeError::invalid_field(
                "Rule",
                "protocol",
                format!("{} is not another protocol", self.number),
            ));
        }
        self.number.encode_inline(e)?;
        let align = Self::alignment(e.syntax());
        e.align_ndr64(align);
        self.number.encode_inline(e)?;
        e.align_ndr64(align);
        match &self.arm {
            Arm::Ports(local, remote) => {
                local.encode_inline(e)?;
                remote.encode_inline(e)
            }
            Arm::Icmp(types) => types.encode_inline(e),
            Arm::Empty => Ok(()),
        }
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        match &self.arm {
            Arm::Ports(local, remote) => {
                local.encode_deferred(e)?;
                remote.encode_deferred(e)
            }
            Arm::Icmp(types) => types.encode_deferred(e),
            Arm::Empty => Ok(()),
        }
    }
}

impl NdrDecode for ProtocolLayout {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let number = u16::decode_inline(d)?;
        let align = Self::alignment(d.syntax());
        d.align_ndr64(align)?;
        let discriminant = u16::decode_inline(d)?;
        if discriminant != number || number > Protocol::ANY_NUMBER {
            return Err(DecodeError::invalid_field(
                "Rule",
                "protocol",
                format!("{number}, with the conditions of {discriminant}"),
            ));
        }
        d.align_ndr64(align)?;
        let arm = match number {
            6 | 17 => Arm::Ports(PortsLayout::decode_inline(d)?, PortsLayout::decode_inline(d)?),
            1 | 58 => Arm::Icmp(List::decode_inline(d)?),
            _ => Arm::Empty,
        };
        Ok(Self { number, arm })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        match &mut self.arm {
            Arm::Ports(local, remote) => {
                local.decode_deferred(d)?;
                remote.decode_deferred(d)
            }
            Arm::Icmp(types) => types.decode_deferred(d),
            Arm::Empty => Ok(()),
        }
    }
}

macro_rules! rule_layout {
    ($($format:ident { $($field:ident: $ty:ty,)* })*) => {
        /// The fields of a rule after `pNext`, those of a later version than the format left out.
        #[derive(Default)]
        struct RuleLayout {
            $($($field: $ty,)*)*
        }

        impl RuleLayout {
            fn encode_inline(&self, format: RuleFormat, has_next: bool, e: &mut NdrEncoder) -> EncodeResult<()> {
                let align = e.syntax().pointer_size();
                e.align(align);
                e.write_pointer(has_next);
                $(if format >= RuleFormat::$format {
                    $(self.$field.encode_inline(e)?;)*
                })*
                e.align_ndr64(align);
                Ok(())
            }

            fn encode_deferred(&self, format: RuleFormat, e: &mut NdrEncoder) -> EncodeResult<()> {
                $(if format >= RuleFormat::$format {
                    $(self.$field.encode_deferred(e)?;)*
                })*
                Ok(())
            }

            /// The rule, and whether another one follows.
            fn decode_inline(format: RuleFormat, d: &mut NdrDecoder<'_>) -> DecodeResult<(Self, bool)> {
                let align = d.syntax().pointer_size();
                d.align(align)?;
                let has_next = d.read_pointer()? != 0;
                let mut rule = Self::default();
                $(if format >= RuleFormat::$format {
                    $(rule.$field = NdrDecode::decode_inline(d)?;)*
                })*
                d.align_ndr64(align)?;
                Ok((rule, has_next))
            }

            fn decode_deferred(&mut self, format: RuleFormat, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
                $(if format >= RuleFormat::$format {
                    $(self.$field.decode_deferred(d)?;)*
                })*
                Ok(())
            }
        }
    };
}

type Text = Option<WideString>;

rule_layout! {
    V2_0 {
        schema_version: u16,
        id: Ref<WideString>,
        name: Text,
        description: Text,
        profiles: u32,
        direction: NdrEnum,
        protocol: ProtocolLayout,
        local_addresses: AddressesLayout,
        remote_addresses: AddressesLayout,
        interfaces: List<Uuid>,
        interface_types: u32,
        application: Text,
        service: Text,
        action: NdrEnum,
        flags: u16,
        remote_machines: Text,
        remote_users: Text,
        group: Text,
        platforms: List<Platform>,
        status: u32,
        origin: NdrEnum,
        gpo_name: Text,
        reserved: u32,
    }
    V2_10 {
        metadata: Option<Vec<MetadataLayout>>,
    }
    V2_20 {
        local_users: Text,
        package_id: Text,
        local_user_owner: Text,
        trust_tuples: u32,
    }
    V2_24 {
        network_names: List<Text>,
        security_realm: Text,
    }
    V2_25 {
        flags2: u16,
    }
    V2_26 {
        remote_server_names: List<Text>,
    }
    V2_27 {
        binary_name: Text,
        compartment: u32,
    }
    V2_31 {
        provider_context: Uuid,
        remote_dynamic_keywords: List<Uuid>,
    }
    V2_33 {
        package_family_name: Text,
    }
}

fn wide(text: Option<&String>) -> Text {
    text.map(|text| WideString(text.clone()))
}

fn text(text: Text) -> Option<String> {
    text.map(|text| text.0)
}

fn wides(names: &[String]) -> List<Text> {
    names.iter().map(|name| wide(Some(name))).collect::<Vec<_>>().into()
}

/// A null name does not decode: without it, the rule would look narrower or wider.
fn names(names: List<Text>) -> DecodeResult<Vec<String>> {
    names
        .into_vec()
        .into_iter()
        .map(|name| text(name).ok_or_else(|| DecodeError::invalid_field("Rule", "names", "a name is null")))
        .collect()
}

impl From<&Rule> for RuleLayout {
    fn from(rule: &Rule) -> Self {
        Self {
            schema_version: rule.schema_version,
            id: Ref(WideString(rule.id.clone())),
            name: wide(rule.name.as_ref()),
            description: wide(rule.description.as_ref()),
            profiles: rule.profiles.0,
            direction: NdrEnum(rule.direction.0),
            protocol: rule.protocol.clone().into(),
            local_addresses: rule.local_addresses.clone().into(),
            remote_addresses: rule.remote_addresses.clone().into(),
            interfaces: rule.interfaces.clone().into(),
            interface_types: rule.interface_types.0,
            application: wide(rule.application.as_ref()),
            service: wide(rule.service.as_ref()),
            action: NdrEnum(rule.action.0),
            flags: rule.flags.0,
            remote_machines: wide(rule.remote_machines.as_ref()),
            remote_users: wide(rule.remote_users.as_ref()),
            group: wide(rule.group.as_ref()),
            platforms: rule.platforms.clone().into(),
            status: rule.status.0,
            origin: NdrEnum(rule.origin.0),
            gpo_name: wide(rule.gpo_name.as_ref()),
            reserved: rule.reserved,
            metadata: rule.metadata.clone().map(|metadata| vec![metadata.into()]),
            local_users: wide(rule.local_users.as_ref()),
            package_id: wide(rule.package_id.as_ref()),
            local_user_owner: wide(rule.local_user_owner.as_ref()),
            trust_tuples: rule.trust_tuples.0,
            network_names: wides(&rule.network_names),
            security_realm: wide(rule.security_realm.as_ref()),
            flags2: rule.flags2.0,
            remote_server_names: wides(&rule.remote_server_names),
            binary_name: wide(rule.binary_name.as_ref()),
            compartment: rule.compartment,
            provider_context: rule.provider_context,
            remote_dynamic_keywords: rule.remote_dynamic_keywords.clone().into(),
            package_family_name: wide(rule.package_family_name.as_ref()),
        }
    }
}

impl RuleLayout {
    fn into_rule(self, reading: Reading) -> DecodeResult<Rule> {
        let metadata = self.metadata.unwrap_or_default();
        // `size_is((Reserved & 1) ? 1 : 0)`; a server may leave out what it announces.
        if metadata.len() > usize::from(self.reserved & HAS_METADATA != 0) {
            return Err(DecodeError::invalid_field(
                "Rule",
                "metadata",
                format!("{} elements, for flags {:#x}", metadata.len(), self.reserved),
            ));
        }
        Ok(Rule {
            schema_version: self.schema_version,
            id: self.id.0.0,
            name: text(self.name),
            description: text(self.description),
            profiles: Profiles(self.profiles),
            direction: Direction(self.direction.0),
            protocol: self.protocol.into(),
            local_addresses: self.local_addresses.into(),
            remote_addresses: self.remote_addresses.into(),
            interfaces: self.interfaces.into_vec(),
            interface_types: InterfaceTypes(self.interface_types),
            application: text(self.application),
            service: text(self.service),
            action: Action(self.action.0),
            flags: RuleFlags(self.flags),
            remote_machines: text(self.remote_machines),
            remote_users: text(self.remote_users),
            group: text(self.group),
            platforms: self.platforms.into_vec(),
            status: RuleStatus(self.status),
            origin: Origin(self.origin.0),
            gpo_name: text(self.gpo_name),
            reserved: self.reserved,
            metadata: metadata.into_iter().next().map(Metadata::from),
            local_users: text(self.local_users),
            package_id: text(self.package_id),
            local_user_owner: text(self.local_user_owner),
            trust_tuples: TrustTuples(self.trust_tuples),
            network_names: names(self.network_names)?,
            security_realm: text(self.security_realm),
            flags2: RuleFlags2(self.flags2),
            remote_server_names: names(self.remote_server_names)?,
            binary_name: text(self.binary_name),
            compartment: self.compartment,
            provider_context: self.provider_context,
            remote_dynamic_keywords: self.remote_dynamic_keywords.into_vec(),
            package_family_name: text(self.package_family_name),
            reading: Some(reading),
        })
    }
}

/// Writes rules as a linked list, without the pointer to the first one.
///
/// `pNext` is the first pointer of a rule, so the whole next rule comes between the fields of a rule and what its other
/// pointers point to. On the wire that is the fields of all rules, then what they point to from the last rule to the
/// first: no recursion is needed, however long the list is.
pub(crate) fn encode_rules(rules: &[Rule], format: RuleFormat, e: &mut NdrEncoder) -> EncodeResult<()> {
    for rule in rules {
        rule.check(format)?;
    }
    let layouts: Vec<_> = rules.iter().map(RuleLayout::from).collect();
    for (index, layout) in layouts.iter().enumerate() {
        layout.encode_inline(format, index + 1 < layouts.len(), e)?;
    }
    layouts
        .iter()
        .rev()
        .try_for_each(|layout| layout.encode_deferred(format, e))
}

/// Reads a linked list of `count` rules. The pointers are only looked at for null: a list cannot go back to a rule, and
/// one that goes on longer than its count is refused.
pub(crate) fn decode_rules(count: usize, reading: Reading, d: &mut NdrDecoder<'_>) -> DecodeResult<Vec<Rule>> {
    let refuse = |reason: String| Err(DecodeError::invalid_field("Rule", "list", reason));
    if count > MAX_RULES {
        return refuse(format!("{count} rules, above {MAX_RULES}"));
    }
    let mut layouts = Vec::new();
    loop {
        let (layout, has_next) = RuleLayout::decode_inline(reading.format, d)?;
        layouts.push(layout);
        match (has_next, layouts.len() < count) {
            (true, true) => {}
            (false, false) if layouts.len() == count => break,
            (false, _) => return refuse(format!("{} rules, instead of {count}", layouts.len())),
            (true, false) => return refuse(format!("more than {count} rules")),
        }
    }
    for layout in layouts.iter_mut().rev() {
        layout.decode_deferred(reading.format, d)?;
    }
    layouts.into_iter().map(|layout| layout.into_rule(reading)).collect()
}
