//! The numbers of the protocol: flags and choices that keep the values that have no name here.

use core::fmt;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;

/// The interface of the firewall, on a dynamic TCP port. The server takes only calls with
/// [`PKT_PRIVACY`](ironmsrpc_pdu::AuthLevel::PKT_PRIVACY).
pub const FASP: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x6b5b_dd1e,
        0x528c,
        0x422c,
        [0xaf, 0x8c, 0xa4, 0x07, 0x9b, 0xe4, 0xfe, 0x48],
    ),
    1,
    0,
);

macro_rules! flags {
    ($($(#[$meta:meta])* $name:ident: $ty:ty { $($(#[$fmeta:meta])* $flag:ident = $value:literal,)* })*) => {$(
        $(#[$meta])*
        ///
        /// Bits without a name here stay in the value: see `unknown`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub $ty);

        impl $name {
            $($(#[$fmeta])* pub const $flag: Self = Self($value);)*

            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Whether all the bits of `other` are set.
            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            #[must_use]
            pub const fn with(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            #[must_use]
            pub const fn without(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// The bits that have no name here.
            pub const fn unknown(self) -> $ty {
                self.0 & !(0 $(| $value)*)
            }
        }

        impl core::ops::BitOr for $name {
            type Output = Self;

            fn bitor(self, other: Self) -> Self {
                self.with(other)
            }
        }

        impl fmt::Display for $name {
            /// The names of the flags, then the unknown bits as a number.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut separator = "";
                $(if self.contains(Self::$flag) {
                    write!(f, "{separator}{}", stringify!($flag))?;
                    separator = " | ";
                })*
                if self.unknown() != 0 || self.0 == 0 {
                    write!(f, "{separator}{:#x}", self.unknown())?;
                }
                Ok(())
            }
        }
    )*};
}

macro_rules! choices {
    ($($(#[$meta:meta])* $name:ident: $ty:ty { $($(#[$fmeta:meta])* $choice:ident = $value:literal,)* })*) => {$(
        $(#[$meta])*
        ///
        /// A value without a name here stays as it is: see `name`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub $ty);

        impl $name {
            $($(#[$fmeta])* pub const $choice: Self = Self($value);)*

            pub const fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($choice)),)*
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.name() {
                    Some(name) => f.write_str(name),
                    None => write!(f, "{:#x}", self.0),
                }
            }
        }
    )*};
}

flags! {
    /// The conditions on ports that are not numbers (`FW_PORT_KEYWORD`).
    PortKeywords: u16 {
        /// The ports that RPC servers get when they start.
        DYNAMIC_RPC = 0x1,
        /// The RPC endpoint mapper.
        RPC_ENDPOINT_MAPPER = 0x2,
        TEREDO = 0x4,
        /// IP over HTTPS, inbound.
        IP_TLS_IN = 0x8,
        /// IP over HTTPS, outbound.
        IP_TLS_OUT = 0x10,
        DHCP = 0x20,
        PLAYTO_DISCOVERY = 0x40,
        MDNS = 0x80,
        CORTANA_OUT = 0x100,
        PROXIMAL_TCP_CDP = 0x200,
    }
    /// The conditions on addresses that the computer resolves by itself (`FW_ADDRESS_KEYWORD`).
    AddressKeywords: u32 {
        LOCAL_SUBNET = 0x1,
        DNS = 0x2,
        DHCP = 0x4,
        WINS = 0x8,
        DEFAULT_GATEWAY = 0x10,
        INTRANET = 0x20,
        INTERNET = 0x40,
        PLAYTO_RENDERERS = 0x80,
        REMOTE_INTRANET = 0x100,
        CAPTIVE_PORTAL = 0x200,
        INTERNAL_LOCAL = 0x400,
    }
    /// The kinds of network interfaces of a rule (`FW_INTERFACE_TYPE`). None is all of them.
    InterfaceTypes: u32 {
        LAN = 0x1,
        WIRELESS = 0x2,
        REMOTE_ACCESS = 0x4,
        MOBILE_BROADBAND = 0x8,
    }
    /// `FW_TRUST_TUPLE_KEYWORD`.
    TrustTuples: u32 {
        PROXIMITY = 0x1,
        PROXIMITY_SHARING = 0x2,
        WFD_PRINT = 0x4,
        WFD_DISPLAY = 0x8,
        WFD_DEVICES = 0x10,
        WFD_KM_DRIVER = 0x20,
        UPNP = 0x40,
        WFD_CDP = 0x80,
    }
    /// How a rule acts (`FW_RULE_FLAGS`).
    RuleFlags: u16 {
        /// The rule is enabled.
        ACTIVE = 0x1,
        /// Only traffic that IPsec authenticated.
        AUTHENTICATE = 0x2,
        /// Only traffic that IPsec authenticated and encrypted.
        AUTHENTICATE_WITH_ENCRYPTION = 0x4,
        /// Traffic that came through a NAT edge device.
        ROUTEABLE_ADDRS_TRAVERSE = 0x8,
        LOOSE_SOURCE_MAPPED = 0x10,
        AUTH_WITH_NO_ENCAPSULATION = 0x20,
        AUTH_WITH_ENC_NEGOTIATE = 0x40,
        /// The application decides about edge traversal.
        ROUTEABLE_ADDRS_TRAVERSE_DEFER_APP = 0x80,
        /// The user decides about edge traversal.
        ROUTEABLE_ADDRS_TRAVERSE_DEFER_USER = 0x100,
        AUTHENTICATE_BYPASS_OUTBOUND = 0x200,
        ALLOW_PROFILE_CROSSING = 0x400,
        /// The conditions on remote addresses and ports are not looked at for the answers to outbound traffic: the
        /// rule is wider than they say.
        LOCAL_ONLY_MAPPED = 0x800,
        /// The list of local users has conditions.
        LUA_CONDITIONAL_ACE = 0x1000,
        BIND_TO_INTERFACE = 0x2000,
    }
    /// `FW_RULE_FLAGS2`.
    RuleFlags2: u16 {
        SYSTEMOS_ONLY = 0x1,
        GAMEOS_ONLY = 0x2,
        DEVMODE = 0x4,
        /// The remote server names have an empty one.
        EMPTY_REMOTE_NAME = 0x10,
        /// The rule is for all but the remote server names.
        NOT_REMOTE_NAME = 0x20,
        CALLOUT_AND_AUDIT = 0x80,
        APPCONTAINER_LOOPBACK = 0x100,
        /// The server replaced the name by the text that it refers to.
        INDIRECT_NAME_RESOLVED = 0x1000,
        /// The server replaced the description by the text that it refers to.
        INDIRECT_DESCRIPTION_RESOLVED = 0x2000,
    }
    /// What the server does with the rules that it lists (`FW_ENUM_RULES_FLAGS`).
    ListFlags: u16 {
        /// Gives the text that a name such as `@FirewallAPI.dll,-28502` refers to.
        RESOLVE_NAME = 0x1,
        RESOLVE_DESCRIPTION = 0x2,
        /// Replaces the variables in the path of the program.
        RESOLVE_APPLICATION = 0x4,
        /// Replaces the keywords by the addresses and ports that they stand for.
        RESOLVE_KEYWORD = 0x8,
        RESOLVE_GPO_NAME = 0x10,
        /// Only the rules that are enforced.
        EFFECTIVE = 0x20,
        /// Adds [`Metadata`](crate::Metadata) to the rules.
        INCLUDE_METADATA = 0x40,
    }
}

choices! {
    /// Where a policy is kept (`FW_STORE_TYPE`).
    StoreKind: u16 {
        /// What group policies set, all together. It is read only, and while they set nothing there is no such store:
        /// opening it fails with `error::FILE_NOT_FOUND`.
        GROUP_POLICY_RESULT = 1,
        /// What is set on the computer.
        LOCAL = 2,
        /// What the computer enforces: the other stores merged, and rules that last until it restarts.
        DYNAMIC = 5,
        /// One group policy object.
        GROUP_POLICY_OBJECT = 6,
        /// What a restoration of the defaults would set. It is read only.
        DEFAULTS = 7,
    }
    /// `FW_POLICY_ACCESS_RIGHT`.
    Access: u16 {
        READ = 1,
        READ_WRITE = 2,
    }
    /// `FW_DIRECTION`.
    Direction: u16 {
        INBOUND = 1,
        OUTBOUND = 2,
    }
    /// `FW_RULE_ACTION`.
    Action: u16 {
        /// Lets authenticated traffic through, whatever other rules block.
        ALLOW_BYPASS = 1,
        BLOCK = 2,
        ALLOW = 3,
    }
    /// Where a rule or a setting comes from (`FW_RULE_ORIGIN_TYPE`).
    Origin: u16 {
        /// Nothing said it.
        INVALID = 0,
        LOCAL = 1,
        GROUP_POLICY = 2,
        DYNAMIC = 3,
        AUTOGENERATED = 4,
        HARDCODED = 5,
        MDM = 6,
        HOST_LOCAL = 8,
        HOST_GROUP_POLICY = 9,
        HOST_DYNAMIC = 10,
        HOST_MDM = 11,
    }
    /// Why a rule is or is not enforced (`FW_ENFORCEMENT_STATE`).
    EnforcementState: u16 {
        FULL = 1,
        FIREWALL_OFF_IN_PROFILE = 2,
        CATEGORY_OFF = 3,
        DISABLED_OBJECT = 4,
        INACTIVE_PROFILE = 5,
        LOCAL_ADDRESS_RESOLUTION_EMPTY = 6,
        REMOTE_ADDRESS_RESOLUTION_EMPTY = 7,
        LOCAL_PORT_RESOLUTION_EMPTY = 8,
        REMOTE_PORT_RESOLUTION_EMPTY = 9,
        INTERFACE_RESOLUTION_EMPTY = 10,
        APPLICATION_RESOLUTION_EMPTY = 11,
        REMOTE_MACHINE_EMPTY = 12,
        REMOTE_USER_EMPTY = 13,
        LOCAL_GLOBAL_OPEN_PORTS_DISALLOWED = 14,
        LOCAL_AUTHORIZED_APPLICATIONS_DISALLOWED = 15,
        LOCAL_FIREWALL_RULES_DISALLOWED = 16,
        LOCAL_CONSEC_RULES_DISALLOWED = 17,
        MISMATCHED_PLATFORM = 18,
        OPTIMIZED_OUT = 19,
        LOCAL_USER_EMPTY = 20,
        TRANSPORT_MACHINE_SD_EMPTY = 21,
        TRANSPORT_USER_SD_EMPTY = 22,
        TUPLE_RESOLUTION_EMPTY = 23,
        NETNAME_RESOLUTION_EMPTY = 24,
        DUPLICATE = 25,
    }
    /// What part of the firewall another product does (`FW_RULE_CATEGORY`).
    RuleCategory: u32 {
        BOOT = 0,
        STEALTH = 1,
        FIREWALL = 2,
        CONNECTION_SECURITY = 3,
    }
}

/// Profiles, as bits (`FW_PROFILE_TYPE`).
///
/// Bits without a name here stay in the value: see [`unknown`](Self::unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Profiles(pub u32);

impl Profiles {
    pub const DOMAIN: Self = Self(1);
    pub const PRIVATE: Self = Self(2);
    pub const PUBLIC: Self = Self(4);
    /// All profiles, also those that later versions add.
    pub const ALL: Self = Self(0x7FFF_FFFF);
    /// Only to list rules: the profiles in use.
    pub const CURRENT: Self = Self(0x8000_0000);

    /// The profiles that there are, one by one.
    pub const EACH: [Self; 3] = [Self::DOMAIN, Self::PRIVATE, Self::PUBLIC];

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The bits that have no name here.
    pub const fn unknown(self) -> u32 {
        if self.0 == Self::ALL.0 { 0 } else { self.0 & !7 }
    }
}

impl core::ops::BitOr for Profiles {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.with(other)
    }
}

impl fmt::Display for Profiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ALL {
            return f.write_str("ALL");
        }
        let mut separator = "";
        for (profile, name) in Self::EACH.into_iter().zip(["DOMAIN", "PRIVATE", "PUBLIC"]) {
            if self.contains(profile) {
                write!(f, "{separator}{name}")?;
                separator = " | ";
            }
        }
        if self.unknown() != 0 || self.0 == 0 {
            write!(f, "{separator}{:#x}", self.unknown())?;
        }
        Ok(())
    }
}
