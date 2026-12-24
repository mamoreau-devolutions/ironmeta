use core::fmt;

/// The kind of an attribute, by its number ([RFC 2865], [RFC 2866], [RFC 2869]).
///
/// [RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
/// [RFC 2866]: https://www.rfc-editor.org/rfc/rfc2866
/// [RFC 2869]: https://www.rfc-editor.org/rfc/rfc2869
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttributeKind(pub u8);

/// The number, the name, and whether the value is text.
const KINDS: &[(u8, &str, bool)] = &[
    (1, "User-Name", true),
    (2, "User-Password", false),
    (3, "CHAP-Password", false),
    (4, "NAS-IP-Address", false),
    (5, "NAS-Port", false),
    (6, "Service-Type", false),
    (7, "Framed-Protocol", false),
    (8, "Framed-IP-Address", false),
    (9, "Framed-IP-Netmask", false),
    (11, "Filter-Id", true),
    (18, "Reply-Message", true),
    (24, "State", false),
    (25, "Class", false),
    (26, "Vendor-Specific", false),
    (27, "Session-Timeout", false),
    (28, "Idle-Timeout", false),
    (29, "Termination-Action", false),
    (30, "Called-Station-Id", true),
    (31, "Calling-Station-Id", true),
    (32, "NAS-Identifier", true),
    (33, "Proxy-State", false),
    (40, "Acct-Status-Type", false),
    (41, "Acct-Delay-Time", false),
    (42, "Acct-Input-Octets", false),
    (43, "Acct-Output-Octets", false),
    (44, "Acct-Session-Id", true),
    (45, "Acct-Authentic", false),
    (46, "Acct-Session-Time", false),
    (47, "Acct-Input-Packets", false),
    (48, "Acct-Output-Packets", false),
    (49, "Acct-Terminate-Cause", false),
    (50, "Acct-Multi-Session-Id", true),
    (51, "Acct-Link-Count", false),
    (52, "Acct-Input-Gigawords", false),
    (53, "Acct-Output-Gigawords", false),
    (55, "Event-Timestamp", false),
    (60, "CHAP-Challenge", false),
    (61, "NAS-Port-Type", false),
    (69, "Tunnel-Password", false),
    (76, "Prompt", false),
    (77, "Connect-Info", true),
    (79, "EAP-Message", false),
    (80, "Message-Authenticator", false),
    (85, "Acct-Interim-Interval", false),
    (87, "NAS-Port-Id", true),
    (95, "NAS-IPv6-Address", false),
];

impl AttributeKind {
    pub const USER_NAME: Self = Self(1);
    pub const USER_PASSWORD: Self = Self(2);
    pub const CHAP_PASSWORD: Self = Self(3);
    pub const NAS_IP_ADDRESS: Self = Self(4);
    pub const NAS_PORT: Self = Self(5);
    pub const SERVICE_TYPE: Self = Self(6);
    pub const FRAMED_PROTOCOL: Self = Self(7);
    pub const FRAMED_IP_ADDRESS: Self = Self(8);
    pub const FRAMED_IP_NETMASK: Self = Self(9);
    pub const FILTER_ID: Self = Self(11);
    pub const REPLY_MESSAGE: Self = Self(18);
    pub const STATE: Self = Self(24);
    pub const CLASS: Self = Self(25);
    pub const VENDOR_SPECIFIC: Self = Self(26);
    pub const SESSION_TIMEOUT: Self = Self(27);
    pub const IDLE_TIMEOUT: Self = Self(28);
    pub const TERMINATION_ACTION: Self = Self(29);
    pub const CALLED_STATION_ID: Self = Self(30);
    pub const CALLING_STATION_ID: Self = Self(31);
    pub const NAS_IDENTIFIER: Self = Self(32);
    pub const PROXY_STATE: Self = Self(33);
    pub const ACCT_STATUS_TYPE: Self = Self(40);
    pub const ACCT_DELAY_TIME: Self = Self(41);
    pub const ACCT_INPUT_OCTETS: Self = Self(42);
    pub const ACCT_OUTPUT_OCTETS: Self = Self(43);
    pub const ACCT_SESSION_ID: Self = Self(44);
    pub const ACCT_AUTHENTIC: Self = Self(45);
    pub const ACCT_SESSION_TIME: Self = Self(46);
    pub const ACCT_INPUT_PACKETS: Self = Self(47);
    pub const ACCT_OUTPUT_PACKETS: Self = Self(48);
    pub const ACCT_TERMINATE_CAUSE: Self = Self(49);
    pub const ACCT_MULTI_SESSION_ID: Self = Self(50);
    pub const ACCT_LINK_COUNT: Self = Self(51);
    pub const ACCT_INPUT_GIGAWORDS: Self = Self(52);
    pub const ACCT_OUTPUT_GIGAWORDS: Self = Self(53);
    pub const EVENT_TIMESTAMP: Self = Self(55);
    pub const CHAP_CHALLENGE: Self = Self(60);
    pub const NAS_PORT_TYPE: Self = Self(61);
    pub const TUNNEL_PASSWORD: Self = Self(69);
    pub const PROMPT: Self = Self(76);
    pub const CONNECT_INFO: Self = Self(77);
    pub const EAP_MESSAGE: Self = Self(79);
    pub const MESSAGE_AUTHENTICATOR: Self = Self(80);
    pub const ACCT_INTERIM_INTERVAL: Self = Self(85);
    pub const NAS_PORT_ID: Self = Self(87);
    pub const NAS_IPV6_ADDRESS: Self = Self(95);

    /// As in the RFCs, such as `User-Name`; `None` for a kind that this library does not know.
    pub fn name(self) -> Option<&'static str> {
        KINDS
            .iter()
            .find(|(kind, ..)| *kind == self.0)
            .map(|(_, name, _)| *name)
    }

    /// The kind with this name, or this number.
    pub fn from_name(name: &str) -> Option<Self> {
        KINDS
            .iter()
            .find(|(_, known, _)| known.eq_ignore_ascii_case(name))
            .map(|(kind, ..)| Self(*kind))
            .or_else(|| name.parse().ok().map(Self))
    }

    /// Whether the value is text, among the kinds that this library knows.
    pub fn is_text(self) -> bool {
        KINDS.iter().any(|(kind, _, is_text)| *kind == self.0 && *is_text)
    }
}

impl fmt::Display for AttributeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "Attribute-{}", self.0),
        }
    }
}

impl fmt::Debug for AttributeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Values of `Service-Type` for people who log in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceType {
    Login = 1,
    Framed = 2,
    Administrative = 6,
    AuthenticateOnly = 8,
}

/// Values of `Acct-Status-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountingStatus {
    Start = 1,
    Stop = 2,
    InterimUpdate = 3,
    AccountingOn = 7,
    AccountingOff = 8,
}
