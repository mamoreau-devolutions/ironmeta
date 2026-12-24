//! The sites of a forest, their subnets, and the links between them ([MS-ADTS] 6.1.1.2.2): what domain controllers
//! replicate over, and what tells a computer which controller is near.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use bitflags::bitflags;

use crate::{
    AddRequest, Change, Filter, ModifyOperation, ModifyRequest, PartialAttribute, SearchRequest, SearchResultEntry,
    SearchScope,
};

/// The first value of an attribute, as text.
fn text(entry: &SearchResultEntry, name: &str) -> Option<String> {
    let value = entry.attribute(name).and_then(PartialAttribute::first_value)?;
    String::from_utf8(value.to_vec()).ok()
}

fn number(entry: &SearchResultEntry, name: &str) -> Option<u32> {
    text(entry, name)?.parse::<i32>().ok().map(i32::cast_unsigned)
}

fn schedule(entry: &SearchResultEntry) -> Option<Schedule> {
    Schedule::from_bytes(entry.attribute("schedule")?.first_value()?)
}

/// The DN without its first RDN, as the server writes it.
fn parent(dn: &str) -> &str {
    let mut escaped = false;
    for (at, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => return dn.get(at + 1..).unwrap_or_default(),
            _ => {}
        }
    }
    ""
}

/// `CN=<name>` with the characters that a DN gives a meaning to escaped ([RFC 4514] 2.4).
///
/// [RFC 4514]: https://www.rfc-editor.org/rfc/rfc4514
fn common_name(name: &str) -> String {
    let mut out = String::from("CN=");
    let last = name.chars().count().saturating_sub(1);
    for (at, c) in name.chars().enumerate() {
        match c {
            '\0' | '\r' | '\n' => {
                out.push_str(&format!("\\{:02X}", u32::from(c)));
                continue;
            }
            ',' | '\\' | '"' | '+' | ';' | '<' | '>' | '=' => out.push('\\'),
            ' ' if at == 0 || at == last => out.push('\\'),
            '#' if at == 0 => out.push('\\'),
            _ => {}
        }
        out.push(c);
    }
    out
}

/// The attributes of a new entry, without those that have no value.
struct Attributes(Vec<PartialAttribute>);

impl Attributes {
    fn new(class: &str) -> Self {
        Self(vec![PartialAttribute::new("objectClass", [class])])
    }

    fn with<V: Into<Vec<u8>>>(mut self, name: &str, value: Option<V>) -> Self {
        self.0.extend(value.map(|value| PartialAttribute::new(name, [value])));
        self
    }

    fn at(self, dn: &str) -> AddRequest {
        AddRequest {
            entry: dn.to_owned(),
            attributes: self.0,
        }
    }
}

/// What turns an entry into another one.
struct Changes(Vec<Change>);

impl Changes {
    fn replace<V: Into<Vec<u8>> + PartialEq>(mut self, name: &str, old: Option<V>, new: Option<V>) -> Self {
        if old != new {
            let attribute = PartialAttribute::new(name, new);
            self.0.push(Change::new(ModifyOperation::Replace, attribute));
        }
        self
    }

    fn of(self, dn: &str) -> Option<ModifyRequest> {
        (!self.0.is_empty()).then(|| ModifyRequest {
            object: dn.to_owned(),
            changes: self.0,
        })
    }
}

/// An integer of Active Directory, which has a sign.
fn integer(value: u32) -> String {
    value.cast_signed().to_string()
}

/// `schedule`: when replication may take place, in each quarter of an hour of a week ([MS-ADTS] 6.1.4.5.2). It is in UTC,
/// and starts on Sunday.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Schedule([u8; Self::HOURS]);

impl Schedule {
    const HOURS: usize = 7 * 24;
    /// Its size, no bandwidth, one schedule, of type 0, that starts at byte 20.
    const HEADER: [u32; 5] = [188, 0, 1, 0, 20];

    /// Never.
    pub fn never() -> Self {
        Self([0; Self::HOURS])
    }

    /// At any time.
    pub fn always() -> Self {
        Self([0xF; Self::HOURS])
    }

    /// Reads a value of the attribute; `None` when it is not a schedule.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let field = |at: usize| bytes.get(at..at + 4)?.try_into().ok().map(u32::from_le_bytes);
        let count = usize::try_from(field(8)?).ok()?;
        // The one of type 0 is about time.
        let start = (0..count.min(3))
            .map(|i| 12 + 8 * i)
            .find(|at| field(*at) == Some(0))
            .and_then(|at| field(at + 4))?;
        let start = usize::try_from(start).ok()?;
        let hours: [u8; Self::HOURS] = bytes.get(start..)?.get(..Self::HOURS)?.try_into().ok()?;
        // The other bits are not about time.
        Some(Self(hours.map(|hour| hour & 0xF)))
    }

    /// The value of the attribute.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = Self::HEADER.iter().flat_map(|field| field.to_le_bytes()).collect();
        bytes.extend_from_slice(&self.0);
        bytes
    }

    fn position(day: u8, hour: u8, quarter: u8) -> Option<(usize, u8)> {
        (day < 7 && hour < 24 && quarter < 4).then(|| (usize::from(day) * 24 + usize::from(hour), 1 << quarter))
    }

    /// Whether replication may take place on a day, 0 for Sunday, in one of the four quarters of an hour, both from 0. Never
    /// for a time that does not exist.
    pub fn allows(&self, day: u8, hour: u8, quarter: u8) -> bool {
        Self::position(day, hour, quarter).is_some_and(|(at, bit)| self.0.get(at).is_some_and(|hour| hour & bit != 0))
    }

    /// Changes what [`allows`](Self::allows) says. Does nothing for a time that does not exist.
    pub fn set(&mut self, day: u8, hour: u8, quarter: u8, is_allowed: bool) {
        if let Some((at, bit)) = Self::position(day, hour, quarter)
            && let Some(hour) = self.0.get_mut(at)
        {
            *hour = if is_allowed { *hour | bit } else { *hour & !bit };
        }
    }
}

impl From<Schedule> for Vec<u8> {
    fn from(schedule: Schedule) -> Self {
        schedule.to_bytes()
    }
}

/// How many quarters of an hour, of the 672 of a week.
impl fmt::Debug for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let quarters: u32 = self.0.iter().map(|hour| hour.count_ones()).sum();
        write!(f, "Schedule({quarters} of 672)")
    }
}

/// A range of addresses, the name of a `subnet` object, such as `10.1.0.0/16` or `2001:db8::/32` ([MS-ADTS] 6.1.1.2.2.2.1).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    address: IpAddr,
    prefix_len: u8,
}

/// Why a text or an address is not a [`Subnet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidSubnet {
    /// It is not an address, `/`, and a number.
    Syntax,
    /// The address is not in the one form that Active Directory takes: no leading zero, and IPv6 as in [RFC 5952].
    ///
    /// [RFC 5952]: https://www.rfc-editor.org/rfc/rfc5952
    Form,
    /// The number of bits is zero, or more than the address has.
    Length,
    /// An IPv4 address has bits after those of the subnet, or is only the mask.
    Address,
}

impl fmt::Display for InvalidSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "not a subnet, such as 10.1.0.0/16 or 2001:db8::/32",
            Self::Form => "the address of the subnet is not in its shortest form",
            Self::Length => "the length of the subnet does not fit its address",
            Self::Address => "the address is not the first one of the subnet",
        })
    }
}

impl core::error::Error for InvalidSubnet {}

impl Subnet {
    /// The addresses whose first `prefix_len` bits are those of `address`. The others have to be zero for IPv4.
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, InvalidSubnet> {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        if prefix_len == 0 || prefix_len > bits {
            return Err(InvalidSubnet::Length);
        }
        if let IpAddr::V4(address) = address {
            let mask = u32::MAX << (32 - u32::from(prefix_len));
            let address = address.to_bits();
            if address & !mask != 0 || address == mask {
                return Err(InvalidSubnet::Address);
            }
        }
        Ok(Self { address, prefix_len })
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Whether an address is in it. An IPv4 address written as an IPv6 one counts as IPv4.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                (own.to_bits() ^ other.to_bits()).leading_zeros() >= u32::from(self.prefix_len)
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                (own.to_bits() ^ other.to_bits()).leading_zeros() >= u32::from(self.prefix_len)
            }
            _ => false,
        }
    }
}

impl FromStr for Subnet {
    type Err = InvalidSubnet;

    fn from_str(name: &str) -> Result<Self, InvalidSubnet> {
        let (address, length) = name.split_once('/').ok_or(InvalidSubnet::Syntax)?;
        let parsed: IpAddr = address.parse().map_err(|_| InvalidSubnet::Syntax)?;
        if !parsed.to_string().eq_ignore_ascii_case(address) {
            return Err(InvalidSubnet::Form);
        }
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidSubnet::Syntax);
        }
        if length.len() > 1 && length.starts_with('0') {
            return Err(InvalidSubnet::Form);
        }
        Self::new(parsed, length.parse().map_err(|_| InvalidSubnet::Length)?)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

/// The name of a site is not a label of DNS: up to 63 bytes, with neither dots nor spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSiteName;

impl fmt::Display for InvalidSiteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the name of a site has 1 to 63 letters, digits, hyphens and underscores")
    }
}

impl core::error::Error for InvalidSiteName {}

bitflags! {
    /// `options` of the settings of a site ([MS-ADTS] 6.1.1.2.2.1.1).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SiteOptions: u32 {
        /// Connections within the site are not made by themselves.
        const AUTO_TOPOLOGY_DISABLED = 0x1;
        const TOPOLOGY_CLEANUP_DISABLED = 0x2;
        const MINIMUM_HOPS_DISABLED = 0x4;
        const STALE_DETECTION_DISABLED = 0x8;
        /// Connections with other sites are not made by themselves.
        const INTER_SITE_AUTO_TOPOLOGY_DISABLED = 0x10;
        /// Universal groups are kept, so that a login needs no global catalog.
        const GROUP_CACHING_ENABLED = 0x20;
        const FORCE_WINDOWS_2003_BEHAVIOR = 0x40;
        const FORCE_WINDOWS_2000_ELECTION = 0x80;
        const RANDOM_BRIDGEHEAD_DISABLED = 0x100;
        const SCHEDULE_HASHING_ENABLED = 0x200;
        const REDUNDANT_TOPOLOGY_ENABLED = 0x400;
        const _ = !0;
    }

    /// `options` of a link between sites ([MS-ADTS] 6.1.1.2.2.3.3).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SiteLinkOptions: u32 {
        /// Controllers tell those of the other sites of a change at once, whatever the interval.
        const USE_NOTIFY = 0x1;
        const TWO_WAY_SYNC = 0x2;
        const DISABLE_COMPRESSION = 0x4;
        const _ = !0;
    }
}

/// The settings of a site: its `nTDSSiteSettings` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSettings {
    pub dn: String,
    pub options: SiteOptions,
    /// The `nTDSDSA` object of the controller that makes the connections with other sites.
    pub topology_generator: Option<String>,
    /// When controllers replicate within the site; once an hour without it.
    pub schedule: Option<Schedule>,
}

impl SiteSettings {
    /// The request that makes the options and the schedule of this one those of `new`; `None` when they are.
    pub fn changes_to(&self, new: &Self) -> Option<ModifyRequest> {
        Changes(Vec::new())
            .replace(
                "options",
                Some(integer(self.options.bits())),
                Some(integer(new.options.bits())),
            )
            .replace("schedule", self.schedule.clone(), new.schedule.clone())
            .of(&self.dn)
    }
}

/// A domain controller, in a site: its `server` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteServer {
    pub dn: String,
    pub name: String,
    pub dns_host_name: Option<String>,
    /// Its account.
    pub account: Option<String>,
}

/// A site: computers that a fast network connects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub dn: String,
    pub name: String,
    pub description: Option<String>,
    pub location: Option<String>,
    pub settings: Option<SiteSettings>,
    pub servers: Vec<SiteServer>,
}

impl Site {
    /// A site to create, in the `configurationNamingContext` of the rootDSE.
    pub fn new(configuration_naming_context: &str, name: &str) -> Result<Self, InvalidSiteName> {
        let is_valid = (1..=63).contains(&name.len()) && name.chars().all(|c| c.is_alphanumeric() || "-_".contains(c));
        if !is_valid {
            return Err(InvalidSiteName);
        }
        Ok(Self {
            dn: format!("CN={name},CN=Sites,{configuration_naming_context}"),
            name: name.to_owned(),
            description: None,
            location: None,
            settings: None,
            servers: Vec::new(),
        })
    }

    /// The requests that create it, in this order: the site, its settings, and the container of its servers.
    pub fn add_requests(&self) -> Vec<AddRequest> {
        let site = Attributes::new("site")
            .with("description", self.description.clone())
            .with("location", self.location.clone())
            .at(&self.dn);
        let mut settings = Attributes::new("nTDSSiteSettings");
        if let Some(own) = &self.settings {
            settings = settings
                .with("options", Some(integer(own.options.bits())))
                .with("schedule", own.schedule.clone());
        }
        vec![
            site,
            settings.at(&format!("CN=NTDS Site Settings,{}", self.dn)),
            Attributes::new("serversContainer").at(&format!("CN=Servers,{}", self.dn)),
        ]
    }

    /// The request that makes the description and the location of this one those of `new`; `None` when they are. The
    /// settings have their own ([`SiteSettings::changes_to`]).
    pub fn changes_to(&self, new: &Self) -> Option<ModifyRequest> {
        Changes(Vec::new())
            .replace("description", self.description.clone(), new.description.clone())
            .replace("location", self.location.clone(), new.location.clone())
            .of(&self.dn)
    }
}

/// A subnet, and the site that its computers are in: a `subnet` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSubnet {
    pub dn: String,
    /// Its name, which [`Subnet`] reads when it is a valid one.
    pub name: String,
    /// The DN of the site.
    pub site: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
}

impl SiteSubnet {
    /// A subnet to create, in the `configurationNamingContext` of the rootDSE.
    pub fn new(configuration_naming_context: &str, subnet: Subnet, site: Option<&Site>) -> Self {
        Self {
            dn: format!("CN={subnet},CN=Subnets,CN=Sites,{configuration_naming_context}"),
            name: subnet.to_string(),
            site: site.map(|site| site.dn.clone()),
            description: None,
            location: None,
        }
    }

    /// The addresses in it; `None` when its name is not valid.
    pub fn subnet(&self) -> Option<Subnet> {
        self.name.parse().ok()
    }

    pub fn add_request(&self) -> AddRequest {
        Attributes::new("subnet")
            .with("siteObject", self.site.clone())
            .with("description", self.description.clone())
            .with("location", self.location.clone())
            .at(&self.dn)
    }

    /// The request that makes the site, the description and the location of this one those of `new`; `None` when they are.
    pub fn changes_to(&self, new: &Self) -> Option<ModifyRequest> {
        Changes(Vec::new())
            .replace("siteObject", self.site.clone(), new.site.clone())
            .replace("description", self.description.clone(), new.description.clone())
            .replace("location", self.location.clone(), new.location.clone())
            .of(&self.dn)
    }
}

/// What replication between sites goes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SiteTransport {
    /// RPC, for every partition.
    Ip,
    /// Mail, for the configuration, the schema and global catalogs only.
    Smtp,
}

/// A link between sites, over which their controllers replicate: a `siteLink` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteLink {
    pub dn: String,
    pub name: String,
    pub transport: SiteTransport,
    /// The DNs of the sites, at least two but in a forest that has one.
    pub sites: Vec<String>,
    /// The cheapest path is taken.
    pub cost: u32,
    /// How often controllers replicate, in minutes: 15 at least, and a multiple of 15.
    pub interval: u32,
    pub options: SiteLinkOptions,
    /// When they may; at any time without it.
    pub schedule: Option<Schedule>,
    pub description: Option<String>,
}

impl SiteLink {
    /// A link to create, in the `configurationNamingContext` of the rootDSE, with the cost and the interval that Windows
    /// gives by default: 100, and three hours.
    pub fn new<'a>(
        configuration_naming_context: &str,
        transport: SiteTransport,
        name: &str,
        sites: impl IntoIterator<Item = &'a Site>,
    ) -> Self {
        let container = match transport {
            SiteTransport::Ip => "IP",
            SiteTransport::Smtp => "SMTP",
        };
        let rdn = common_name(name);
        Self {
            dn: format!("{rdn},CN={container},CN=Inter-Site Transports,CN=Sites,{configuration_naming_context}"),
            name: name.to_owned(),
            transport,
            sites: sites.into_iter().map(|site| site.dn.clone()).collect(),
            cost: 100,
            interval: 180,
            options: SiteLinkOptions::empty(),
            schedule: None,
            description: None,
        }
    }

    pub fn add_request(&self) -> AddRequest {
        let options = (!self.options.is_empty()).then(|| integer(self.options.bits()));
        let mut request = Attributes::new("siteLink")
            .with("cost", Some(integer(self.cost)))
            .with("replInterval", Some(integer(self.interval)))
            .with("options", options)
            .with("schedule", self.schedule.clone())
            .with("description", self.description.clone())
            .at(&self.dn);
        if !self.sites.is_empty() {
            request
                .attributes
                .push(PartialAttribute::new("siteList", self.sites.iter().map(String::as_str)));
        }
        request
    }

    /// The request that makes this link like `new`, but for its name and transport; `None` when it is. Sites are added and
    /// removed one by one: those that somebody else adds meanwhile stay.
    pub fn changes_to(&self, new: &Self) -> Option<ModifyRequest> {
        let only_in = |these: &Self, others: &Self| -> Vec<String> {
            let is_other = |site: &&String| !others.sites.iter().any(|other| other.eq_ignore_ascii_case(site));
            these.sites.iter().filter(is_other).cloned().collect()
        };
        let mut changes = Changes(Vec::new())
            .replace("cost", Some(integer(self.cost)), Some(integer(new.cost)))
            .replace(
                "replInterval",
                Some(integer(self.interval)),
                Some(integer(new.interval)),
            )
            .replace(
                "options",
                Some(integer(self.options.bits())),
                Some(integer(new.options.bits())),
            )
            .replace("schedule", self.schedule.clone(), new.schedule.clone())
            .replace("description", self.description.clone(), new.description.clone());
        for (operation, sites) in [
            (ModifyOperation::Add, only_in(new, self)),
            (ModifyOperation::Delete, only_in(self, new)),
        ] {
            if !sites.is_empty() {
                let attribute = PartialAttribute::new("siteList", sites);
                changes.0.push(Change::new(operation, attribute));
            }
        }
        changes.of(&self.dn)
    }
}

/// The sites of a forest, with their subnets and links.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SiteTopology {
    /// Where they are: what the constructors of [`Site`], [`SiteSubnet`] and [`SiteLink`] take.
    pub configuration_naming_context: String,
    pub sites: Vec<Site>,
    pub subnets: Vec<SiteSubnet>,
    pub links: Vec<SiteLink>,
}

impl SiteTopology {
    /// The attribute that can have more values than a server gives at once.
    pub const RANGED_ATTRIBUTE: &str = "siteList";

    /// The search for all of it, in the `configurationNamingContext` of the rootDSE. Ask for its pages: a server gives no
    /// more than 1000 entries at once by default.
    pub fn request(configuration_naming_context: &str) -> SearchRequest {
        let classes = ["site", "nTDSSiteSettings", "server", "subnet", "siteLink"];
        SearchRequest::new(
            format!("CN=Sites,{configuration_naming_context}"),
            SearchScope::WholeSubtree,
            Filter::or(classes.map(|class| Filter::eq("objectClass", class))),
        )
        .with_attributes([
            "objectClass",
            "cn",
            "description",
            "location",
            "options",
            "schedule",
            "interSiteTopologyGenerator",
            "dNSHostName",
            "serverReference",
            "siteObject",
            "siteList",
            "cost",
            "replInterval",
        ])
    }

    /// Reads the entries of that search. A `siteList` of which the server gave a range only is read as far as it goes: put
    /// all its values in the entry before.
    pub fn from_entries<'a>(
        configuration_naming_context: &str,
        entries: impl IntoIterator<Item = &'a SearchResultEntry>,
    ) -> Self {
        let mut found = Self {
            configuration_naming_context: configuration_naming_context.to_owned(),
            ..Self::default()
        };
        let (mut settings, mut servers) = (Vec::new(), Vec::new());
        for entry in entries {
            let dn = entry.object_name.clone();
            let is = |class: &str| {
                entry
                    .attribute("objectClass")
                    .is_some_and(|classes| classes.str_values().any(|value| value.eq_ignore_ascii_case(class)))
            };
            let name = text(entry, "cn").unwrap_or_default();
            let description = text(entry, "description");
            let location = text(entry, "location");
            if is("nTDSSiteSettings") {
                settings.push(SiteSettings {
                    dn,
                    options: SiteOptions::from_bits_retain(number(entry, "options").unwrap_or_default()),
                    topology_generator: text(entry, "interSiteTopologyGenerator"),
                    schedule: schedule(entry),
                });
            } else if is("server") {
                servers.push(SiteServer {
                    dn,
                    name,
                    dns_host_name: text(entry, "dNSHostName"),
                    account: text(entry, "serverReference"),
                });
            } else if is("subnet") {
                found.subnets.push(SiteSubnet {
                    dn,
                    name,
                    site: text(entry, "siteObject"),
                    description,
                    location,
                });
            } else if is("siteLink") {
                let is_smtp = parent(&dn)
                    .get(..8)
                    .is_some_and(|rdn| rdn.eq_ignore_ascii_case("CN=SMTP,"));
                let sites = entry.ranged_attribute(Self::RANGED_ATTRIBUTE);
                found.links.push(SiteLink {
                    transport: if is_smtp {
                        SiteTransport::Smtp
                    } else {
                        SiteTransport::Ip
                    },
                    dn,
                    name,
                    sites: sites
                        .map(|(sites, _)| sites.str_values().map(str::to_owned).collect())
                        .unwrap_or_default(),
                    cost: number(entry, "cost").unwrap_or_default(),
                    interval: number(entry, "replInterval").unwrap_or_default(),
                    options: SiteLinkOptions::from_bits_retain(number(entry, "options").unwrap_or_default()),
                    schedule: schedule(entry),
                    description,
                });
            } else if is("site") {
                found.sites.push(Site {
                    dn,
                    name,
                    description,
                    location,
                    settings: None,
                    servers: Vec::new(),
                });
            }
        }
        // They are below their site, and can come before it.
        for own in settings {
            if let Some(site) = found.site_mut(parent(&own.dn)) {
                site.settings = Some(own);
            }
        }
        for server in servers {
            if let Some(site) = found.site_mut(parent(parent(&server.dn))) {
                site.servers.push(server);
            }
        }
        found
    }

    fn site_mut(&mut self, dn: &str) -> Option<&mut Site> {
        self.sites.iter_mut().find(|site| site.dn.eq_ignore_ascii_case(dn))
    }

    /// The site with this DN, as the server writes it, or with this name.
    pub fn site(&self, dn_or_name: &str) -> Option<&Site> {
        self.sites
            .iter()
            .find(|site| site.dn.eq_ignore_ascii_case(dn_or_name) || site.name.eq_ignore_ascii_case(dn_or_name))
    }

    /// The site that a computer with this address is in: that of the smallest subnet that has it, if that one has a site.
    pub fn site_of(&self, address: IpAddr) -> Option<&Site> {
        let (_, subnet) = self
            .subnets
            .iter()
            .filter_map(|entry| Some((entry.subnet()?, entry)))
            .filter(|(subnet, _)| subnet.contains(address))
            .max_by_key(|(subnet, _)| subnet.prefix_len())?;
        self.site(subnet.site.as_deref()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of [MS-ADTS] 6.1.1.2.2.2.1, and others.
    #[test]
    fn names_of_subnets() {
        for name in [
            "10.2.1.0/24",
            "10.20.1.0/24",
            "10.0.0.1/32",
            "A:A:A:A::/64",
            "a:b::c:d:0:0/64",
            "0:0:e0::/48",
            "A:b:C::/128",
            "A:B::F:0/128",
            "12AB:0:0:CD30::/60",
            "A:a:e:b:0:d:e:f/128",
        ] {
            let subnet: Subnet = name.parse().unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(subnet.to_string(), name.to_ascii_lowercase());
        }
        use InvalidSubnet::{Address, Form, Length, Syntax};
        for (name, error) in [
            ("10.02.0.0/16", Syntax),
            ("A:B:0C:D::/64", Form),
            ("A:B:0:0:0:0:E:F/128", Form),
            ("12AB::CD30:0:0:0:0/60", Form),
            ("12AB:0:0:CD30::F:0/60", Form),
            ("A:a:e:b::d:e:f/128", Form),
            ("10.0.0.0", Syntax),
            ("10.0.0.0/8/8", Syntax),
            ("10.0.0.0/", Syntax),
            ("10.0.0.0/+8", Syntax),
            ("10.0.0.0/08", Form),
            ("10.0.0.0/0", Length),
            ("10.0.0.0/33", Length),
            ("10.0.0.0/264", Length),
            ("::/129", Length),
            ("10.1.0.0/8", Address),
            ("255.0.0.0/8", Address),
        ] {
            assert_eq!(name.parse::<Subnet>(), Err(error), "{name}");
        }
    }

    #[test]
    fn addresses_of_a_subnet() {
        for (subnet, inside, outside) in [
            ("10.1.0.0/22", "10.1.3.255", "10.1.4.0"),
            ("10.0.0.1/32", "10.0.0.1", "10.0.0.2"),
            ("2001:db8::/33", "2001:db8:7fff::1", "2001:db8:8000::"),
            ("10.0.0.0/8", "::ffff:10.1.2.3", "::10.1.2.3"),
        ] {
            let subnet: Subnet = subnet.parse().unwrap();
            assert!(subnet.contains(inside.parse().unwrap()), "{inside}");
            assert!(!subnet.contains(outside.parse().unwrap()), "{outside}");
        }
    }

    /// Windows writes the first quarter of an hour in the lowest bit, unlike what [MS-ADTS] says.
    #[test]
    fn schedules() {
        let mut schedule = Schedule::never();
        for (quarter, bits) in [(0, 1), (1, 3), (2, 7), (3, 15)] {
            schedule.set(1, 7, quarter, true);
            let bytes = schedule.to_bytes();
            assert_eq!(bytes.len(), 188);
            assert_eq!(
                bytes[..20],
                [188, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]
            );
            assert_eq!(bytes[20 + 24 + 7], bits);
            assert_eq!(Schedule::from_bytes(&bytes), Some(schedule.clone()));
        }
        schedule.set(1, 7, 1, false);
        assert!(schedule.allows(1, 7, 0) && !schedule.allows(1, 7, 1) && !schedule.allows(1, 8, 0));
        // No such time.
        for (day, hour, quarter) in [(7, 0, 0), (0, 24, 0), (0, 0, 4)] {
            assert!(!Schedule::always().allows(day, hour, quarter));
            schedule.set(day, hour, quarter, true);
        }
        assert_eq!(
            format!("{schedule:?} {:?}", Schedule::always()),
            "Schedule(3 of 672) Schedule(672 of 672)"
        );

        let bytes = schedule.to_bytes();
        assert_eq!(Schedule::from_bytes(&bytes[..187]), None);
        for (at, value) in [(8, 0), (12, 1), (16, 21), (19, 0xFF)] {
            let mut wrong = bytes.clone();
            wrong[at] = value;
            assert_eq!(Schedule::from_bytes(&wrong), None, "{at}");
        }
    }

    #[test]
    fn names_in_a_dn() {
        for (name, rdn) in [
            ("Paris - Lyon", "CN=Paris - Lyon"),
            (" #a, b+c ", "CN=\\ #a\\, b\\+c\\ "),
            ("#1=\"x\\y\"\n", "CN=\\#1\\=\\\"x\\\\y\\\"\\0A"),
        ] {
            assert_eq!(common_name(name), rdn);
            assert_eq!(parent(&format!("{rdn},CN=IP")), "CN=IP");
        }
        assert_eq!(parent("DC=com"), "");
        for name in ["", "a.b", "a b", "a,b", &"a".repeat(64)] {
            assert_eq!(Site::new("DC=a", name), Err(InvalidSiteName), "{name}");
        }
    }
}
