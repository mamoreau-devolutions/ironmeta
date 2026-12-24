use std::fmt;
use std::str::FromStr;

use crate::{Error, GpoPath, GpoVersion, Guid, Result, Side};

/// The identifiers of the extensions whose files are here. The first one is of the part of a computer that applies the
/// settings; the others are of the tools that change them, for a computer and for a user.
pub mod extension {
    use crate::Guid;

    /// `registry.pol`: administrative templates.
    pub const REGISTRY: Guid = Guid::new(0x35378EAC_683F_11D2_A89A_00C04FBBCFA2);
    pub const REGISTRY_MACHINE_TOOL: Guid = Guid::new(0xD02B1F72_3407_48AE_BA88_E8213C6761F1);
    pub const REGISTRY_USER_TOOL: Guid = Guid::new(0xD02B1F73_3407_48AE_BA88_E8213C6761F1);

    /// `GptTmpl.inf`, only for a computer.
    pub const SECURITY: Guid = Guid::new(0x827D319E_6EAC_11D2_A4EA_00C04F79F83A);
    pub const SECURITY_TOOL: Guid = Guid::new(0x803E14A0_B4FB_11D0_A0D0_00A0C90F574B);

    /// `scripts.ini` and `psscripts.ini`.
    pub const SCRIPTS: Guid = Guid::new(0x42B5FAAE_6536_11D2_AE5A_0000F87571E3);
    pub const SCRIPTS_MACHINE_TOOL: Guid = Guid::new(0x40B6664F_4972_11D1_A7CA_0000F87571E3);
    pub const SCRIPTS_USER_TOOL: Guid = Guid::new(0x40B66650_4972_11D1_A7CA_0000F87571E3);
}

/// An extension that has settings in a policy, and the tools that wrote them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Extension {
    pub id: Guid,
    pub tools: Vec<Guid>,
}

/// `gPCMachineExtensionNames` or `gPCUserExtensionNames`: the extensions that a computer calls for a policy. Settings of an
/// extension that is not here have no effect.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions {
    /// In the order of the attribute, which must be ascending.
    pub list: Vec<Extension>,
}

impl Extensions {
    /// The extensions that a computer sees: it stops at the first one that is out of order.
    pub fn seen(&self) -> impl Iterator<Item = &Extension> {
        let mut last = Guid::default();
        self.list.iter().take_while(move |extension| {
            let is_next = extension.id >= last;
            last = extension.id;
            is_next
        })
    }

    pub fn contains(&self, id: Guid) -> bool {
        self.seen().any(|extension| extension.id == id)
    }

    /// Adds an extension and a tool, each in its place, unless they are there. Puts the list in order.
    pub fn add(&mut self, id: Guid, tool: Guid) {
        self.list.sort_by_key(|extension| extension.id);
        let at = self.list.partition_point(|extension| extension.id < id);
        match self.list.get_mut(at) {
            Some(extension) if extension.id == id => {
                if !extension.tools.contains(&tool) {
                    extension.tools.push(tool);
                    extension.tools.sort();
                }
            }
            _ => self.list.insert(at, Extension { id, tools: vec![tool] }),
        }
    }

    /// Takes an extension out, for a policy that has no settings of it any more.
    pub fn remove(&mut self, id: Guid) -> bool {
        let before = self.list.len();
        self.list.retain(|extension| extension.id != id);
        before != self.list.len()
    }
}

impl fmt::Display for Extensions {
    /// The value for the directory. It is empty without extensions: delete the attribute then.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for extension in &self.list {
            write!(f, "[{}", extension.id)?;
            for tool in &extension.tools {
                write!(f, "{tool}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

impl FromStr for Extensions {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        const GUID_LEN: usize = 38;
        let mut list = Vec::new();
        let mut rest = text.trim();
        while !rest.is_empty() {
            let error = || Error::malformed("list of extensions", format!("{rest:?}"));
            let (extension, after) = rest
                .strip_prefix('[')
                .and_then(|rest| rest.split_once(']'))
                .ok_or_else(error)?;
            let mut ids = Vec::new();
            let mut left = extension;
            while !left.is_empty() {
                let (id, after) = left.split_at_checked(GUID_LEN).ok_or_else(error)?;
                ids.push(id.parse()?);
                left = after;
            }
            let (id, tools) = ids.split_first().ok_or_else(error)?;
            list.push(Extension {
                id: *id,
                tools: tools.to_vec(),
            });
            rest = after.trim_start();
        }
        Ok(Self { list })
    }
}

/// `flags` of a policy. Bits that are not known are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ContainerFlags(pub u32);

impl ContainerFlags {
    const fn bit(side: Side) -> u32 {
        match side {
            Side::User => 1,
            Side::Machine => 2,
        }
    }

    pub const fn is_disabled(self, side: Side) -> bool {
        self.0 & Self::bit(side) != 0
    }

    pub const fn set_disabled(&mut self, side: Side, is_disabled: bool) {
        self.0 = if is_disabled {
            self.0 | Self::bit(side)
        } else {
            self.0 & !Self::bit(side)
        };
    }
}

/// `gPCWQLFilter`: the WMI filter that a computer must pass to get the policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WmiFilterLink {
    /// The DNS name of the domain that has the filter.
    pub domain: String,
    pub id: Guid,
    pub flags: u32,
}

impl fmt::Display for WmiFilterLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{};{};{}]", self.domain, self.id, self.flags)
    }
}

impl FromStr for WmiFilterLink {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let error = || Error::malformed("gPCWQLFilter", format!("{text:?}"));
        let link = text
            .trim()
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
            .ok_or_else(error)?;
        let [domain, id, flags] = link.split(';').collect::<Vec<_>>()[..] else {
            return Err(error());
        };
        Ok(Self {
            domain: domain.to_owned(),
            id: id.parse()?,
            flags: flags.parse().map_err(|_| error())?,
        })
    }
}

/// A `groupPolicyContainer`: what the directory has of a policy. Its settings are in the folder [`path`](Self::path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPolicyContainer {
    pub dn: String,
    pub display_name: Option<String>,
    /// `gPCFileSysPath`
    pub path: Option<GpoPath>,
    /// `versionNumber`: 0 when it is missing.
    pub version: GpoVersion,
    /// `gPCFunctionalityVersion`, which must be 2.
    pub functionality_version: Option<u32>,
    pub flags: ContainerFlags,
    pub machine_extensions: Extensions,
    pub user_extensions: Extensions,
    pub wmi_filter: Option<WmiFilterLink>,
    /// `nTSecurityDescriptor`, which says who may read and apply the policy.
    pub security_descriptor: Option<Vec<u8>>,
    /// The attributes that are not known here.
    pub other: Vec<(String, Vec<u8>)>,
}

impl GroupPolicyContainer {
    /// The attributes to ask for.
    pub const ATTRIBUTES: [&'static str; 10] = [
        "displayName",
        "flags",
        "gPCFileSysPath",
        "gPCFunctionalityVersion",
        "gPCMachineExtensionNames",
        "gPCUserExtensionNames",
        "gPCWQLFilter",
        "nTSecurityDescriptor",
        "objectClass",
        "versionNumber",
    ];

    /// Reads the attributes of a policy, one item for each value.
    pub fn from_attributes<'a>(
        dn: impl Into<String>,
        attributes: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Result<Self> {
        let mut container = Self {
            dn: dn.into(),
            display_name: None,
            path: None,
            version: GpoVersion::default(),
            functionality_version: None,
            flags: ContainerFlags::default(),
            machine_extensions: Extensions::default(),
            user_extensions: Extensions::default(),
            wmi_filter: None,
            security_descriptor: None,
            other: Vec::new(),
        };
        for (name, value) in attributes {
            match name.to_ascii_lowercase().as_str() {
                "displayname" => container.display_name = Some(text(value)?.to_owned()),
                "flags" => container.flags = ContainerFlags(number(value)?),
                "gpcfilesyspath" => container.path = Some(text(value)?.parse()?),
                "gpcfunctionalityversion" => container.functionality_version = Some(number(value)?),
                "gpcmachineextensionnames" => container.machine_extensions = text(value)?.parse()?,
                "gpcuserextensionnames" => container.user_extensions = text(value)?.parse()?,
                // Windows leaves a space when a filter is taken away.
                "gpcwqlfilter" => {
                    let filter = text(value)?.trim();
                    container.wmi_filter = (!filter.is_empty()).then(|| filter.parse()).transpose()?;
                }
                "ntsecuritydescriptor" => container.security_descriptor = Some(value.to_vec()),
                "versionnumber" => container.version = GpoVersion::parse(text(value)?)?,
                _ => container.other.push((name.to_owned(), value.to_vec())),
            }
        }
        Ok(container)
    }

    /// The identifier of the policy, from its name.
    pub fn id(&self) -> Option<Guid> {
        crate::GpoLink::new(self.dn.as_str()).gpo_id()
    }

    pub const fn extensions(&self, side: Side) -> &Extensions {
        match side {
            Side::Machine => &self.machine_extensions,
            Side::User => &self.user_extensions,
        }
    }
}

fn text(value: &[u8]) -> Result<&str> {
    std::str::from_utf8(value).map_err(|e| Error::malformed("attribute", e.to_string()))
}

/// The bits of a signed number.
fn number(value: &[u8]) -> Result<u32> {
    let text = text(value)?;
    text.parse::<u32>()
        .or_else(|_| text.parse::<i32>().map(i32::cast_unsigned))
        .map_err(|_| Error::malformed("attribute", format!("{text:?} is not a number")))
}
