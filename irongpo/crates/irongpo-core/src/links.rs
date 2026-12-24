use std::fmt;
use std::str::FromStr;

use crate::{Error, Guid, Result, dn};

const WHAT: &str = "gPLink";
const PREFIX: &str = "LDAP://";

/// A link from a site, a domain or an organizational unit to a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpoLink {
    /// The distinguished name of the policy.
    pub gpo: String,
    /// Bit 0 disables the link, bit 1 enforces it. The others are kept.
    pub options: u32,
}

impl GpoLink {
    const DISABLED: u32 = 1;
    const ENFORCED: u32 = 2;

    pub fn new(gpo: impl Into<String>) -> Self {
        Self {
            gpo: gpo.into(),
            options: 0,
        }
    }

    pub const fn is_disabled(&self) -> bool {
        self.options & Self::DISABLED != 0
    }

    /// Whether containers below cannot block the policy, and it wins over theirs. Means nothing for a disabled link.
    pub const fn is_enforced(&self) -> bool {
        self.options & Self::ENFORCED != 0
    }

    pub const fn set_disabled(&mut self, is_disabled: bool) {
        self.set(Self::DISABLED, is_disabled);
    }

    pub const fn set_enforced(&mut self, is_enforced: bool) {
        self.set(Self::ENFORCED, is_enforced);
    }

    const fn set(&mut self, option: u32, is_on: bool) {
        self.options = if is_on {
            self.options | option
        } else {
            self.options & !option
        };
    }

    /// The identifier of the policy. Policies of two domains can have the same one: that of the default domain policy is
    /// the same everywhere.
    pub fn gpo_id(&self) -> Option<Guid> {
        dn::first_value(&self.gpo, "CN")?.parse().ok()
    }

    pub(crate) fn is_to(&self, gpo: &str) -> bool {
        dn::normalized(&self.gpo) == dn::normalized(gpo)
    }
}

/// `gPLink`: the links of a site, a domain or an organizational unit.
///
/// The attribute has the weakest link first. Windows shows them the other way round: the link with the order 1 is the last
/// one of the attribute, and wins over the others.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GpoLinks {
    /// In the order of the attribute: the last one is the strongest.
    pub links: Vec<GpoLink>,
}

impl GpoLinks {
    /// The links with their order, 1 first.
    pub fn by_order(&self) -> impl Iterator<Item = (usize, &GpoLink)> {
        (1..).zip(self.links.iter().rev())
    }

    /// Adds a link so that it has this order: 1 is the strongest. One that is too large makes it the weakest, as Windows
    /// does with a new link.
    pub fn insert(&mut self, order: usize, link: GpoLink) {
        let at = self.links.len().saturating_sub(order.saturating_sub(1));
        self.links.insert(at, link);
    }

    /// The first link to this policy, by order.
    pub fn find_mut(&mut self, gpo: &str) -> Option<&mut GpoLink> {
        self.links.iter_mut().rev().find(|link| link.is_to(gpo))
    }

    /// Takes out all links to this policy, and gives how many there were.
    pub fn remove(&mut self, gpo: &str) -> usize {
        let before = self.links.len();
        self.links.retain(|link| !link.is_to(gpo));
        before - self.links.len()
    }

    /// The value for the directory. It is empty without links: delete the attribute then.
    pub fn to_attribute(&self) -> Result<String> {
        for link in &self.links {
            if dn::first_value(&link.gpo, "CN").is_none() || link.gpo.contains(['[', ']', ';', '\0']) {
                return Err(Error::not_writable(WHAT, format!("a link to {:?}", link.gpo)));
            }
        }
        Ok(self.to_string())
    }
}

impl fmt::Display for GpoLinks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for link in &self.links {
            write!(f, "[{PREFIX}{};{}]", link.gpo, link.options)?;
        }
        Ok(())
    }
}

impl FromStr for GpoLinks {
    type Err = Error;

    /// Reads the attribute, which Windows leaves with a space when the last link is gone.
    fn from_str(text: &str) -> Result<Self> {
        let mut links = Vec::new();
        let mut rest = text.trim();
        while !rest.is_empty() {
            let error = || Error::malformed(WHAT, format!("{rest:?}"));
            let (link, after) = rest
                .strip_prefix('[')
                .and_then(|rest| rest.split_once(']'))
                .ok_or_else(error)?;
            let (path, options) = link.rsplit_once(';').ok_or_else(error)?;
            let gpo = path
                .split_at_checked(PREFIX.len())
                .filter(|(prefix, _)| prefix.eq_ignore_ascii_case(PREFIX))
                .map(|(_, gpo)| gpo)
                .filter(|gpo| !gpo.contains(['[', ';']) && dn::first_value(gpo, "CN").is_some())
                .ok_or_else(error)?;
            links.push(GpoLink {
                gpo: gpo.to_owned(),
                options: options.trim().parse().map_err(|_| error())?,
            });
            rest = after.trim_start();
        }
        Ok(Self { links })
    }
}

/// Whether `gPOptions` of a domain or an organizational unit blocks the policies from above that are not enforced.
pub const fn blocks_inheritance(options: u32) -> bool {
    options & 1 != 0
}
