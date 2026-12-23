//! The domains that a user of a directory may belong to, and the forms of the names of accounts.

use bitflags::bitflags;

use crate::filter::MatchingRuleAssertion;
use crate::{Filter, PartialAttribute, SearchRequest, SearchResultEntry, SearchScope, ad};

/// Every bit of the assertion is set ([MS-ADTS] 3.1.1.3.4.4.1).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
const LDAP_MATCHING_RULE_BIT_AND_OID: &str = "1.2.840.113556.1.4.803";

/// The first value of an attribute, as text.
fn text(entry: &SearchResultEntry, name: &str) -> Option<String> {
    let value = entry.attribute(name).and_then(PartialAttribute::first_value)?;
    String::from_utf8(value.to_vec()).ok()
}

fn number(entry: &SearchResultEntry, name: &str) -> Option<i32> {
    text(entry, name)?.parse().ok()
}

/// A domain of the forest: a `crossRef` object of the configuration ([MS-ADTS] 6.1.1.2.1.1), which every domain
/// controller has, but shows on its LDAP ports only, not on those of the global catalog.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForestDomain {
    /// Such as `corp.example.com`.
    pub dns_name: String,
    /// Such as `CORP`, the name before `\`.
    pub netbios_name: String,
    /// Where its entries are: `DC=corp,DC=example,DC=com`.
    pub naming_context: String,
}

impl ForestDomain {
    /// The search for all of them, in the `configurationNamingContext` of the rootDSE.
    pub fn request(configuration_naming_context: &str) -> SearchRequest {
        // FLAG_CR_NTDS_NC and FLAG_CR_NTDS_DOMAIN: not the configuration, the schema or an application partition.
        let domains = Filter::ExtensibleMatch(MatchingRuleAssertion {
            matching_rule: Some(String::from(LDAP_MATCHING_RULE_BIT_AND_OID)),
            attr_type: Some(String::from("systemFlags")),
            match_value: b"3".to_vec(),
            dn_attributes: false,
        });
        SearchRequest::new(
            format!("CN=Partitions,{configuration_naming_context}"),
            SearchScope::SingleLevel,
            Filter::and([Filter::eq("objectClass", "crossRef"), domains]),
        )
        .with_attributes(["dnsRoot", "nETBIOSName", "nCName"])
    }

    /// Reads an entry of that search; `None` for one that lacks a name.
    pub fn from_entry(entry: &SearchResultEntry) -> Option<Self> {
        Some(Self {
            dns_name: text(entry, "dnsRoot")?,
            netbios_name: text(entry, "nETBIOSName")?,
            naming_context: text(entry, "nCName")?,
        })
    }

    /// The one that holds the entry `dn`: with it, [`Principal::account_name`](ad::Principal::account_name) makes a
    /// `DOMAIN\user`.
    pub fn of_entry<'a>(domains: &'a [Self], dn: &str) -> Option<&'a Self> {
        // A child domain is below its parent.
        domains
            .iter()
            .filter(|domain| is_within(dn, &domain.naming_context))
            .max_by_key(|domain| domain.naming_context.len())
    }

    /// Whether `name` is one of its names.
    pub fn is_named(&self, name: &str) -> bool {
        name.trim_end_matches('.').eq_ignore_ascii_case(&self.dns_name) || name.eq_ignore_ascii_case(&self.netbios_name)
    }
}

/// Whether a DN is `base` or below it, both as the server writes them.
fn is_within(dn: &str, base: &str) -> bool {
    let Some((above, end)) = dn.len().checked_sub(base.len()).and_then(|at| dn.split_at_checked(at)) else {
        return false;
    };
    end.eq_ignore_ascii_case(base)
        && (above.is_empty()
            || above.strip_suffix(',').is_some_and(|rdns| {
                // Not a comma of a value, `\,`; the backslash can itself be one of a value, `\\,`.
                let escapes = rdns.len() - rdns.trim_end_matches('\\').len();
                escapes.is_multiple_of(2)
            }))
}

bitflags! {
    /// `trustAttributes` ([MS-ADTS] 6.1.6.7.9).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct TrustAttributes: u32 {
        const NON_TRANSITIVE = 0x1;
        const UPLEVEL_ONLY = 0x2;
        /// SIDs of other domains are filtered out.
        const QUARANTINED_DOMAIN = 0x4;
        /// Between two forests: the users of every domain of the other one count.
        const FOREST_TRANSITIVE = 0x8;
        const CROSS_ORGANIZATION = 0x10;
        /// With another domain of the same forest.
        const WITHIN_FOREST = 0x20;
        const TREAT_AS_EXTERNAL = 0x40;
        const _ = !0;
    }
}

/// A trust between a domain and another one, in its forest or elsewhere: a `trustedDomain` object ([MS-ADTS] 6.1.6).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainTrust {
    /// The name of the other domain in DNS; its short name for a domain of Windows NT.
    pub partner: String,
    /// The short name of the other domain, the one before `\`.
    pub netbios_name: Option<String>,
    /// The SID of the other domain, as text; a Kerberos realm has none.
    pub sid: Option<String>,
    /// The other domain trusts this one: the accounts of this one can be used there.
    pub is_inbound: bool,
    /// This domain trusts the other one: the accounts of the other one can be used, and given permissions, here.
    pub is_outbound: bool,
    pub attributes: TrustAttributes,
}

impl DomainTrust {
    /// The search for those of the domain with this naming context, on one of its domain controllers.
    pub fn request(domain_naming_context: &str) -> SearchRequest {
        SearchRequest::new(
            format!("CN=System,{domain_naming_context}"),
            SearchScope::SingleLevel,
            Filter::eq("objectClass", "trustedDomain"),
        )
        .with_attributes([
            "trustPartner",
            "flatName",
            "securityIdentifier",
            "trustDirection",
            "trustAttributes",
        ])
    }

    /// Reads an entry of that search; `None` for one without a partner.
    pub fn from_entry(entry: &SearchResultEntry) -> Option<Self> {
        let sid = entry
            .attribute("securityIdentifier")
            .and_then(PartialAttribute::first_value);
        // Unknown when it cannot be read: trusted in no direction.
        let direction = number(entry, "trustDirection").unwrap_or_default();
        Some(Self {
            partner: text(entry, "trustPartner")?,
            netbios_name: text(entry, "flatName"),
            sid: sid.and_then(ad::sid_string),
            is_inbound: direction & 1 != 0,
            is_outbound: direction & 2 != 0,
            attributes: TrustAttributes::from_bits_retain(
                number(entry, "trustAttributes").unwrap_or_default().cast_unsigned(),
            ),
        })
    }
}

/// The name of an account, in one of the forms that users type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountName {
    /// `user`, in the domain at hand.
    Local(String),
    /// `DOMAIN\user`; the domain has its short name, or its name in DNS.
    DownLevel { domain: String, user: String },
    /// `user@domain`. What follows the last `@` need not be the name of a domain: a forest can have other suffixes.
    UserPrincipalName { user: String, suffix: String },
}

impl AccountName {
    /// Reads a name; `None` when a part of it is missing.
    pub fn parse(name: &str) -> Option<Self> {
        let is_whole = |(first, second): &(&str, &str)| !first.is_empty() && !second.is_empty();
        if let Some(parts) = name.split_once('\\') {
            let (domain, user) = Some(parts).filter(is_whole)?;
            return Some(Self::DownLevel {
                domain: domain.to_owned(),
                user: user.to_owned(),
            });
        }
        if let Some(parts) = name.rsplit_once('@') {
            let (user, suffix) = Some(parts).filter(is_whole)?;
            return Some(Self::UserPrincipalName {
                user: user.to_owned(),
                suffix: suffix.to_owned(),
            });
        }
        (!name.is_empty()).then(|| Self::Local(name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names() {
        let down_level = |domain: &str, user: &str| AccountName::DownLevel {
            domain: domain.to_owned(),
            user: user.to_owned(),
        };
        let principal = |user: &str, suffix: &str| AccountName::UserPrincipalName {
            user: user.to_owned(),
            suffix: suffix.to_owned(),
        };
        for (name, expected) in [
            ("alice", Some(AccountName::Local(String::from("alice")))),
            (r"CORP\alice", Some(down_level("CORP", "alice"))),
            (r"corp.example.com\a@b", Some(down_level("corp.example.com", "a@b"))),
            ("alice@example.com", Some(principal("alice", "example.com"))),
            ("a@b@example.com", Some(principal("a@b", "example.com"))),
            ("", None),
            (r"\alice", None),
            (r"CORP\", None),
            ("@example.com", None),
            ("alice@", None),
        ] {
            assert_eq!(AccountName::parse(name), expected, "{name}");
        }
    }

    #[test]
    fn domain_of_an_entry() {
        let domains = ["DC=example,DC=com", "DC=child,DC=example,DC=com"].map(|context| ForestDomain {
            dns_name: String::new(),
            netbios_name: String::new(),
            naming_context: context.to_owned(),
        });
        for (dn, expected) in [
            ("CN=a,dc=Example,DC=com", Some(0)),
            ("DC=example,DC=com", Some(0)),
            ("CN=a,CN=Users,DC=child,DC=example,DC=com", Some(1)),
            (r"CN=a\\,DC=child,DC=example,DC=com", Some(1)),
            (r"CN=a\,DC=child,DC=example,DC=com", Some(0)),
            (r"CN=a\,DC=example,DC=com", None),
            ("CN=aDC=example,DC=com", None),
            ("DC=com", None),
            ("CN=é,DC=com", None),
            ("", None),
        ] {
            assert_eq!(
                ForestDomain::of_entry(&domains, dn),
                expected.map(|i: usize| &domains[i]),
                "{dn}"
            );
        }
    }

    #[test]
    fn entries_without_what_they_need() {
        let entry = |attributes: &[(&str, &str)]| SearchResultEntry {
            object_name: String::from("CN=x"),
            attributes: attributes
                .iter()
                .map(|(name, value)| PartialAttribute::new(*name, [*value]))
                .collect(),
        };
        assert_eq!(ForestDomain::from_entry(&entry(&[("dnsRoot", "example.com")])), None);
        assert_eq!(DomainTrust::from_entry(&entry(&[("flatName", "OTHER")])), None);
        let trust = DomainTrust::from_entry(&entry(&[("trustPartner", "other.test"), ("trustDirection", "both")]));
        let trust = trust.unwrap();
        assert!(!trust.is_inbound && !trust.is_outbound && trust.sid.is_none());
        // The number is signed.
        let trust = DomainTrust::from_entry(&entry(&[("trustPartner", "x"), ("trustAttributes", "-2147483640")]));
        assert!(trust.unwrap().attributes.contains(TrustAttributes::FOREST_TRANSITIVE));
    }
}
