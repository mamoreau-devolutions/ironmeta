//! The accounts and groups of a domain that a name typed by a user may mean.

use crate::{Filter, PartialAttribute, SearchRequest, SearchResultEntry, SearchScope, Substring, SubstringFilter, ad};

/// What a [`Principal`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrincipalKind {
    User,
    /// A computer, or a managed service account.
    Computer,
    /// A group that permissions can be given to.
    SecurityGroup,
    /// A group for mail only.
    DistributionGroup,
}

impl PrincipalKind {
    /// Every kind.
    pub const ALL: [Self; 4] = [Self::User, Self::Computer, Self::SecurityGroup, Self::DistributionGroup];

    /// The values of `sAMAccountType` ([MS-SAMR] 2.2.1.9): for groups, global or universal, then local to a domain.
    ///
    /// [MS-SAMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/
    const fn account_types(self) -> &'static [&'static str] {
        match self {
            Self::User => &["805306368"],
            Self::Computer => &["805306369"],
            Self::SecurityGroup => &["268435456", "536870912"],
            Self::DistributionGroup => &["268435457", "536870913"],
        }
    }
}

/// A user, a computer or a group of a domain, as a window to select one shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub dn: String,
    pub kind: PrincipalKind,
    /// `sAMAccountName`, the name behind `DOMAIN\`.
    pub account_name: String,
    /// `objectSid`, as text; `None` when the server does not show it.
    pub sid: Option<String>,
    pub display_name: Option<String>,
    /// `userPrincipalName`, such as `alice@example.com`.
    pub user_principal_name: Option<String>,
}

impl Principal {
    /// The search for those of `kinds`, below `base`, that `text` may mean: it starts one of their names, or is the
    /// start of a first and a last name, in any order. That is ambiguous name resolution ([MS-ADTS]
    /// 3.1.1.3.1.3.4), and the start of the `userPrincipalName`, which it leaves out. A `text` that starts with `=`
    /// is a whole name. `limit` is the most entries to return, 0 for the server's own limit.
    ///
    /// `text` cannot change the filter, whatever it has in it. A domain in front of it (`DOMAIN\`) is not
    /// understood: `base` says where to search, empty for every domain of the forest on a global catalog.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn request(base: impl Into<String>, text: &str, kinds: &[PrincipalKind], limit: u32) -> SearchRequest {
        let names = Filter::or([
            Filter::eq("anr", text),
            Filter::Substrings(SubstringFilter {
                attr_type: String::from("userPrincipalName"),
                substrings: vec![Substring::Initial(text.into())],
            }),
        ]);
        Self::search(base, names, kinds, limit)
    }

    /// The search for the one with this `sAMAccountName`, below `base`: one at most in each domain.
    pub fn account_request(base: impl Into<String>, account_name: &str) -> SearchRequest {
        Self::search(base, Filter::eq("sAMAccountName", account_name), &PrincipalKind::ALL, 0)
    }

    /// The search for the one with this `userPrincipalName`, below `base`.
    pub fn user_principal_name_request(base: impl Into<String>, name: &str) -> SearchRequest {
        Self::search(base, Filter::eq("userPrincipalName", name), &PrincipalKind::ALL, 0)
    }

    fn search(base: impl Into<String>, names: Filter, kinds: &[PrincipalKind], limit: u32) -> SearchRequest {
        let types = kinds.iter().flat_map(|kind| kind.account_types());
        let filter = Filter::and([
            Filter::or(types.map(|value| Filter::eq("sAMAccountType", *value))),
            names,
        ]);
        SearchRequest {
            size_limit: limit,
            ..SearchRequest::new(base, SearchScope::WholeSubtree, filter).with_attributes([
                "sAMAccountType",
                "sAMAccountName",
                "objectSid",
                "displayName",
                "userPrincipalName",
            ])
        }
    }

    /// Reads an entry of that search; `None` for one without an account name or of another type.
    pub fn from_entry(entry: &SearchResultEntry) -> Option<Self> {
        let value = |name| entry.attribute(name).and_then(PartialAttribute::first_value);
        let text = |name| value(name).and_then(|value| String::from_utf8(value.to_vec()).ok());
        let account_type = text("sAMAccountType")?;
        Some(Self {
            dn: entry.object_name.clone(),
            kind: PrincipalKind::ALL
                .into_iter()
                .find(|kind| kind.account_types().contains(&account_type.as_str()))?,
            account_name: text("sAMAccountName")?,
            sid: value("objectSid").and_then(ad::sid_string),
            display_name: text("displayName"),
            user_principal_name: text("userPrincipalName"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_keeps_the_text_in_its_place() {
        let request = Principal::request("DC=example", "a*)(cn=\\", &[PrincipalKind::SecurityGroup], 20);
        assert_eq!(
            request.filter.to_string(),
            "(&(|(sAMAccountType=268435456)(sAMAccountType=536870912))\
             (|(anr=a\\2a\\29\\28cn=\\5c)(userPrincipalName=a\\2a\\29\\28cn=\\5c*)))"
        );
        assert_eq!((request.size_limit, request.base_object.as_str()), (20, "DC=example"));

        // Nothing is of no kind.
        let none = Principal::request("", "a", &[], 0).filter.to_string();
        assert!(none.starts_with("(&(|)"), "{none}");
    }

    #[test]
    fn entries() {
        let entry = |attributes: &[(&str, &[u8])]| SearchResultEntry {
            object_name: String::from("CN=A,DC=example"),
            attributes: attributes
                .iter()
                .map(|(name, value)| PartialAttribute::new(*name, [value.to_vec()]))
                .collect(),
        };
        let alice = entry(&[
            ("sAMAccountType", b"805306368"),
            ("sAMAccountName", b"alice"),
            ("objectSid", &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]),
            ("displayName", b"Alice A."),
        ]);
        assert_eq!(
            Principal::from_entry(&alice),
            Some(Principal {
                dn: String::from("CN=A,DC=example"),
                kind: PrincipalKind::User,
                account_name: String::from("alice"),
                sid: Some(String::from("S-1-5-18")),
                display_name: Some(String::from("Alice A.")),
                user_principal_name: None,
            })
        );
        // A trust, and an entry without a name.
        let trust = entry(&[("sAMAccountType", b"805306370"), ("sAMAccountName", b"OTHER$")]);
        assert_eq!(Principal::from_entry(&trust), None);
        assert_eq!(Principal::from_entry(&entry(&[("sAMAccountType", b"805306368")])), None);
    }
}
