//! Filter evaluation over an entry, with two-valued logic: an undefined comparison is false.

use core::cmp::Ordering;

use ironldap_pdu::{Filter, Substring, ad};

use crate::PASSWORD_ATTRIBUTE;
use crate::directory::{Entry, values_equal};

/// `LDAP_MATCHING_RULE_BIT_AND` ([MS-ADTS] 3.1.1.3.4.4): every bit of the assertion is set.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
const LDAP_MATCHING_RULE_BIT_AND_OID: &str = "1.2.840.113556.1.4.803";
/// `LDAP_MATCHING_RULE_BIT_OR`: at least one bit of the assertion is set.
const LDAP_MATCHING_RULE_BIT_OR_OID: &str = "1.2.840.113556.1.4.804";

/// The values of `attribute` that a filter or a sort may look at: none for the password, whose value a search would
/// otherwise find one character at a time.
pub(crate) fn visible<'a>(entry: &'a Entry, attribute: &str) -> &'a [Vec<u8>] {
    if attribute.eq_ignore_ascii_case(PASSWORD_ATTRIBUTE) {
        &[]
    } else {
        entry.values(attribute)
    }
}

/// The attributes of ambiguous name resolution in the schema of Active Directory, and `cn`, as the entries here need
/// not have its copy, `name`. `legacyExchangeDN` is apart: it must match whole.
const ANR_ATTRIBUTES: [&str; 8] = [
    "cn",
    "name",
    "displayName",
    "givenName",
    "sn",
    "sAMAccountName",
    "proxyAddresses",
    "physicalDeliveryOfficeName",
];

/// Ambiguous name resolution ([MS-ADTS] 3.1.1.3.1.3.4): whether `text` starts one of the names of the entry, or is the
/// start of its first and last names.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn resolves(entry: &Entry, text: &[u8]) -> bool {
    let (text, is_exact) = match text.trim_ascii_start().strip_prefix(b"=") {
        Some(name) => (name, true),
        None => (text, false),
    };
    let has = |attribute: &str, start: &[u8], is_exact: bool| {
        visible(entry, attribute).iter().any(|value| {
            value
                .get(..start.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(start) && (!is_exact || value.len() == start.len()))
        })
    };
    if text.is_empty() {
        return false;
    }
    let mut halves = text.splitn(2, |byte| *byte == b' ');
    let is_full_name = match (halves.next(), halves.next()) {
        (Some(one), Some(two)) => {
            let both = |first, last| has("givenName", first, is_exact) && has("sn", last, is_exact);
            both(one, two) || both(two, one)
        }
        _ => false,
    };
    is_full_name
        || has("legacyExchangeDN", text, true)
        || ANR_ATTRIBUTES.iter().any(|attribute| has(attribute, text, is_exact))
}

fn is_anr(attribute: &str) -> bool {
    attribute.eq_ignore_ascii_case("anr")
}

pub(crate) fn matches(filter: &Filter, entry: &Entry) -> bool {
    match filter {
        Filter::EqualityMatch(ava)
        | Filter::ApproxMatch(ava)
        | Filter::GreaterOrEqual(ava)
        | Filter::LessOrEqual(ava)
            if is_anr(&ava.attribute_desc) =>
        {
            resolves(entry, &ava.assertion_value)
        }
        // Only the start counts.
        Filter::Substrings(substrings) if is_anr(&substrings.attr_type) => {
            matches!(substrings.substrings.first(), Some(Substring::Initial(initial)) if resolves(entry, initial))
        }
        Filter::And(filters) => filters.iter().all(|f| matches(f, entry)),
        Filter::Or(filters) => filters.iter().any(|f| matches(f, entry)),
        Filter::Not(filter) => !matches(filter, entry),
        Filter::EqualityMatch(ava) | Filter::ApproxMatch(ava) => visible(entry, &ava.attribute_desc)
            .iter()
            .any(|v| values_equal(v, &ava.assertion_value) || is_sid(v, &ava.assertion_value)),
        Filter::GreaterOrEqual(ava) => visible(entry, &ava.attribute_desc)
            .iter()
            .any(|v| compare(v, &ava.assertion_value) != Ordering::Less),
        Filter::LessOrEqual(ava) => visible(entry, &ava.attribute_desc)
            .iter()
            .any(|v| compare(v, &ava.assertion_value) != Ordering::Greater),
        Filter::Present(attribute) => {
            attribute.eq_ignore_ascii_case("objectClass") || !visible(entry, attribute).is_empty()
        }
        Filter::Substrings(substrings) => visible(entry, &substrings.attr_type)
            .iter()
            .any(|v| substrings_match(v, &substrings.substrings)),
        Filter::ExtensibleMatch(assertion) => {
            let Some(attribute) = assertion.attr_type.as_deref() else {
                return false;
            };
            let values = visible(entry, attribute);
            match assertion.matching_rule.as_deref() {
                None => values
                    .iter()
                    .any(|v| values_equal(v, &assertion.match_value) || is_sid(v, &assertion.match_value)),
                Some(rule) if rule == LDAP_MATCHING_RULE_BIT_AND_OID || rule == LDAP_MATCHING_RULE_BIT_OR_OID => {
                    let Some(mask) = integer(&assertion.match_value) else {
                        return false;
                    };
                    values.iter().filter_map(|v| integer(v)).any(|value| {
                        if rule == LDAP_MATCHING_RULE_BIT_AND_OID {
                            value & mask == mask
                        } else {
                            value & mask != 0
                        }
                    })
                }
                Some(_) => false,
            }
        }
    }
}

/// Whether an assertion is the text of the SID `value`, which Active Directory takes in its place: `S-1-5-18`.
fn is_sid(value: &[u8], assertion: &[u8]) -> bool {
    assertion.starts_with(b"S-1-")
        && core::str::from_utf8(assertion)
            .ok()
            .and_then(ad::sid_from_string)
            .is_some_and(|sid| sid == value)
}

fn integer(value: &[u8]) -> Option<i64> {
    core::str::from_utf8(value).ok()?.trim().parse().ok()
}

/// Integers compare as numbers; other values byte by byte, without regard to ASCII case.
fn compare(value: &[u8], assertion: &[u8]) -> Ordering {
    match (integer(value), integer(assertion)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => value.to_ascii_lowercase().cmp(&assertion.to_ascii_lowercase()),
    }
}

fn substrings_match(value: &[u8], substrings: &[Substring]) -> bool {
    let value = value.to_ascii_lowercase();
    let mut rest = value.as_slice();
    for substring in substrings {
        match substring {
            Substring::Initial(initial) => {
                let initial = initial.to_ascii_lowercase();
                let Some(after) = rest.strip_prefix(initial.as_slice()) else {
                    return false;
                };
                rest = after;
            }
            Substring::Any(any) => {
                let any = any.to_ascii_lowercase();
                let Some(at) = find(rest, &any) else {
                    return false;
                };
                rest = &rest[at + any.len()..];
            }
            Substring::Final(last) => {
                let last = last.to_ascii_lowercase();
                if !rest.ends_with(&last) {
                    return false;
                }
                rest = &[];
            }
        }
    }
    true
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::PartialAttribute;

    use super::*;

    fn entry() -> Entry {
        Entry {
            dn: String::from("CN=Alice,DC=example"),
            attributes: vec![
                PartialAttribute::new("cn", ["Alice"]),
                PartialAttribute::new("mail", ["alice@example.com"]),
                PartialAttribute::new("userAccountControl", ["514"]),
                PartialAttribute::new("logonCount", ["12"]),
                PartialAttribute::new("givenName", ["Alice"]),
                PartialAttribute::new("sn", ["van Dam"]),
                PartialAttribute::new("legacyExchangeDN", ["/o=x/cn=al"]),
                PartialAttribute::new("userPassword", ["secret"]),
                PartialAttribute::new("objectSid", [[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]]),
            ],
        }
    }

    #[test]
    fn filters() {
        let entry = entry();
        let yes = [
            "(cn=alice)",
            "(mail=*@EXAMPLE.com)",
            "(mail=al*ce*.com)",
            "(&(cn=*)(!(cn=bob)))",
            "(|(cn=bob)(logonCount>=9))",
            "(logonCount<=12)",
            "(userAccountControl:1.2.840.113556.1.4.803:=2)",
            "(userAccountControl:1.2.840.113556.1.4.804:=3)",
            "(objectClass=*)",
            "(objectSid=S-1-5-18)",
            "(objectSid:=S-1-5-18)",
            "(anr=ALI)",
            "(anr=al van)",
            "(anr=van ali)",
            "(aNR=ali*zzz)",
            "(anr>=van)",
            "(anr= =alice)",
            "(anr=/o=x/cn=al)",
        ];
        let no = [
            "(cn=bob)",
            "(objectSid=S-1-5-19)",
            "(mail=bob*)",
            "(mail=*.org)",
            "(logonCount>=100)",
            "(userAccountControl:1.2.840.113556.1.4.803:=3)",
            "(title=*)",
            "(cn:1.2.3:=alice)",
            "(anr=lice)",
            "(anr=al dam)",
            "(anr=van Dam ali)",
            "(anr==ali)",
            "(anr=*ali)",
            "(anr=*)",
            "(anr=)",
            "(anr=/o=x)",
            "(anr=secret)",
            "(anr=alice@example.com)",
        ];
        for filter in yes {
            assert!(matches(&Filter::parse(filter).unwrap(), &entry), "{filter}");
        }
        for filter in no {
            assert!(!matches(&Filter::parse(filter).unwrap(), &entry), "{filter}");
        }
    }
}
