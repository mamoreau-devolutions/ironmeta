//! Distinguished names, compared the way Active Directory does: attribute types and values without regard to
//! ASCII case, and spaces around `=` and `,` ignored.

/// Splits a DN into its RDNs, at the commas that are not escaped with a backslash.
pub(crate) fn rdns(dn: &str) -> Vec<&str> {
    let mut rdns = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => {
                rdns.push(dn.get(start..i).unwrap_or_default().trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = dn.get(start..).unwrap_or_default().trim();
    if !last.is_empty() || !rdns.is_empty() {
        rdns.push(last);
    }
    rdns
}

/// The attribute type and value of an RDN: `CN=Alice` gives `CN` and `Alice`.
pub(crate) fn split_rdn(rdn: &str) -> Option<(&str, &str)> {
    let (attr, value) = rdn.split_once('=')?;
    let (attr, value) = (attr.trim(), value.trim());
    (!attr.is_empty()).then_some((attr, value))
}

/// The key a DN is stored under: its RDNs, normalized, joined with commas. `None` when an RDN has no `=`.
pub(crate) fn normalize(dn: &str) -> Option<String> {
    let mut out = String::new();
    for (i, rdn) in rdns(dn).into_iter().enumerate() {
        let (attr, value) = split_rdn(rdn)?;
        if i > 0 {
            out.push(',');
        }
        out.push_str(&attr.to_ascii_lowercase());
        out.push('=');
        out.push_str(&value.to_ascii_lowercase());
    }
    Some(out)
}

/// The normalized parent of a normalized DN; `None` for a DN with a single RDN.
pub(crate) fn parent(key: &str) -> Option<&str> {
    let rdns = rdns(key);
    let first = rdns.first()?;
    (rdns.len() > 1).then(|| key.get(first.len()..).unwrap_or_default().trim_start_matches(','))
}

/// Whether the normalized DN `key` is `base` or below it.
pub(crate) fn is_under(key: &str, base: &str) -> bool {
    base.is_empty()
        || key == base
        || key
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with(',') && !prefix.ends_with("\\,"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            rdns("CN=a\\,b , DC=Example,DC=com"),
            ["CN=a\\,b", "DC=Example", "DC=com"]
        );
        assert_eq!(rdns(""), Vec::<&str>::new());
        assert_eq!(
            normalize("CN = Alice, DC=Example").as_deref(),
            Some("cn=alice,dc=example")
        );
        assert_eq!(normalize("nothing"), None);
        assert_eq!(normalize("").as_deref(), Some(""));
        assert_eq!(parent("cn=a,dc=example,dc=com"), Some("dc=example,dc=com"));
        assert_eq!(parent("dc=com"), None);
        assert!(is_under("cn=a,dc=example", "dc=example"));
        assert!(!is_under("cn=a,xdc=example", "dc=example"));
        assert!(is_under("dc=example", ""));
    }
}
