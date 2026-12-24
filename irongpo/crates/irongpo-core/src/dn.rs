//! What there is to know about distinguished names here: their parts and their parents.

/// The parts of a name. An escaped comma does not end a part.
pub(crate) fn parts(dn: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut is_escaped = false;
    for (index, c) in dn.char_indices() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            ',' => {
                parts.push(dn.get(start..index).unwrap_or_default().trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(dn.get(start..).unwrap_or_default().trim());
    parts
}

/// The same text for names that differ only in case and in spaces around commas.
pub(crate) fn normalized(dn: &str) -> String {
    parts(dn).join(",").to_lowercase()
}

/// Whether two distinguished names are the same: they may differ in case and in spaces around commas.
pub fn is_same_dn(a: &str, b: &str) -> bool {
    normalized(a) == normalized(b)
}

/// The DNS name of the domain that an object is in: `example.com` for `OU=Staff,DC=example,DC=com`.
pub fn domain_of(dn: &str) -> Option<String> {
    let labels: Vec<_> = parts(dn)
        .into_iter()
        .filter(|part| has_type(part, "DC"))
        .filter_map(|part| part.split_once('=').map(|(_, label)| label.trim()))
        .collect();
    (!labels.is_empty()).then(|| labels.join("."))
}

pub(crate) fn has_type(part: &str, kind: &str) -> bool {
    part.split_once('=')
        .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(kind))
}

/// The value of the first part, when it has no escapes.
pub(crate) fn first_value<'a>(dn: &'a str, kind: &str) -> Option<&'a str> {
    let part = *parts(dn).first()?;
    let (_, value) = part.split_once('=').filter(|_| has_type(part, kind))?;
    (!value.contains('\\')).then_some(value.trim())
}
