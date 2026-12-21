//! Distinguished names, compared the way Active Directory does: attribute types and values without regard to
//! ASCII case, spaces around `=` and `,` ignored, and escapes ([RFC 4514]) decoded.
//!
//! [RFC 4514]: https://www.rfc-editor.org/rfc/rfc4514

/// `text` without the spaces around it, but for an escaped one at the end (`a\ `).
fn trim(text: &str) -> &str {
    let text = text.trim_start();
    let end = text.trim_end().len();
    let backslashes = text.bytes().take(end).rev().take_while(|b| *b == b'\\').count();
    // An odd number: the last one escapes the character after it.
    let escaped = text
        .get(end..)
        .and_then(|rest| rest.chars().next())
        .filter(|_| backslashes % 2 == 1);
    text.get(..end + escaped.map_or(0, char::len_utf8)).unwrap_or_default()
}

/// The value of an RDN with its escapes decoded: `Smith\, John` and `Smith\2C John` both give `Smith, John`.
/// `None` when it ends in a lone backslash or its `\xx` are not UTF-8.
pub(crate) fn unescape(value: &str) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let hex = after
            .get(..2)
            .and_then(|hex| core::str::from_utf8(hex).ok())
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(decoded) = hex {
            out.push(decoded);
            rest = after.get(2..).unwrap_or_default();
        } else {
            let (&literal, after) = after.split_first()?;
            out.push(literal);
            rest = after;
        }
    }
    String::from_utf8(out).ok()
}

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
                rdns.push(trim(dn.get(start..i).unwrap_or_default()));
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = trim(dn.get(start..).unwrap_or_default());
    if !last.is_empty() || !rdns.is_empty() {
        rdns.push(last);
    }
    rdns
}

/// The attribute type and value (escapes and all) of an RDN: `CN=Alice` gives `CN` and `Alice`.
pub(crate) fn split_rdn(rdn: &str) -> Option<(&str, &str)> {
    let (attr, value) = rdn.split_once('=')?;
    let (attr, value) = (attr.trim(), trim(value));
    (!attr.is_empty()).then_some((attr, value))
}

/// The key a DN is stored under: its RDNs, normalized, joined with commas. Every escape is written the same way,
/// and an unescaped comma always separates RDNs. `None` when an RDN has no `=` or a malformed escape.
pub(crate) fn normalize(dn: &str) -> Option<String> {
    let mut out = String::new();
    for (i, rdn) in rdns(dn).into_iter().enumerate() {
        let (attr, value) = split_rdn(rdn)?;
        if i > 0 {
            out.push(',');
        }
        out.push_str(&attr.to_ascii_lowercase());
        out.push('=');
        let value = unescape(value)?.to_ascii_lowercase();
        let (start, end) = (value.len() - value.trim_start().len(), value.trim_end().len());
        for (i, c) in value.char_indices() {
            // Spaces at either end would be ignored without their escape.
            if matches!(c, ',' | '\\') || i < start || i >= end {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    out.push_str(&format!("\\{byte:02x}"));
                }
            } else {
                out.push(c);
            }
        }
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
    base.is_empty() || key == base || key.strip_suffix(base).is_some_and(|prefix| prefix.ends_with(','))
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
        // The same name, however it is escaped.
        assert_eq!(normalize("CN=a\\,b,DC=x"), normalize("cn=A\\2Cb, dc=X"));
        assert_ne!(normalize("CN=a\\,b,DC=x"), normalize("CN=a,b=,DC=x"));
        // An escaped backslash or space before the comma does not escape it.
        for dn in ["CN=a\\\\,DC=x", "CN=a\\ ,DC=x"] {
            let key = normalize(dn).unwrap();
            assert_eq!(rdns(&key).len(), 2, "{key}");
            assert_eq!(parent(&key), Some("dc=x"));
            assert!(is_under(&key, "dc=x"), "{key}");
            assert_eq!(normalize(&key).as_ref(), Some(&key));
        }
        assert_eq!(normalize("CN=a\\"), None);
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
