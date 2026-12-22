//! LDIF change records ([RFC 2849]): the operations `ironldap modify` sends.
//!
//! [RFC 2849]: https://www.rfc-editor.org/rfc/rfc2849

use ironldap::pdu::{AddRequest, Change, ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute};

/// One change record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Record {
    Add(AddRequest),
    Delete(String),
    Modify(ModifyRequest),
    ModifyDn(ModifyDnRequest),
}

impl Record {
    pub(crate) fn dn(&self) -> &str {
        match self {
            Self::Add(request) => &request.entry,
            Self::Delete(dn) => dn,
            Self::Modify(request) => &request.object,
            Self::ModifyDn(request) => &request.entry,
        }
    }
}

/// Parses the change records of an LDIF file. Records without a `changetype` are additions. A byte order mark,
/// which Windows editors and PowerShell write, is skipped.
pub(crate) fn parse(text: &str) -> Result<Vec<Record>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut records = Vec::new();
    for (number, lines) in records_of(text) {
        let record = parse_record(&lines).map_err(|e| format!("record at line {number}: {e}"))?;
        if let Some(record) = record {
            records.push(record);
        }
    }
    Ok(records)
}

/// The records of the file, as unfolded lines without comments, with the line number each starts at.
fn records_of(text: &str) -> Vec<(usize, Vec<String>)> {
    let mut records = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut start = 1;
    let mut in_comment = false;
    for (index, line) in text.lines().enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix(' ') {
            // A continuation of the previous line (or of a comment).
            if !in_comment && let Some(last) = current.last_mut() {
                last.push_str(rest);
            }
            continue;
        }
        in_comment = line.starts_with('#');
        if in_comment {
            continue;
        }
        if line.is_empty() {
            if !current.is_empty() {
                records.push((start, core::mem::take(&mut current)));
            }
            continue;
        }
        if current.is_empty() {
            start = index + 1;
        }
        current.push(line.to_owned());
    }
    if !current.is_empty() {
        records.push((start, current));
    }
    records
}

/// Splits `attr: value` or `attr:: base64` into the attribute and the value's bytes.
fn split(line: &str) -> Result<(&str, Vec<u8>), String> {
    let (attribute, rest) = line.split_once(':').ok_or_else(|| format!("no `:` in `{line}`"))?;
    let value = if let Some(encoded) = rest.strip_prefix(':') {
        base64_decode(encoded.trim()).ok_or_else(|| format!("invalid base64 for {attribute}"))?
    } else if rest.starts_with('<') {
        return Err(format!("{attribute}: URL values are not supported"));
    } else {
        rest.trim_start_matches(' ').as_bytes().to_vec()
    };
    Ok((attribute.trim(), value))
}

fn text(value: Vec<u8>, what: &str) -> Result<String, String> {
    String::from_utf8(value).map_err(|_| format!("{what} is not UTF-8"))
}

fn parse_record(lines: &[String]) -> Result<Option<Record>, String> {
    let mut lines = lines.iter().map(String::as_str).peekable();
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    let (name, value) = split(first)?;
    if name.eq_ignore_ascii_case("version") {
        // `version: 1` may stand alone before the first record, or head it.
        return match lines.peek() {
            Some(_) => parse_record(&lines.map(String::from).collect::<Vec<_>>()),
            None => Ok(None),
        };
    }
    if !name.eq_ignore_ascii_case("dn") {
        return Err(format!("a record starts with dn:, not {name}:"));
    }
    let dn = text(value, "the DN")?;
    if let Some(line) = lines.clone().find(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("control"))
    }) {
        // Not an attribute: taken as one, the record would become an addition.
        return Err(format!("controls are not supported: `{line}`"));
    }
    let mut changetype = String::from("add");
    if let Some(line) = lines.peek()
        && let Ok((name, value)) = split(line)
        && name.eq_ignore_ascii_case("changetype")
    {
        changetype = text(value, "the change type")?.trim().to_ascii_lowercase();
        lines.next();
    }
    let record = match changetype.as_str() {
        "add" => {
            let mut attributes: Vec<PartialAttribute> = Vec::new();
            for line in lines {
                let (name, value) = split(line)?;
                if name.eq_ignore_ascii_case("changetype") {
                    return Err(String::from("changetype must follow dn"));
                }
                match attributes.iter_mut().find(|a| a.attr_type.eq_ignore_ascii_case(name)) {
                    Some(attribute) => attribute.values.push(value),
                    None => attributes.push(PartialAttribute::new(name, [value])),
                }
            }
            Record::Add(AddRequest { entry: dn, attributes })
        }
        "delete" => {
            if let Some(line) = lines.next() {
                return Err(format!("unexpected `{line}` in a delete"));
            }
            Record::Delete(dn)
        }
        "modify" => {
            let mut changes = Vec::new();
            while let Some(line) = lines.next() {
                let (operation, attribute) = split(line)?;
                let operation = match operation.to_ascii_lowercase().as_str() {
                    "add" => ModifyOperation::Add,
                    "delete" => ModifyOperation::Delete,
                    "replace" => ModifyOperation::Replace,
                    "increment" => ModifyOperation::Increment,
                    other => return Err(format!("unknown modification {other}")),
                };
                let attribute = text(attribute, "the attribute")?.trim().to_owned();
                let mut values = Vec::new();
                for line in lines.by_ref() {
                    if line == "-" {
                        break;
                    }
                    let (name, value) = split(line)?;
                    if !name.eq_ignore_ascii_case(&attribute) {
                        return Err(format!("{name} in a change of {attribute}"));
                    }
                    values.push(value);
                }
                changes.push(Change::new(operation, PartialAttribute::new(attribute, values)));
            }
            Record::Modify(ModifyRequest { object: dn, changes })
        }
        "modrdn" | "moddn" => {
            let mut new_rdn = None;
            let mut delete_old_rdn = None;
            let mut new_superior = None;
            for line in lines {
                let (name, value) = split(line)?;
                match name.to_ascii_lowercase().as_str() {
                    "newrdn" => new_rdn = Some(text(value, "newrdn")?),
                    "deleteoldrdn" => {
                        delete_old_rdn = match value.trim_ascii() {
                            b"0" => Some(false),
                            b"1" => Some(true),
                            _ => return Err(String::from("deleteoldrdn is 0 or 1")),
                        };
                    }
                    "newsuperior" => new_superior = Some(text(value, "newsuperior")?),
                    other => return Err(format!("unexpected {other} in a modrdn")),
                }
            }
            Record::ModifyDn(ModifyDnRequest {
                entry: dn,
                new_rdn: new_rdn.ok_or("a modrdn needs newrdn")?,
                delete_old_rdn: delete_old_rdn.ok_or("a modrdn needs deleteoldrdn")?,
                new_superior,
            })
        }
        other => return Err(format!("unknown changetype {other}")),
    };
    Ok(Some(record))
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut bits = 0u32;
    let mut count = 0;
    let mut digits: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(4) {
        return None;
    }
    for _ in 0..2 {
        if digits.last() == Some(&b'=') {
            digits.pop();
        }
    }
    for c in digits {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_order_mark() {
        let records = parse("\u{feff}dn: CN=Bob,DC=x\nchangetype: delete\n").unwrap();
        assert!(matches!(records.as_slice(), [Record::Delete(dn)] if dn == "CN=Bob,DC=x"));
    }

    #[test]
    fn records() {
        let text = "version: 1\n\
            # a comment\n \
             that goes on\n\
            dn: CN=Bob,DC=example,DC=com\n\
            objectClass: user\n\
            description:: aGVsbG8g\n\
            descr\n iption: world\n\
            \n\
            dn: CN=Bob,DC=example,DC=com\n\
            changetype: modify\n\
            add: mail\n\
            mail: bob@example.com\n\
            -\n\
            delete: title\n\
            -\n\
            \n\
            dn: CN=Bob,DC=example,DC=com\n\
            changetype: modrdn\n\
            newrdn: CN=Robert\n\
            deleteoldrdn: 1\n\
            \n\
            dn: CN=Robert,DC=example,DC=com\n\
            changetype: delete\n";
        let records = parse(text).unwrap();
        assert_eq!(records.len(), 4);
        let Record::Add(add) = &records[0] else {
            panic!("{:?}", records[0])
        };
        assert_eq!(add.attributes[1].values, [b"hello ".to_vec(), b"world".to_vec()]);
        let Record::Modify(modify) = &records[1] else {
            panic!("{:?}", records[1])
        };
        assert_eq!(modify.changes.len(), 2);
        assert_eq!(modify.changes[1].operation, ModifyOperation::Delete);
        assert!(modify.changes[1].modification.values.is_empty());
        assert!(matches!(&records[2], Record::ModifyDn(m) if m.delete_old_rdn && m.new_rdn == "CN=Robert"));
        assert_eq!(records[3], Record::Delete(String::from("CN=Robert,DC=example,DC=com")));
        assert!(parse("dn: x\nchangetype: modrdn\nnewrdn: CN=y\ndeleteoldrdn: yes\n").is_err());
        // Neither may turn the deletion into an addition.
        assert!(parse("dn: x\ncontrol: 1.2.840.113556.1.4.805 true\nchangetype: delete\n").is_err());
        assert!(parse("dn: x\ncn: x\nchangetype: delete\n").is_err());
        assert!(parse("dn: x\ncontrol: 1.2.840.113556.1.4.805 true\ncn: x\n").is_err());
        assert!(parse("cn: x\n").is_err());
        assert!(parse("dn: x\nchangetype: frob\n").is_err());
    }

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("aA==").unwrap(), b"h");
        assert_eq!(base64_decode("").unwrap(), b"");
        // Cut short, or with something after the padding: not a shorter value.
        for text in ["aGk", "a", "aGk=aGk=", "aA==x", "a===", "===="] {
            assert_eq!(base64_decode(text), None, "{text}");
        }
    }
}
