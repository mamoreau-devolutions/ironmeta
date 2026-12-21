//! The WQL subset the server evaluates: `SELECT * | p1, p2 FROM Class [WHERE p = literal [AND ...]]`, and for
//! event queries `[WITHIN n]` and `ISA` conditions on `TargetInstance`, which are ignored; and
//! `ASSOCIATORS OF {path}` / `REFERENCES OF {path}` with `WHERE AssocClass = A ResultClass = C Role = R
//! ResultRole = S` (any of them, in any order).

use ironwmi_wsman::Instance;

use crate::repository::value_text;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    /// `None` for `*`.
    pub(crate) properties: Option<Vec<String>>,
    pub(crate) class: String,
    /// Equality conditions (property path, literal), all of which must hold.
    pub(crate) conditions: Vec<(String, String)>,
}

/// Splits on whitespace, keeping quoted literals (with their quotes) and `,` / `=` as tokens.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == ',' || c == '=' {
            out.push(c.to_string());
            chars.next();
        } else if c == '\'' || c == '"' {
            chars.next();
            let mut literal = String::from("'");
            for d in chars.by_ref() {
                if d == c {
                    break;
                }
                literal.push(d);
            }
            out.push(literal);
        } else {
            let mut word = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_whitespace() || d == ',' || d == '=' {
                    break;
                }
                word.push(d);
                chars.next();
            }
            out.push(word);
        }
    }
    out
}

pub(crate) fn parse(text: &str) -> Option<Query> {
    let tokens = tokens(text);
    let mut it = tokens.iter().map(String::as_str).peekable();
    if !it.next()?.eq_ignore_ascii_case("SELECT") {
        return None;
    }
    let mut properties = Vec::new();
    for token in it.by_ref() {
        if token.eq_ignore_ascii_case("FROM") {
            break;
        }
        if token != "," {
            properties.push(token.to_owned());
        }
    }
    let properties = (properties != ["*"]).then_some(properties);
    let class = it.next()?.to_owned();
    let mut conditions = Vec::new();
    while let Some(token) = it.next() {
        if token.eq_ignore_ascii_case("WITHIN") {
            it.next();
        } else if token.eq_ignore_ascii_case("WHERE") || token.eq_ignore_ascii_case("AND") {
            let name = it.next()?.to_owned();
            let operator = it.next()?;
            let literal = it.next()?;
            if operator == "=" {
                conditions.push((name, literal.strip_prefix('\'').unwrap_or(literal).to_owned()));
            } else if !operator.eq_ignore_ascii_case("ISA") {
                return None;
            }
        } else {
            return None;
        }
    }
    Some(Query {
        properties,
        class,
        conditions,
    })
}

/// An `ASSOCIATORS OF` or `REFERENCES OF` query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct AssociationQuery {
    /// `true` for `ASSOCIATORS OF` (the associated instances), `false` for `REFERENCES OF` (the associations).
    pub(crate) associators: bool,
    /// The class of the object.
    pub(crate) class: String,
    /// Its key values (none for a singleton, `Class=@`).
    pub(crate) selectors: Vec<(String, String)>,
    pub(crate) association_class: Option<String>,
    pub(crate) result_class: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) result_role: Option<String>,
}

/// Reads an `ASSOCIATORS OF` or `REFERENCES OF` query; `None` for another kind of query or an invalid one.
pub(crate) fn parse_association(text: &str) -> Option<AssociationQuery> {
    let text = text.trim_start();
    let (keyword, rest) = text.split_once(char::is_whitespace)?;
    let associators = if keyword.eq_ignore_ascii_case("ASSOCIATORS") {
        true
    } else if keyword.eq_ignore_ascii_case("REFERENCES") {
        false
    } else {
        return None;
    };
    let rest = rest.trim_start();
    let rest = rest
        .get(..2)
        .filter(|of| of.eq_ignore_ascii_case("OF"))
        .and_then(|_| rest.get(2..))?;
    let rest = rest.trim_start().strip_prefix('{')?;
    // The path ends at the first `}` outside a quoted value.
    let mut quoted = false;
    let mut escaped = false;
    let end = rest.char_indices().find_map(|(i, c)| {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '}' if !quoted => return Some(i),
            _ => {}
        }
        None
    })?;
    let (class, selectors) = parse_object_path(rest.get(..end)?)?;
    let mut query = AssociationQuery {
        associators,
        class,
        selectors,
        ..AssociationQuery::default()
    };
    let tokens = tokens(rest.get(end + 1..)?);
    let mut it = tokens.iter().map(String::as_str);
    match it.next() {
        None => return Some(query),
        Some(w) if w.eq_ignore_ascii_case("WHERE") => {}
        Some(_) => return None,
    }
    while let Some(name) = it.next() {
        let slot = match name.to_ascii_lowercase().as_str() {
            "assocclass" if associators => &mut query.association_class,
            "resultclass" => &mut query.result_class,
            "role" => &mut query.role,
            "resultrole" if associators => &mut query.result_role,
            _ => return None,
        };
        if it.next()? != "=" {
            return None;
        }
        let value = it.next()?;
        *slot = Some(value.strip_prefix('\'').unwrap_or(value).to_owned());
    }
    Some(query)
}

/// Reads a WMI object path: `[\\server\namespace:]Class.Key="value",Key2=2`, `Class="value"` (a single
/// unnamed key, returned with an empty name) or `Class=@`.
pub(crate) fn parse_object_path(path: &str) -> Option<(String, Vec<(String, String)>)> {
    let path = path.trim();
    // A namespace prefix (`\\server\namespace:` or `namespace:`) ends at the first `:` before any key.
    let path = match path.find([':', '.', '=']) {
        _ if path.starts_with(['\\', '/']) => path.split_once(':')?.1,
        Some(i) if path.get(i..)?.starts_with(':') => path.get(i + 1..)?,
        _ => path,
    };
    let Some(i) = path.find(['.', '=']) else {
        return (!path.is_empty()).then(|| (path.to_owned(), Vec::new()));
    };
    let (class, mut keys) = path.split_at_checked(i)?;
    let class = class.trim().to_owned();
    if keys.trim() == "=@" {
        return Some((class, Vec::new()));
    }
    let mut selectors = Vec::new();
    while !keys.is_empty() {
        // `.Name=` (first key), `,Name=`, or `=` for a single unnamed key.
        let name = if let Some(rest) = keys.strip_prefix('=') {
            keys = rest;
            String::new()
        } else {
            let rest = keys.strip_prefix(['.', ','])?;
            let (name, rest) = rest.split_once('=')?;
            keys = rest;
            name.trim().to_owned()
        };
        let value = if let Some(rest) = keys.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = rest.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => value.push(chars.next()?.1),
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => value.push(c),
                }
            }
            keys = rest.get(end?..)?;
            value
        } else {
            let (value, rest) = keys.split_at_checked(keys.find(',').unwrap_or(keys.len()))?;
            keys = rest;
            value.trim().to_owned()
        };
        selectors.push((name, value));
    }
    Some((class, selectors))
}

impl Query {
    /// Whether `instance` meets the conditions; a path `TargetInstance.Name` looks into embedded instances.
    pub(crate) fn selects(&self, instance: &Instance) -> bool {
        self.conditions.iter().all(|(path, literal)| {
            let mut current = instance;
            let mut parts = path.split('.').peekable();
            while let Some(part) = parts.next() {
                let Some(value) = current.get(part) else { return false };
                if parts.peek().is_none() {
                    return value_text(value).is_some_and(|v| v.eq_ignore_ascii_case(literal));
                }
                let ironwmi_wsman::Value::Instance(inner) = value else {
                    return false;
                };
                current = inner;
            }
            false
        })
    }

    /// The selected properties of `instance`: all of them for `*`, else an `XmlFragment` (no class name).
    pub(crate) fn project(&self, instance: &Instance) -> Instance {
        match &self.properties {
            None => instance.clone(),
            Some(names) => Instance {
                class_name: None,
                properties: names
                    .iter()
                    .filter_map(|n| instance.get(n).map(|v| (n.clone(), v.clone())))
                    .collect(),
                resource_uri: None,
                reference: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use ironwmi_wsman::Value;

    use super::*;

    #[test]
    fn queries() {
        let q = parse("SELECT Name, ProcessId FROM Win32_Process WHERE Name = 'cmd.exe' AND Handle=\"4\"").unwrap();
        assert_eq!(q.class, "Win32_Process");
        assert_eq!(q.properties, Some(vec!["Name".into(), "ProcessId".into()]));
        assert_eq!(
            q.conditions,
            [("Name".into(), "cmd.exe".into()), ("Handle".into(), "4".into())]
        );
        let event = parse(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' \
             AND TargetInstance.Name = 'cmd.exe'",
        )
        .unwrap();
        assert_eq!(event.properties, None);
        let target = Instance::new("Win32_Process", "").with("Name", Value::Text("CMD.EXE".into()));
        let instance = Instance::new("__InstanceCreationEvent", "").with("TargetInstance", Value::Instance(target));
        assert!(event.selects(&instance));
        assert!(parse("SELECT * FROM X WHERE A > 1").is_none());
    }

    #[test]
    fn association_queries() {
        let q = parse_association(
            r#"ASSOCIATORS OF {Win32_Service.Name="a } b"} WHERE AssocClass = Win32_DependentService Role=Dependent"#,
        )
        .unwrap();
        assert!(q.associators);
        assert_eq!(q.class, "Win32_Service");
        assert_eq!(q.selectors, [("Name".to_owned(), "a } b".to_owned())]);
        assert_eq!(q.association_class.as_deref(), Some("Win32_DependentService"));
        assert_eq!(q.role.as_deref(), Some("Dependent"));
        let q = parse_association(r#"references of {\\\\.\\root\\cimv2:Disk.Id="C:\\",N=2}"#).unwrap();
        assert!(!q.associators);
        assert_eq!(q.class, "Disk");
        assert_eq!(
            q.selectors,
            [("Id".to_owned(), "C:\\".to_owned()), ("N".to_owned(), "2".to_owned())]
        );
        assert_eq!(parse_association("ASSOCIATORS OF {Os=@}").unwrap().selectors, []);
        assert!(parse_association("REFERENCES OF {X=@} WHERE ResultRole = A").is_none());
        assert!(parse_association("SELECT * FROM X").is_none());
        assert_eq!(
            parse_object_path(r#"Win32_Process="4""#).unwrap(),
            ("Win32_Process".to_owned(), vec![(String::new(), "4".to_owned())])
        );
    }
}
