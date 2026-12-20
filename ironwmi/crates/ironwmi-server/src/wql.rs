//! The WQL subset the server evaluates: `SELECT * | p1, p2 FROM Class [WHERE p = literal [AND ...]]`, and for
//! event queries `[WITHIN n]` and `ISA` conditions on `TargetInstance`, which are ignored.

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
}
