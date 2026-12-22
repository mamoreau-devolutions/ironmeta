//! WMI object paths ([MS-WMI] 2.2.25, the `__RELPATH` form): `Class`, `Class=@` (a singleton) or
//! `Class.Key1="value",Key2=2`.

use core::fmt;

use crate::cim::CimValue;
use crate::object::InstanceType;
use crate::qualifier::find_qualifier;

/// A relative object path, built key by key.
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectPath {
    pub class: String,
    pub keys: Vec<(String, CimValue)>,
    /// `Class=@`: the instance of a singleton class.
    pub singleton: bool,
}

impl ObjectPath {
    /// The path of a class, or of an instance once keys are added.
    pub fn new(class: impl Into<String>) -> Self {
        Self {
            class: class.into(),
            keys: Vec::new(),
            singleton: false,
        }
    }

    /// The path of the instance of a singleton class.
    pub fn singleton(class: impl Into<String>) -> Self {
        Self {
            singleton: true,
            ..Self::new(class)
        }
    }

    #[must_use]
    pub fn key(mut self, name: impl Into<String>, value: CimValue) -> Self {
        self.keys.push((name.into(), value));
        self
    }

    /// The path as text; `None` if a key value cannot be written in a path (an object, an array or a NULL).
    pub fn to_path(&self) -> Option<String> {
        let mut path = self.class.clone();
        if self.singleton {
            path.push_str("=@");
            return Some(path);
        }
        for (i, (name, value)) in self.keys.iter().enumerate() {
            path.push(if i == 0 { '.' } else { ',' });
            path.push_str(name);
            path.push('=');
            path.push_str(&key_value(value)?);
        }
        Some(path)
    }
}

/// The class of an object path: `Win32_Process` for `Win32_Process.Handle="4"`, `Win32_OS=@`,
/// `\\server\root\cimv2:Win32_Process.Handle="4"` or the class path `Win32_Process`; `None` for an empty path.
pub fn path_class(path: &str) -> Option<&str> {
    let path = path.trim();
    // Key values follow the first `=`; a namespace path (whose server may be `.`) ends at the last colon
    // before them.
    let (head, _keys) = path.split_once('=').unwrap_or((path, ""));
    let head = head.rsplit_once(':').map_or(head, |(_, class)| class);
    let class = head.split('.').next().unwrap_or_default().trim();
    (!class.is_empty()).then_some(class)
}

/// The classes a WQL query names, for a filter to decide on: the class after `FROM`, the class of the object of
/// `ASSOCIATORS OF {path}` / `REFERENCES OF {path}` with its `AssocClass` and `ResultClass`, and the classes
/// after `ISA` (as in `TargetInstance ISA 'Win32_Process'`). In the order of the query, without duplicates
/// (compared without case).
pub fn query_classes(query: &str) -> Vec<String> {
    let tokens = wql_tokens(query);
    let mut classes: Vec<String> = Vec::new();
    let mut push = |class: &str| {
        let class = class.trim_matches(|c| c == '\'' || c == '"' || c == ',' || c == '(' || c == ')');
        if !class.is_empty() && !classes.iter().any(|c| c.eq_ignore_ascii_case(class)) {
            classes.push(class.to_owned());
        }
    };
    for (i, token) in tokens.iter().enumerate() {
        let next = tokens.get(i + 1).map(String::as_str);
        if token.eq_ignore_ascii_case("FROM") || token.eq_ignore_ascii_case("ISA") {
            if let Some(next) = next {
                push(next);
            }
        } else if token.eq_ignore_ascii_case("OF") {
            if let Some(object) = next.and_then(|n| n.strip_prefix('{')).and_then(|n| n.strip_suffix('}'))
                && let Some(class) = path_class(object)
            {
                push(class);
            }
        } else if token.eq_ignore_ascii_case("AssocClass") || token.eq_ignore_ascii_case("ResultClass") {
            if next == Some("=")
                && let Some(class) = tokens.get(i + 2)
            {
                push(class);
            }
        } else if let Some((name, class)) = token.split_once('=')
            && (name.eq_ignore_ascii_case("AssocClass") || name.eq_ignore_ascii_case("ResultClass"))
        {
            push(class);
        }
    }
    classes
}

/// Words of a WQL query, with `{...}` paths and quoted strings kept whole, and operators on their own.
fn wql_tokens(query: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = query.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // A path is a token of its own, even against a word (`OF{...}WHERE`), as WMI reads it.
            '{' => {
                if !current.is_empty() {
                    tokens.push(core::mem::take(&mut current));
                }
                current.push(c);
                let mut quote = None;
                while let Some(inner) = chars.next() {
                    current.push(inner);
                    match (quote, inner) {
                        (Some(_), '\\') => current.extend(chars.next()),
                        (Some(q), inner) if inner == q => quote = None,
                        (None, '\'' | '"') => quote = Some(inner),
                        (None, '}') => break,
                        _ => {}
                    }
                }
                tokens.push(core::mem::take(&mut current));
            }
            // A string, in which `\` escapes the next character (`"a\""`); a token of its own, as against a
            // keyword (`ISA'Win32_Process'`).
            '\'' | '"' => {
                if !current.is_empty() {
                    tokens.push(core::mem::take(&mut current));
                }
                current.push(c);
                while let Some(inner) = chars.next() {
                    current.push(inner);
                    if inner == '\\' {
                        current.extend(chars.next());
                    } else if inner == c {
                        break;
                    }
                }
            }
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(core::mem::take(&mut current));
                }
            }
            // Operators end a word and are tokens of their own, as WMI's lexer reads them: `SELECT*FROM X` and
            // `SELECT Name)FROM X` name X.
            '=' | '*' | ',' | '(' | ')' | '<' | '>' | '!' => {
                if !current.is_empty() {
                    tokens.push(core::mem::take(&mut current));
                }
                tokens.push(c.to_string());
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

impl fmt::Display for ObjectPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_path().ok_or(fmt::Error)?)
    }
}

/// A key value as written in a path: strings, date-times and references quoted with `\` and `"` escaped.
fn key_value(value: &CimValue) -> Option<String> {
    Some(match value {
        CimValue::String(s) | CimValue::DateTime(s) | CimValue::Reference(s) => quote(s),
        CimValue::Char16(c) => quote(&char::from_u32(u32::from(*c))?.to_string()),
        CimValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        CimValue::Real32(v) => v.to_string(),
        CimValue::Real64(v) => v.to_string(),
        CimValue::Object(_) | CimValue::Array(_) => return None,
        integer => integer
            .as_i64()
            .map_or_else(|| integer.as_u64().map(|n| n.to_string()), |n| Some(n.to_string()))?,
    })
}

fn quote(s: &str) -> String {
    let mut quoted = String::with_capacity(s.len() + 2);
    quoted.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

impl InstanceType {
    /// The relative path of the instance (its `__RELPATH`), from the properties with a `key` qualifier, in
    /// property order; `Class=@` for a keyless instance of a `singleton` class. `None` without keys or with
    /// a NULL key.
    pub fn relative_path(&self) -> Option<String> {
        let is_key =
            |qualifiers| find_qualifier(qualifiers, "key").is_some_and(|q| q.value != CimValue::Boolean(false));
        let mut path = ObjectPath::new(self.class_name());
        for property in self.class.properties.iter().filter(|p| is_key(&p.qualifiers)) {
            path = path.key(property.name.clone(), self.get(&property.name)?.clone());
        }
        if path.keys.is_empty() {
            find_qualifier(&self.class.qualifiers, "singleton")?;
            path.singleton = true;
        }
        path.to_path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CimBaseType, ClassPart, InstancePart, InstanceProperty, Property, Qualifier, QualifierFlavor};

    // Tokenized otherwise than WMI reads them, these hid a class from a filter.
    #[test]
    fn classes_behind_tokenizer_tricks() {
        assert_eq!(
            query_classes(r#"ASSOCIATORS OF{Win32_Process.Handle="4"}"#),
            ["Win32_Process"]
        );
        assert_eq!(
            query_classes(r#"ASSOCIATORS OF {Win32_Process.Name="a}b"}WHERE ResultClass=Win32_Service"#),
            ["Win32_Process", "Win32_Service"]
        );
        assert_eq!(
            query_classes(
                r#"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance.Name="a\"" OR TargetInstance ISA "Win32_Process""#
            ),
            ["__InstanceCreationEvent", "Win32_Process"]
        );
    }

    #[test]
    fn classes_of_paths_and_queries() {
        assert_eq!(path_class(r#"Win32_Process.Handle="4""#), Some("Win32_Process"));
        assert_eq!(path_class("Win32_OperatingSystem=@"), Some("Win32_OperatingSystem"));
        assert_eq!(
            path_class(r#"\\.\root\cimv2:Win32_Service.Name="a.b""#),
            Some("Win32_Service")
        );
        assert_eq!(path_class("Win32_Share"), Some("Win32_Share"));
        assert_eq!(path_class("  "), None);

        assert_eq!(
            query_classes("SELECT Name FROM Win32_Process WHERE Name = 'x'"),
            ["Win32_Process"]
        );
        assert_eq!(
            query_classes("select * from __InstanceCreationEvent within 5 where TargetInstance isa 'Win32_Process'"),
            ["__InstanceCreationEvent", "Win32_Process"]
        );
        assert_eq!(
            query_classes(
                r#"ASSOCIATORS OF {Win32_Service.Name="WinRM"} WHERE AssocClass = Win32_DependentService ResultClass=Win32_Service"#
            ),
            ["Win32_Service", "Win32_DependentService"]
        );
        assert_eq!(
            query_classes("REFERENCES OF {Win32_Process.Handle='4 OF x'}"),
            ["Win32_Process"]
        );
        // Keywords against operators and strings, as WMI reads them: these named no class.
        assert_eq!(query_classes("SELECT*FROM Win32_Process"), ["Win32_Process"]);
        assert_eq!(
            query_classes("SELECT Name,Handle)FROM Win32_Process"),
            ["Win32_Process"]
        );
        assert_eq!(
            query_classes("SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA'Win32_Process'"),
            ["__InstanceCreationEvent", "Win32_Process"]
        );
        assert_eq!(
            query_classes("ASSOCIATORS OF {Win32_Service.Name='x'} WHERE AssocClass=Win32_DependentService"),
            ["Win32_Service", "Win32_DependentService"]
        );
    }

    #[test]
    fn paths() {
        assert_eq!(ObjectPath::new("Win32_Process").to_path().unwrap(), "Win32_Process");
        assert_eq!(
            ObjectPath::new("Win32_Process")
                .key("Handle", CimValue::String("4".into()))
                .to_string(),
            "Win32_Process.Handle=\"4\""
        );
        assert_eq!(
            ObjectPath::new("C")
                .key("A", CimValue::String("x\"y\\z".into()))
                .key("B", CimValue::Uint32(7))
                .key("D", CimValue::Boolean(true))
                .key("E", CimValue::Sint8(-1))
                .to_path()
                .unwrap(),
            r#"C.A="x\"y\\z",B=7,D=TRUE,E=-1"#
        );
        assert_eq!(
            ObjectPath::singleton("Win32_WMISetting").to_string(),
            "Win32_WMISetting=@"
        );
        assert!(
            ObjectPath::new("C")
                .key("A", CimValue::Array(vec![]))
                .to_path()
                .is_none()
        );
    }

    #[test]
    fn relative_path_of_instance() {
        let mut name = Property::new("Name", CimBaseType::String.into(), 0, 0);
        name.qualifiers.push(Qualifier::flag("key", QualifierFlavor::empty()));
        let mut user = Property::new("UserName", CimBaseType::String.into(), 1, 0);
        user.qualifiers.push(Qualifier::flag("key", QualifierFlavor::empty()));
        let value = Property::new("VariableValue", CimBaseType::String.into(), 2, 0);
        let class = ClassPart {
            name: Some("Win32_Environment".into()),
            properties: vec![name, user, value],
            ..ClassPart::default()
        };
        let mut instance = InstanceType::of_class(class);
        assert_eq!(instance.relative_path(), None);
        instance.set("Name", CimValue::String("PATH".into())).unwrap();
        instance.set("UserName", CimValue::String("<SYSTEM>".into())).unwrap();
        assert_eq!(
            instance.relative_path().unwrap(),
            r#"Win32_Environment.Name="PATH",UserName="<SYSTEM>""#
        );

        let singleton = InstanceType {
            class: ClassPart {
                name: Some("S".into()),
                qualifiers: vec![Qualifier::flag("singleton", QualifierFlavor::empty())],
                ..ClassPart::default()
            },
            instance: InstancePart {
                class_name: "S".into(),
                values: Vec::<InstanceProperty>::new(),
                ..InstancePart::default()
            },
        };
        assert_eq!(singleton.relative_path().unwrap(), "S=@");
    }
}
