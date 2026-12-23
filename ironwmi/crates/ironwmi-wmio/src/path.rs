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

    /// The classes a WQL query names, as [`query_classes`] gives them; `None` when the query cannot be read for sure,
    /// so that a filter refuses it: a server may see a class in it that the list does not have.
    pub fn classes_of_query(query: &str) -> Option<Vec<String>> {
        let (classes, readable) = read_classes(query);
        readable.then_some(classes)
    }

    /// Whether `text` can be the name of a class: letters, digits and `_`. A server may read another text otherwise
    /// than a filter does, such as one with an escape, a separator or a null character.
    pub fn is_class_name(text: &str) -> bool {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || (c > '\u{9f}' && !c.is_whitespace()))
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

/// The parts of an object path, with the key values as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathParts {
    /// The namespace, such as `root\cimv2`; `None` when the path has none. The server of a path is left out.
    pub namespace: Option<String>,
    pub class: String,
    /// Empty for a class, and for the instance of a singleton class. A key written without its name has an empty one.
    pub keys: Vec<(String, String)>,
}

impl PathParts {
    /// Reads `[[\\server\]namespace:]Class.Key="value",Key2=2`, `Class="value"` (the only key, without its name), `Class=@`
    /// (a singleton) or `Class`. Single quotes do as well. `None` when it is not valid.
    pub fn parse(path: &str) -> Option<Self> {
        let (home, relative) = split_namespace(path)?;
        let namespace = home
            .map(|home| home.replace('/', "\\"))
            .and_then(|home| match home.strip_prefix("\\\\") {
                Some(rest) => rest.split_once('\\').map(|(_, namespace)| namespace.to_owned()),
                None => Some(home),
            });
        let (class, keys) = parse_relative(relative)?;
        Some(Self { namespace, class, keys })
    }

    /// The part of a path that follows the server and the namespace, as it is written.
    pub fn relative(path: &str) -> &str {
        split_namespace(path).map_or(path, |(_, relative)| relative)
    }
}

/// What comes before the colon that ends the namespace, if there is one, and the rest.
fn split_namespace(path: &str) -> Option<(Option<&str>, &str)> {
    let path = path.trim();
    if path.starts_with(['\\', '/']) {
        return path.split_once(':').map(|(home, relative)| (Some(home), relative));
    }
    // The namespace ends at the first `:` before any key.
    Some(match path.split_once(':') {
        Some((home, relative)) if !home.contains(['.', '=']) => (Some(home), relative),
        _ => (None, path),
    })
}

/// The class and the keys of a path without namespace.
fn parse_relative(path: &str) -> Option<(String, Vec<(String, String)>)> {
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
        let quote = keys.chars().next().filter(|c| matches!(c, '"' | '\''));
        let value = if let Some((quote, rest)) = quote.and_then(|q| Some((q, keys.strip_prefix(q)?))) {
            let mut value = String::new();
            let mut chars = rest.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => value.push(chars.next()?.1),
                    c if c == quote => {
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
/// `ASSOCIATORS OF {path}` / `REFERENCES OF {path}` with its `AssocClass` and `ResultClass`, the classes after `ISA`
/// (as in `TargetInstance ISA 'Win32_Process'`), and the strings compared with `__CLASS`, `__SUPERCLASS` and
/// `__DYNASTY`. In the order of the query, without duplicates (compared without case).
///
/// Of a query that cannot be read, those that were found: [`ObjectPath::classes_of_query`] tells them apart.
pub fn query_classes(query: &str) -> Vec<String> {
    read_classes(query).0
}

/// A token of a WQL query, as WMI's lexer splits it.
#[derive(Debug, PartialEq)]
enum WqlToken {
    Word(String),
    /// A quoted string, without its quotes and escapes.
    Text(String),
    /// The path between braces.
    Path(String),
    Symbol(char),
}

/// The classes of [`query_classes`], and whether the query could be read.
fn read_classes(query: &str) -> (Vec<String>, bool) {
    let (tokens, mut readable) = wql_tokens(query);
    let mut classes: Vec<String> = Vec::new();
    // Whether there is a class.
    let mut push = |token: Option<&WqlToken>| {
        let class = match token {
            Some(WqlToken::Word(class) | WqlToken::Text(class)) if !class.is_empty() => class.as_str(),
            Some(WqlToken::Path(path)) => match path_class(path) {
                Some(class) => class,
                None => return false,
            },
            _ => return false,
        };
        if !classes.iter().any(|c| c.eq_ignore_ascii_case(class)) {
            classes.push(class.to_owned());
        }
        true
    };
    let mut has_target = false;
    for (i, token) in tokens.iter().enumerate() {
        let WqlToken::Word(word) = token else { continue };
        let is = |keyword: &str| word.eq_ignore_ascii_case(keyword);
        let next = tokens.get(i + 1);
        let is_path = matches!(next, Some(WqlToken::Path(_)));
        if is("FROM") || is("ISA") {
            readable &= !is_path && push(next);
            has_target |= is("FROM");
        } else if is("OF") {
            readable &= is_path && push(next);
            has_target = true;
        } else if is("AssocClass") || is("ResultClass") {
            if next == Some(&WqlToken::Symbol('=')) {
                let class = tokens.get(i + 2);
                readable &= !matches!(class, Some(WqlToken::Path(_))) && push(class);
            }
        } else if is_class_property(word) {
            let (before, after) = (
                tokens.get(..i).unwrap_or_default(),
                tokens.get(i + 1..).unwrap_or_default(),
            );
            for operand in [compared_text(after.iter()), compared_text(before.iter().rev())]
                .into_iter()
                .flatten()
            {
                readable &= push(Some(operand));
            }
        }
    }
    (classes, readable && has_target)
}

/// Whether `word` is a system property that holds the name of a class, of an object or of one embedded in it.
fn is_class_property(word: &str) -> bool {
    let name = word.rsplit('.').next().unwrap_or_default();
    ["__CLASS", "__SUPERCLASS", "__DYNASTY"]
        .iter()
        .any(|property| name.eq_ignore_ascii_case(property))
}

/// The string on the other side of the comparison operator that `tokens` starts with.
fn compared_text<'a>(tokens: impl Iterator<Item = &'a WqlToken>) -> Option<&'a WqlToken> {
    let mut compared = false;
    for token in tokens {
        match token {
            WqlToken::Symbol('=' | '<' | '>' | '!') => compared = true,
            WqlToken::Word(word) if word.eq_ignore_ascii_case("LIKE") || word.eq_ignore_ascii_case("NOT") => {
                compared = true;
            }
            WqlToken::Text(_) if compared => return Some(token),
            _ => return None,
        }
    }
    None
}

/// The tokens of a WQL query, and whether it could be read: not with a string or a path that does not end, nor with
/// a control character, where a server that takes the query for a C string may stop.
fn wql_tokens(query: &str) -> (Vec<WqlToken>, bool) {
    let mut tokens = Vec::new();
    let mut readable = true;
    let mut chars = query.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            c if c.is_control() => readable = false,
            // A string, in which `\` escapes the next character (`"a\""`).
            '\'' | '"' => {
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some(inner) if inner == c => break,
                        Some('\\') => text.extend(chars.next()),
                        Some(inner) => text.push(inner),
                        None => {
                            readable = false;
                            break;
                        }
                    }
                }
                tokens.push(WqlToken::Text(text));
            }
            '{' => {
                let mut path = String::new();
                let mut quote = None;
                loop {
                    let Some(inner) = chars.next() else {
                        readable = false;
                        break;
                    };
                    match (quote, inner) {
                        (None, '}') => break,
                        (None, '\'' | '"') => quote = Some(inner),
                        (Some(q), inner) if inner == q => quote = None,
                        _ => {}
                    }
                    path.push(inner);
                    if quote.is_some() && inner == '\\' {
                        path.extend(chars.next());
                    }
                }
                tokens.push(WqlToken::Path(path));
            }
            c if is_wql_symbol(c) => tokens.push(WqlToken::Symbol(c)),
            c => {
                let mut word = String::from(c);
                while let Some(inner) = chars.next_if(|&inner| {
                    !inner.is_whitespace()
                        && !inner.is_control()
                        && !matches!(inner, '\'' | '"' | '{')
                        && !is_wql_symbol(inner)
                }) {
                    word.push(inner);
                }
                tokens.push(WqlToken::Word(word));
            }
        }
    }
    (tokens, readable)
}

/// The characters that end a word and are tokens of their own: `SELECT*FROM X` and `SELECT Name)FROM X` name X.
fn is_wql_symbol(c: char) -> bool {
    matches!(c, '=' | '*' | ',' | '(' | ')' | '<' | '>' | '!' | '}')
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
        CimValue::Object(_) | CimValue::Array(_) | CimValue::Null => return None,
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

    // A string stuck to the next word hid it, escapes in a name were kept, and comparisons with a class were not read.
    #[test]
    fn classes_behind_strings() {
        for (query, classes) in [
            (
                "SELECT Name,'x'FROM Win32_Process WHERE NOT x ISA 'Other'",
                &["Win32_Process", "Other"][..],
            ),
            (
                "SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'Win32_Process'AND TargetInstance.Name = 'a'",
                &["__InstanceCreationEvent", "Win32_Process"],
            ),
            (r"SELECT * FROM A WHERE B ISA 'Win32\_Process'", &["A", "Win32_Process"]),
            (
                r#"ASSOCIATORS OF {A.Name="a"} WHERE ResultClass = 'Win32_Process'Role = Antecedent"#,
                &["A", "Win32_Process"],
            ),
            (
                r#"SELECT * FROM meta_class WHERE __Class = "Win32_Process""#,
                &["meta_class", "Win32_Process"],
            ),
            (
                "SELECT * FROM E WHERE 'Win32_Process' <> TargetInstance.__CLASS AND Name = 'x'",
                &["E", "Win32_Process"],
            ),
            ("SELECT * FROM Win32_Process\0", &["Win32_Process"]),
        ] {
            assert_eq!(query_classes(query), classes, "{query}");
            let readable = !query.contains('\0');
            assert_eq!(ObjectPath::classes_of_query(query).is_some(), readable, "{query}");
        }
        for query in [
            "SELECT",
            "SELECT * FROM",
            "SELECT * FROM A WHERE B ISA ''",
            "SELECT * FROM A WHERE B = 'c",
            r#"ASSOCIATORS OF {A.Name="4} WHERE ResultClass = B"#,
            "ASSOCIATORS OF {}",
            "ASSOCIATORS OF A",
            "ASSOCIATORS OF {A.B=1} WHERE ResultClass =",
        ] {
            assert_eq!(ObjectPath::classes_of_query(query), None, "{query}");
        }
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
    fn parts() {
        let parts = |path| PathParts::parse(path).map(|p| (p.namespace.unwrap_or_default(), p.class, p.keys));
        let of = |namespace: &str, class: &str, keys: &[(&str, &str)]| {
            let keys = keys.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect();
            Some((namespace.to_owned(), class.to_owned(), keys))
        };
        assert_eq!(parts("A"), of("", "A", &[]));
        assert_eq!(parts("A=@"), of("", "A", &[]));
        assert_eq!(parts(r#"A="C:""#), of("", "A", &[("", "C:")]));
        assert_eq!(
            parts(r#"\\.\root\cimv2:A.K='C:\\',L=2"#),
            of(r"root\cimv2", "A", &[("K", r"C:\"), ("L", "2")])
        );
        assert_eq!(parts("root/other:A.K=1"), of(r"root\other", "A", &[("K", "1")]));
        for path in ["", r"\\server\root", "A.K", r#"A.K="open"#] {
            assert_eq!(parts(path), None, "{path}");
        }
        assert_eq!(PathParts::relative(r#"//HOST/root/cimv2:A.K="C:""#), r#"A.K="C:""#);
        assert_eq!(PathParts::relative(r#"A.K="C:""#), r#"A.K="C:""#);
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
