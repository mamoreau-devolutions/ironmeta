//! The objects of a query, the same over DCOM and WinRM.

use ironwmi_wmio::{CimBaseType, CimDateTime, CimType, CimValue, InstanceType, PathParts};

use crate::access::{RowError, protocol};

/// An object that a query or a call gives: where it is, its class and its properties.
///
/// [`Row::path`] names it in other calls. A query gives the keys of the objects with the properties that it selects.
///
/// It is the same over DCOM and WinRM, which write some values their own way. Dates and intervals have the DMTF form;
/// [`CimValue::as_date_time`] reads it. A reference has no server, nor a namespace when it is that of the query, and its keys
/// are in quotes. An empty array is `None`, since WinRM leaves it out as it does an array without value.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    server_name: String,
    namespace: String,
    path: Option<String>,
    class_name: String,
    properties: Vec<(String, Option<RowValue>)>,
}

/// The value of a property of a [`Row`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RowValue {
    /// A scalar, or an array of them.
    Value(CimValue),
    /// An embedded object.
    Object(Row),
    /// An array of embedded objects, without the elements that have no value.
    Objects(Vec<Row>),
}

impl Row {
    /// The name of the server, as the client got it to connect.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The namespace that the object comes from, such as `root\\cimv2`.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The class of the object, which may derive from that of the query.
    pub fn class_name(&self) -> &str {
        &self.class_name
    }

    /// The path of the object, with its namespace: `root\\cimv2:Win32_Service.Name="W32Time"`. Its keys are in quotes, in the
    /// order of their names. `None` for what is not in the namespace: an event, an embedded object, the output of a method.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The path that the property `name`, a reference, holds, with its namespace.
    pub fn reference(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            CimValue::Reference(path) => Some(with_namespace(path, &self.namespace)),
            _ => None,
        }
    }

    /// The properties, in the order of their names; `None` for one without value.
    pub fn properties(&self) -> impl Iterator<Item = (&str, Option<&RowValue>)> {
        self.properties
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_ref()))
    }

    /// The value of the property `name` (ASCII case-insensitive); `None` without value or property, or for an embedded object.
    pub fn get(&self, name: &str) -> Option<&CimValue> {
        match self.value(name)? {
            RowValue::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The embedded object of the property `name`.
    pub fn object(&self, name: &str) -> Option<&Self> {
        match self.value(name)? {
            RowValue::Object(row) => Some(row),
            _ => None,
        }
    }

    /// The embedded objects of the property `name`; none without value.
    pub fn objects(&self, name: &str) -> &[Self] {
        match self.value(name) {
            Some(RowValue::Objects(rows)) => rows,
            _ => &[],
        }
    }

    /// The text of the property `name`, empty for none.
    #[doc(hidden)]
    pub fn text(&self, name: &str) -> &str {
        self.get(name).and_then(CimValue::as_str).unwrap_or_default()
    }

    /// The number of the property `name`, 0 for none.
    #[doc(hidden)]
    pub fn number<T: TryFrom<u64> + Default>(&self, name: &str) -> T {
        let number = self.get(name).and_then(CimValue::as_u64);
        number.and_then(|n| T::try_from(n).ok()).unwrap_or_default()
    }

    /// Whether the property `name` is true.
    pub(crate) fn flag(&self, name: &str) -> bool {
        matches!(self.get(name), Some(CimValue::Boolean(true)))
    }

    /// The date-time of the property `name`.
    pub(crate) fn date(&self, name: &str) -> Option<ironwmi_wmio::Timestamp> {
        self.get(name).and_then(CimValue::as_date_time)?.timestamp()
    }

    /// The texts of the array of the property `name`.
    pub(crate) fn texts(&self, name: &str) -> Vec<String> {
        match self.get(name) {
            Some(CimValue::Array(items)) => items.iter().filter_map(CimValue::as_str).map(str::to_owned).collect(),
            Some(CimValue::String(text)) => vec![text.clone()],
            _ => Vec::new(),
        }
    }

    /// The `ReturnValue` of the output of a method.
    #[doc(hidden)]
    pub fn return_value(&self) -> Option<i64> {
        self.get("ReturnValue").and_then(CimValue::as_i64)
    }

    /// Fails when the `ReturnValue` of the output of `method` is not 0.
    #[doc(hidden)]
    pub fn check(&self, method: &str) -> Result<(), RowError> {
        match self.return_value() {
            Some(0) => Ok(()),
            // Some methods return an HRESULT as a signed number.
            Some(code) => Err(RowError::Method {
                method: method.to_owned(),
                code: code as u32,
            }),
            None => Err(protocol("a method without ReturnValue")),
        }
    }

    fn value(&self, name: &str) -> Option<&RowValue> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value.as_ref())
    }

    #[doc(hidden)]
    pub fn new(home: Home<'_>, class_name: String, mut properties: Vec<(String, Option<RowValue>)>) -> Self {
        properties.sort_by_cached_key(|(name, _)| name.to_ascii_lowercase());
        Self {
            server_name: home.server_name.to_owned(),
            namespace: home.namespace.to_owned(),
            path: None,
            class_name,
            properties,
        }
    }

    #[must_use]
    #[doc(hidden)]
    pub fn with_path(self, path: Option<String>) -> Self {
        Self { path, ..self }
    }

    /// Recursion bounded by the nesting that the decoder accepts.
    #[doc(hidden)]
    pub fn from_dcom(instance: &InstanceType, home: Home<'_>) -> Self {
        let properties = instance
            .properties()
            .map(|(name, value)| (name.to_owned(), value.and_then(|v| from_cim(v, home))))
            .collect();
        Self::new(home, instance.class_name().to_owned(), properties)
    }

    /// [`Row::from_dcom`] for an object of the namespace: with its path, or `path` when it does not have what makes it.
    #[doc(hidden)]
    pub fn located(instance: &InstanceType, home: Home<'_>, path: Option<&str>) -> Self {
        let own = instance.relative_path();
        let path = own.as_deref().or(path);
        let path = path.and_then(|path| object_path(path, home.namespace, |key| type_of(instance, key)));
        Self::from_dcom(instance, home).with_path(path)
    }
}

/// Where the objects of a client are.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct Home<'a> {
    pub server_name: &'a str,
    pub namespace: &'a str,
}

#[doc(hidden)]
pub fn type_of(instance: &InstanceType, property: &str) -> Option<CimType> {
    instance.class.property(property).map(|p| p.cim_type)
}

/// The path of an instance as [`Row::path`] has it, in `namespace` when it names none, or `None` when it is not valid.
/// `type_of` gives the types of the keys.
#[doc(hidden)]
pub fn object_path(path: &str, namespace: &str, type_of: impl Fn(&str) -> Option<CimType>) -> Option<String> {
    Some(write_path(PathParts::parse(path)?, namespace, type_of))
}

#[doc(hidden)]
pub fn write_path(mut parts: PathParts, namespace: &str, type_of: impl Fn(&str) -> Option<CimType>) -> String {
    let own = match &parts.namespace {
        Some(own) if !own.eq_ignore_ascii_case(namespace) => own,
        _ => namespace,
    };
    for (name, value) in &mut parts.keys {
        if type_of(name).is_some_and(|ty| ty.base == CimBaseType::Reference) {
            *value = relative_path(value, own);
        }
    }
    parts.keys.sort_by_cached_key(|(name, _)| name.to_ascii_lowercase());
    format!(
        "{}:{}",
        own.replace('/', "\\"),
        instance_path(&parts.class, &parts.keys)
    )
}

/// The path of an instance without its namespace, with all the keys in quotes.
#[doc(hidden)]
pub fn instance_path(class: &str, keys: &[(String, String)]) -> String {
    let mut result = class.to_owned();
    if keys.is_empty() {
        result.push_str("=@");
    }
    for (i, (name, value)) in keys.iter().enumerate() {
        if !name.is_empty() {
            result.push(if i == 0 { '.' } else { ',' });
            result.push_str(name);
        }
        result.push_str("=\"");
        result.push_str(&value.replace('\\', "\\\\").replace('"', "\\\""));
        result.push('"');
    }
    result
}

/// `path` with `namespace` when it names none.
fn with_namespace(path: &str, namespace: &str) -> String {
    match PathParts::parse(path) {
        Some(parts) if parts.namespace.is_none() => format!("{}:{path}", namespace.replace('/', "\\")),
        _ => path.to_owned(),
    }
}

#[doc(hidden)]
pub fn from_cim(value: &CimValue, home: Home<'_>) -> Option<RowValue> {
    let namespace = home.namespace;
    match value {
        CimValue::Object(block) => block.as_instance().map(|i| RowValue::Object(Row::from_dcom(i, home))),
        CimValue::Array(items) if items.is_empty() => None,
        CimValue::Array(items) if items.iter().any(|item| matches!(item, CimValue::Object(_))) => {
            Some(RowValue::Objects(
                items
                    .iter()
                    .filter_map(|item| match item {
                        CimValue::Object(block) => block.as_instance().map(|i| Row::from_dcom(i, home)),
                        _ => None,
                    })
                    .collect(),
            ))
        }
        CimValue::Array(items) => Some(RowValue::Value(CimValue::Array(
            items.iter().map(|item| scalar(item, namespace)).collect(),
        ))),
        value => Some(RowValue::Value(scalar(value, namespace))),
    }
}

fn scalar(value: &CimValue, namespace: &str) -> CimValue {
    match value {
        CimValue::DateTime(text) => {
            let date = CimDateTime::parse(text).and_then(CimDateTime::to_dmtf);
            CimValue::DateTime(date.unwrap_or_else(|| text.clone()))
        }
        CimValue::Reference(path) => CimValue::Reference(relative_path(path, namespace)),
        value => value.clone(),
    }
}

/// An object path without the server, nor the namespace when it is `namespace`, and with its keys in quotes.
#[doc(hidden)]
pub fn relative_path(path: &str, namespace: &str) -> String {
    // Key values follow the first `=`; a namespace path ends at the last colon before them.
    let head = path.split('=').next().unwrap_or_default();
    let (home, relative) = match head.rfind(':').and_then(|colon| path.split_at_checked(colon)) {
        Some((home, relative)) => (home.replace('/', "\\"), relative.strip_prefix(':').unwrap_or(relative)),
        None => (String::new(), path),
    };
    let home = match home.strip_prefix("\\\\") {
        Some(server) => server.split_once('\\').map_or("", |(_, home)| home),
        None => &home,
    };
    let mut result = String::with_capacity(path.len() + 2);
    if !home.is_empty() && !home.eq_ignore_ascii_case(&namespace.replace('/', "\\")) {
        result.push_str(home);
        result.push(':');
    }
    let mut rest = relative.chars().peekable();
    let mut is_quoted = false;
    while let Some(c) = rest.next() {
        result.push(c);
        match c {
            '\\' if is_quoted => result.extend(rest.next()),
            '"' => is_quoted = !is_quoted,
            '=' if !is_quoted && rest.peek().is_some_and(|c| !matches!(c, '"' | '@')) => {
                result.push('"');
                while let Some(c) = rest.next_if(|c| *c != ',') {
                    result.push(c);
                }
                result.push('"');
            }
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        for (path, expected) in [
            ("", ""),
            ("A", "A"),
            ("A=@", "A=@"),
            (r#"\\HOST\root\cimv2:A.K="v""#, r#"A.K="v""#),
            (r#"//./ROOT/CIMV2:A.K="C:""#, r#"A.K="C:""#),
            (r"\\HOST\root\other:A.K=1", r#"root\other:A.K="1""#),
            (r"root\cimv2:A=5", r#"A="5""#),
            (r#"\\HOST:A.K="v""#, r#"A.K="v""#),
            (
                r#"A.I=1,J=TRUE,K="a=b,c\"=d\\",L=-2"#,
                r#"A.I="1",J="TRUE",K="a=b,c\"=d\\",L="-2""#,
            ),
            (r#"A.K="open\"#, r#"A.K="open\"#),
            ("A.K=", "A.K="),
        ] {
            assert_eq!(relative_path(path, r"root\cimv2"), expected);
        }
    }

    #[test]
    fn paths_of_objects() {
        let path = |path| {
            object_path(path, r"root\cimv2", |key| {
                Some(CimType::from(if key == "Ref" {
                    CimBaseType::Reference
                } else {
                    CimBaseType::String
                }))
            })
        };
        for (given, expected) in [
            ("A=@", r"root\cimv2:A=@"),
            (r#"\\HOST\ROOT\CIMV2:A.L=2,K="v""#, r#"root\cimv2:A.K="v",L="2""#),
            (r#"root/other:A="v""#, r#"root\other:A="v""#),
            // Only the type tells a reference from another text.
            (r#"A.K="C:\\a.b=c""#, r#"root\cimv2:A.K="C:\\a.b=c""#),
            (
                r#"A.Ref="\\\\HOST\\root\\cimv2:B.K=1""#,
                r#"root\cimv2:A.Ref="B.K=\"1\"""#,
            ),
            (
                r#"A.Ref="\\\\HOST\\root\\other:B.K=1""#,
                r#"root\cimv2:A.Ref="root\\other:B.K=\"1\"""#,
            ),
        ] {
            assert_eq!(path(given).as_deref(), Some(expected), "{given}");
        }
        assert_eq!(path("A.K"), None);
        assert_eq!(with_namespace("A=@", "root/cimv2"), r"root\cimv2:A=@");
        assert_eq!(with_namespace(r"root\b:A=@", "root/cimv2"), r"root\b:A=@");
    }

    #[test]
    fn values_have_one_form() {
        let home = Home {
            server_name: "server",
            namespace: "root/cimv2",
        };
        let value = |v| from_cim(&v, home);
        let date = |s: &str| CimValue::DateTime(s.into());
        assert_eq!(
            value(date("20060621000000.000000-000")),
            value(date("20060621000000.000000+000"))
        );
        assert_eq!(value(date("P1DT2H")), value(date("00000001020000.000000:000")));
        assert_eq!(value(date("2026****")), Some(RowValue::Value(date("2026****"))));
        assert_eq!(value(CimValue::Array(Vec::new())), None);
    }
}
