//! The objects of a query, the same over DCOM and WinRM.

use ironwmi_wmio::{CimDateTime, CimValue, InstanceType};

/// An object that a query gives: its class and the properties selected.
///
/// It is the same over DCOM and WinRM, which write some values their own way. Dates and intervals have the DMTF form;
/// [`CimValue::as_date_time`] reads it. A reference has no server, nor a namespace when it is that of the query, and its keys
/// are in quotes. An empty array is `None`, since WinRM leaves it out as it does an array without value.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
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
    /// The class of the object. Over WinRM, that of the query when it selects some properties: nothing says then whether the
    /// object is of a derived class.
    pub fn class_name(&self) -> &str {
        &self.class_name
    }

    /// The properties selected, in the order of their names; `None` for one without value.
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

    fn value(&self, name: &str) -> Option<&RowValue> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value.as_ref())
    }

    pub(crate) fn new(class_name: String, mut properties: Vec<(String, Option<RowValue>)>) -> Self {
        properties.sort_by_cached_key(|(name, _)| name.to_ascii_lowercase());
        Self { class_name, properties }
    }

    /// Recursion bounded by the nesting that the decoder accepts.
    pub(crate) fn from_dcom(instance: &InstanceType, namespace: &str) -> Self {
        let properties = instance
            .properties()
            .map(|(name, value)| (name.to_owned(), value.and_then(|v| from_cim(v, namespace))))
            .collect();
        Self::new(instance.class_name().to_owned(), properties)
    }
}

pub(crate) fn from_cim(value: &CimValue, namespace: &str) -> Option<RowValue> {
    match value {
        CimValue::Object(block) => block
            .as_instance()
            .map(|i| RowValue::Object(Row::from_dcom(i, namespace))),
        CimValue::Array(items) if items.is_empty() => None,
        CimValue::Array(items) if items.iter().any(|item| matches!(item, CimValue::Object(_))) => {
            Some(RowValue::Objects(
                items
                    .iter()
                    .filter_map(|item| match item {
                        CimValue::Object(block) => block.as_instance().map(|i| Row::from_dcom(i, namespace)),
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
pub(crate) fn relative_path(path: &str, namespace: &str) -> String {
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

/// The object path of an endpoint reference, with its namespace.
#[cfg(feature = "winrm")]
pub(crate) fn path_of(reference: &ironwmi_wsman::Reference) -> String {
    let path = reference.to_path();
    let uri = reference
        .resource_uri
        .strip_prefix(ironwmi_wsman::request::WMI_RESOURCE_PREFIX);
    match uri.and_then(|uri| uri.rsplit_once('/')) {
        Some((namespace, _)) => format!("{}:{path}", namespace.replace('/', "\\")),
        None => path,
    }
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
    fn values_have_one_form() {
        let value = |v| from_cim(&v, "root/cimv2");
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
