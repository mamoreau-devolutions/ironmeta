//! CIM instances as WS-Management XML ([MS-WSMV] 2.2.4.13, DSP0230), and their mapping to
//! [`ironwmi_wmio::CimValue`].

use core::fmt::Write as _;
use std::collections::HashMap;

use ironwmi_wmio::{CimBaseType, CimDateTime, CimType, CimValue, PathParts};

use crate::xml::{Element, escape};

/// The namespace of `cim:Datetime` and `cim:Interval`.
pub const CIM_COMMON: &str = "http://schemas.dmtf.org/wbem/wscim/1/common";

/// A property value as WS-Management carries it: text, with no type unless the schema is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    /// The text of a scalar of any type but date-time and reference.
    Text(String),
    /// An `xs:dateTime` (`cim:Datetime`), such as `2026-12-20T08:45:29.557429-05:00`.
    DateTime(String),
    /// An `xs:duration` (`cim:Interval`), such as `P1DT2H`.
    Interval(String),
    /// An embedded instance.
    Instance(Instance),
    /// An endpoint reference to an instance.
    Reference(Reference),
    /// The elements of an array (repeated property elements).
    Array(Vec<Value>),
}

/// A CIM instance: its class name, when the element tells it, and its properties in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Instance {
    /// The class name; `None` for a `w:XmlFragment` (a WQL query that selects properties).
    pub class_name: Option<String>,
    pub properties: Vec<(String, Value)>,
    /// The resource URI of the class, which names the XML namespace of an embedded instance sent to the
    /// server; `None` in parsed responses.
    pub resource_uri: Option<String>,
    /// The endpoint reference of the instance, when the server gives it (an enumeration in
    /// `EnumerateObjectAndEPR` mode): its object path.
    pub reference: Option<Reference>,
}

/// An endpoint reference (`a:EndpointReference` content): the address, the resource URI and the selectors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reference {
    pub address: String,
    pub resource_uri: String,
    pub selectors: Vec<(String, String)>,
}

impl Reference {
    /// Reads an endpoint reference: the element that holds `a:Address` and `a:ReferenceParameters`.
    pub fn from_element(element: &Element) -> Option<Self> {
        let parameters = element.child("ReferenceParameters")?;
        let resource_uri = parameters.child("ResourceURI")?.text.trim().to_owned();
        Some(Self {
            address: element
                .child("Address")
                .map(|a| a.text.trim().to_owned())
                .unwrap_or_default(),
            selectors: parameters
                .child("SelectorSet")
                .map(|set| {
                    set.children_named("Selector")
                        .map(|s| {
                            // A reference-valued key holds an endpoint reference (DSP0226 5.1.2.2): kept as
                            // the object path of the instance it refers to, with its namespace if it is another.
                            let value = s
                                .child("EndpointReference")
                                .and_then(Self::from_element)
                                .map_or_else(|| s.text.clone(), |r| r.to_path_from(&resource_uri));
                            (s.attribute("Name").unwrap_or_default().to_owned(), value)
                        })
                        .collect()
                })
                .unwrap_or_default(),
            resource_uri,
        })
    }

    /// The namespace of a WMI resource URI, such as `root\\cimv2`; `None` for another URI.
    pub fn namespace(&self) -> Option<String> {
        namespace_of(&self.resource_uri).map(|namespace| namespace.replace('/', "\\"))
    }

    /// The path, with the namespace when it is not that of `resource_uri`.
    fn to_path_from(&self, resource_uri: &str) -> String {
        let path = self.to_path();
        match (self.namespace(), namespace_of(resource_uri)) {
            (Some(own), Some(other)) if !own.eq_ignore_ascii_case(&other.replace('/', "\\")) => format!("{own}:{path}"),
            _ => path,
        }
    }

    /// The class name: the last segment of the resource URI.
    pub fn class_name(&self) -> &str {
        self.resource_uri.rsplit('/').next().unwrap_or_default()
    }
}

/// The namespace of a WMI resource URI, with slashes.
fn namespace_of(resource_uri: &str) -> Option<&str> {
    let class = resource_uri.strip_prefix(crate::request::WMI_RESOURCE_PREFIX)?;
    class.rsplit_once('/').map(|(namespace, _)| namespace)
}

impl Instance {
    /// The instance of `element`, the child of `s:Body` or of `w:Items`.
    pub fn from_element(element: &Element) -> Self {
        let class_name = match element.name.as_str() {
            "XmlFragment" => None,
            name => Some(name.to_owned()),
        };
        let mut properties: Vec<(String, Value)> = Vec::new();
        let mut positions = HashMap::new();
        for child in &element.children {
            let value = Value::from_element(child);
            let position = *positions.entry(child.name.as_str()).or_insert(properties.len());
            match properties.get_mut(position) {
                Some((_, Value::Array(items))) => items.push(value),
                Some((_, existing)) => {
                    let first = core::mem::replace(existing, Value::Null);
                    *existing = Value::Array(vec![first, value]);
                }
                None => properties.push((child.name.clone(), value)),
            }
        }
        Self {
            class_name,
            properties,
            resource_uri: None,
            reference: None,
        }
    }

    /// An empty instance of `class`, whose resource URI is `resource_uri` (see
    /// [`crate::wmi_resource_uri`]), to fill with [`Instance::with`] and send as an embedded instance.
    pub fn new(class: impl Into<String>, resource_uri: impl Into<String>) -> Self {
        Self {
            class_name: Some(class.into()),
            properties: Vec::new(),
            resource_uri: Some(resource_uri.into()),
            reference: None,
        }
    }

    /// Adds the property `name`.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: Value) -> Self {
        self.properties.push((name.into(), value));
        self
    }

    /// The value of the property `name` (ASCII case-insensitive); `None` if absent.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The text of the scalar property `name`.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            Value::Text(s) | Value::DateTime(s) | Value::Interval(s) => Some(s),
            _ => None,
        }
    }
}

impl Value {
    /// The date or interval; `None` for another value, or one that is not valid.
    pub fn as_date_time(&self) -> Option<CimDateTime> {
        match self {
            Self::DateTime(s) => CimDateTime::parse(&datetime_to_dmtf(s)?),
            Self::Interval(s) => CimDateTime::parse(s),
            _ => None,
        }
    }

    fn from_element(element: &Element) -> Self {
        if element.is_nil() {
            return Self::Null;
        }
        // The type of an embedded instance is `<class>_Type`. Its properties can have any name, those of the elements
        // of dates and references too (`Interval` of `MSFT_TaskRepetitionPattern`).
        let is_text = element.children.is_empty() && !element.text.trim().is_empty();
        if !is_text && element.attribute("type").is_some_and(|t| t.ends_with("_Type")) {
            return Self::embedded(element);
        }
        if let Some(datetime) = element.child("Datetime") {
            return Self::DateTime(datetime.text.trim().to_owned());
        }
        if let Some(interval) = element.child("Interval") {
            return Self::Interval(interval.text.trim().to_owned());
        }
        if let Some(reference) = Reference::from_element(element) {
            return Self::Reference(reference);
        }
        if element.children.is_empty() {
            return Self::Text(element.text.clone());
        }
        Self::embedded(element)
    }

    fn embedded(element: &Element) -> Self {
        let mut instance = Instance::from_element(element);
        instance.class_name = element
            .attribute("type")
            .map(|t| t.rsplit(':').next().unwrap_or(t).trim_end_matches("_Type").to_owned());
        Self::Instance(instance)
    }

    /// The value as a [`CimValue`] of type `ty`: text parsed by type, date-times converted to the DMTF
    /// form (`yyyymmddHHMMSS.mmmmmmsUUU`). `None` for a NULL, or for text that does not parse as `ty`; an element of an
    /// array that is NULL is [`CimValue::Null`].
    /// Embedded instances have no `CimValue` form without their class, and give `None`.
    pub fn to_cim(&self, ty: CimType) -> Option<CimValue> {
        if ty.array {
            let scalar = CimType { array: false, ..ty };
            return Some(CimValue::Array(match self {
                Self::Null => return None,
                Self::Array(items) => items
                    .iter()
                    .map(|v| v.element(|v| v.to_cim(scalar)))
                    .collect::<Option<_>>()?,
                single => vec![single.to_cim(scalar)?],
            }));
        }
        let text = match self {
            Self::Null | Self::Instance(_) | Self::Array(_) => return None,
            Self::DateTime(s) => return Some(CimValue::DateTime(datetime_to_dmtf(s)?)),
            Self::Interval(s) => return Some(CimValue::DateTime(s.clone())),
            Self::Reference(r) => return Some(CimValue::Reference(r.to_path())),
            Self::Text(s) => s.as_str(),
        };
        let t = text.trim();
        Some(match ty.base {
            CimBaseType::Sint8 => CimValue::Sint8(t.parse().ok()?),
            CimBaseType::Uint8 => CimValue::Uint8(t.parse().ok()?),
            CimBaseType::Sint16 => CimValue::Sint16(t.parse().ok()?),
            CimBaseType::Uint16 => CimValue::Uint16(t.parse().ok()?),
            CimBaseType::Sint32 => CimValue::Sint32(t.parse().ok()?),
            CimBaseType::Uint32 => CimValue::Uint32(t.parse().ok()?),
            CimBaseType::Sint64 => CimValue::Sint64(t.parse().ok()?),
            CimBaseType::Uint64 => CimValue::Uint64(t.parse().ok()?),
            CimBaseType::Real32 => CimValue::Real32(t.parse().ok()?),
            CimBaseType::Real64 => CimValue::Real64(t.parse().ok()?),
            CimBaseType::Boolean => CimValue::Boolean(match t {
                "true" | "1" | "TRUE" | "True" => true,
                "false" | "0" | "FALSE" | "False" => false,
                _ => return None,
            }),
            CimBaseType::Char16 => CimValue::Char16(u16::try_from(u32::from(t.chars().next()?)).ok()?),
            CimBaseType::DateTime => CimValue::DateTime(datetime_to_dmtf(t).unwrap_or_else(|| t.to_owned())),
            CimBaseType::Reference => CimValue::Reference(text.to_owned()),
            CimBaseType::String => CimValue::String(text.to_owned()),
            CimBaseType::Object => return None,
        })
    }

    /// An element of an array: NULL has a value of its own there.
    fn element(&self, convert: impl FnOnce(&Self) -> Option<CimValue>) -> Option<CimValue> {
        match self {
            Self::Null => Some(CimValue::Null),
            value => convert(value),
        }
    }

    /// The value as a [`CimValue`] without a schema: text as strings, date-times in the DMTF form.
    pub fn to_cim_untyped(&self) -> Option<CimValue> {
        match self {
            Self::Array(items) => Some(CimValue::Array(
                items
                    .iter()
                    .map(|v| v.element(Self::to_cim_untyped))
                    .collect::<Option<_>>()?,
            )),
            Self::DateTime(_) => self.to_cim(CimBaseType::DateTime.into()),
            other => other.to_cim(CimBaseType::String.into()),
        }
    }

    /// The WS-Management form of a [`CimValue`] (for input parameters and `Put` / `Create`). Embedded objects
    /// give `None`: use [`Value::from_cim_in`].
    pub fn from_cim(value: &CimValue) -> Option<Self> {
        Self::convert(value, None)
    }

    /// As [`Value::from_cim`], with embedded instances converted too, their classes taken in the WMI
    /// namespace `namespace` (`root\\cimv2`), and the path of an instance as a [`Value::Reference`], in that namespace
    /// when it names none. Embedded classes give `None`.
    pub fn from_cim_in(value: &CimValue, namespace: &str) -> Option<Self> {
        Self::convert(value, Some(namespace))
    }

    fn convert(value: &CimValue, namespace: Option<&str>) -> Option<Self> {
        Some(match value {
            CimValue::Null => Self::Null,
            CimValue::Array(items) => Self::Array(
                items
                    .iter()
                    .map(|item| Self::convert(item, namespace))
                    .collect::<Option<_>>()?,
            ),
            CimValue::Object(object) => {
                let instance = object.as_instance()?;
                let class = instance.class_name();
                let mut embedded = Instance::new(class, crate::wmi_resource_uri(namespace?, class));
                for (name, value) in instance.properties() {
                    if let Some(value) = value {
                        embedded
                            .properties
                            .push((name.to_owned(), Self::convert(value, namespace)?));
                    }
                }
                Self::Instance(embedded)
            }
            CimValue::DateTime(s) => dmtf_to_datetime(s).map_or_else(|| Self::Text(s.clone()), Self::DateTime),
            CimValue::Boolean(b) => Self::Text(if *b { "true" } else { "false" }.to_owned()),
            CimValue::Char16(c) => Self::Text(char::from_u32(u32::from(*c))?.to_string()),
            CimValue::Real32(v) => Self::Text(v.to_string()),
            CimValue::Real64(v) => Self::Text(v.to_string()),
            CimValue::Reference(path) => namespace
                .and_then(|namespace| Reference::from_path(path, namespace))
                .map_or_else(|| Self::Text(path.clone()), Self::Reference),
            CimValue::String(s) => Self::Text(s.clone()),
            integer => Self::Text(
                integer
                    .as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| integer.as_u64().map(|n| n.to_string()))?,
            ),
        })
    }
}

impl Reference {
    /// The WS-Addressing anonymous address, used when a reference names no endpoint.
    pub const ANONYMOUS: &'static str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

    /// A reference to the instance of `class` in the WMI `namespace` with the key values `selectors`.
    pub fn new(namespace: &str, class: &str, selectors: &[(&str, &str)]) -> Self {
        Self {
            address: Self::ANONYMOUS.to_owned(),
            resource_uri: crate::wmi_resource_uri(namespace, class),
            selectors: selectors
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    /// A reference to the instance at `resource_uri` (see [`standard_resource_uri`](crate::request::standard_resource_uri))
    /// with the key values `selectors`, on the server that receives it.
    pub fn at(resource_uri: impl Into<String>, selectors: &[(&str, &str)]) -> Self {
        Self {
            address: Self::ANONYMOUS.to_owned(),
            resource_uri: resource_uri.into(),
            selectors: selectors
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    /// The reference to the instance at `path`, of `namespace` when the path names none. `None` for the path of a class, and
    /// for one that leaves out the name of the key.
    pub fn from_path(path: &str, namespace: &str) -> Option<Self> {
        let parts = PathParts::parse(path)?;
        let is_instance = !parts.keys.is_empty() || path.trim_end().ends_with("=@");
        if !is_instance || parts.keys.iter().any(|(name, _)| name.is_empty()) {
            return None;
        }
        Some(Self {
            address: Self::ANONYMOUS.to_owned(),
            resource_uri: crate::wmi_resource_uri(parts.namespace.as_deref().unwrap_or(namespace), &parts.class),
            selectors: parts.keys,
        })
    }

    /// The content of an `a:EndpointReference` for the reference: `a:Address` and `a:ReferenceParameters`.
    pub fn epr_xml(&self) -> String {
        let address = if self.address.is_empty() {
            Self::ANONYMOUS
        } else {
            &self.address
        };
        let mut x = format!(
            "<a:Address>{}</a:Address><a:ReferenceParameters><w:ResourceURI>{}</w:ResourceURI><w:SelectorSet>",
            escape(address),
            escape(&self.resource_uri)
        );
        for (key, value) in &self.selectors {
            let _ = write!(
                x,
                r#"<w:Selector Name="{}">{}</w:Selector>"#,
                escape(key),
                escape(value)
            );
        }
        x.push_str("</w:SelectorSet></a:ReferenceParameters>");
        x
    }

    /// A WMI object path for the reference: `Class.Key="value",...`, or `Class=@` for a singleton (no
    /// selectors).
    pub fn to_path(&self) -> String {
        let mut path = self.class_name().to_owned();
        if self.selectors.is_empty() {
            path.push_str("=@");
            return path;
        }
        for (i, (name, value)) in self.selectors.iter().enumerate() {
            path.push(if i == 0 { '.' } else { ',' });
            let _ = write!(path, "{name}=\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""));
        }
        path
    }
}

fn write_value(x: &mut String, prefix: &str, depth: usize, name: &str, value: &Value) {
    match value {
        Value::Null => {
            let _ = write!(x, r#"<{prefix}:{name} xsi:nil="true"/>"#);
        }
        Value::Text(text) => {
            let _ = write!(x, "<{prefix}:{name}>{}</{prefix}:{name}>", escape(text));
        }
        Value::DateTime(text) => {
            let _ = write!(
                x,
                r#"<{prefix}:{name}><cim:Datetime xmlns:cim="{CIM_COMMON}">{}</cim:Datetime></{prefix}:{name}>"#,
                escape(text)
            );
        }
        Value::Interval(text) => {
            let _ = write!(
                x,
                r#"<{prefix}:{name}><cim:Interval xmlns:cim="{CIM_COMMON}">{}</cim:Interval></{prefix}:{name}>"#,
                escape(text)
            );
        }
        Value::Array(items) => {
            for item in items {
                write_value(x, prefix, depth, name, item);
            }
        }
        Value::Reference(reference) => {
            let _ = write!(x, "<{prefix}:{name}>{}</{prefix}:{name}>", reference.epr_xml());
        }
        Value::Instance(instance) => {
            let class = escape(instance.class_name.as_deref().unwrap_or(name));
            // DSP0230: the properties of an embedded instance are in the namespace of its class.
            let inner = match &instance.resource_uri {
                Some(uri) => {
                    let inner = format!("e{depth}");
                    let _ = write!(
                        x,
                        r#"<{prefix}:{name} xmlns:{inner}="{}" xsi:type="{inner}:{class}_Type">"#,
                        escape(uri)
                    );
                    inner
                }
                None => {
                    let _ = write!(x, r#"<{prefix}:{name} xsi:type="{class}_Type">"#);
                    prefix.to_owned()
                }
            };
            for (property, value) in &instance.properties {
                write_value(x, &inner, depth + 1, property, value);
            }
            let _ = write!(x, "</{prefix}:{name}>");
        }
    }
}

/// An element `element` in the namespace `resource_uri` holding `properties`: the body of a `Put`, a
/// `Create` (with the class name as element) or a method call (`Method_INPUT`).
pub fn properties_xml(element: &str, resource_uri: &str, properties: &[(&str, Value)]) -> String {
    let mut x = format!(r#"<p:{element} xmlns:p="{}">"#, escape(resource_uri));
    for (name, value) in properties {
        write_value(&mut x, "p", 0, name, value);
    }
    let _ = write!(x, "</p:{element}>");
    x
}

/// The body of a `Put` or `Create` of an instance of `class`.
pub fn instance_xml(class: &str, resource_uri: &str, properties: &[(&str, Value)]) -> String {
    properties_xml(class, resource_uri, properties)
}

fn digits(s: &str) -> Option<&str> {
    s.bytes().all(|b| b.is_ascii_digit()).then_some(s)
}

/// `2026-12-20T08:45:29.557429-05:00` → `20261220084529.557429-300`.
pub fn datetime_to_dmtf(s: &str) -> Option<String> {
    let (date, time) = s.split_once('T')?;
    let mut date_parts = date.split('-');
    let (y, mo, d) = (date_parts.next()?, date_parts.next()?, date_parts.next()?);
    let (clock, offset_minutes) = if let Some(clock) = time.strip_suffix('Z') {
        (clock, 0)
    } else {
        let at = time.rfind(['+', '-']).filter(|&i| i >= 8)?;
        let (clock, zone) = time.split_at(at);
        let (h, m) = zone.get(1..)?.split_once(':')?;
        let minutes = digits(h)?
            .parse::<i32>()
            .ok()?
            .checked_mul(60)?
            .checked_add(digits(m)?.parse::<i32>().ok()?)?;
        // The DMTF UTC offset is three digits of minutes.
        if minutes > 999 {
            return None;
        }
        (clock, if zone.starts_with('-') { -minutes } else { minutes })
    };
    let (hms, fraction) = clock.split_once('.').unwrap_or((clock, ""));
    let mut hms_parts = hms.split(':');
    let (h, mi, sec) = (hms_parts.next()?, hms_parts.next()?, hms_parts.next()?);
    let mut micro = digits(fraction)?.to_owned();
    micro.truncate(6);
    while micro.len() < 6 {
        micro.push('0');
    }
    for (part, len) in [(y, 4), (mo, 2), (d, 2), (h, 2), (mi, 2), (sec, 2)] {
        if digits(part)?.len() != len {
            return None;
        }
    }
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    Some(format!(
        "{y}{mo}{d}{h}{mi}{sec}.{micro}{sign}{:03}",
        offset_minutes.unsigned_abs()
    ))
}

/// `20261220084529.557429-300` → `2026-12-20T08:45:29.557429-05:00`; `None` for an interval or wildcards.
pub fn dmtf_to_datetime(s: &str) -> Option<String> {
    if s.len() != 25 || s.as_bytes().get(14) != Some(&b'.') {
        return None;
    }
    let field = |range: core::ops::Range<usize>| s.get(range).and_then(digits);
    let (y, mo, d, h, mi, sec, micro) = (
        field(0..4)?,
        field(4..6)?,
        field(6..8)?,
        field(8..10)?,
        field(10..12)?,
        field(12..14)?,
        field(15..21)?,
    );
    let sign = match s.as_bytes()[21] {
        b'+' => '+',
        b'-' => '-',
        _ => return None,
    };
    let minutes: u32 = field(22..25)?.parse().ok()?;
    Some(format!(
        "{y}-{mo}-{d}T{h}:{mi}:{sec}.{micro}{sign}{:02}:{:02}",
        minutes / 60,
        minutes % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    #[test]
    fn an_out_of_range_utc_offset_is_refused() {
        assert_eq!(datetime_to_dmtf("2026-01-01T00:00:00+99999999:00"), None);
        assert_eq!(datetime_to_dmtf("2026-01-01T00:00:00+17:00"), None);
        assert_eq!(
            datetime_to_dmtf("2026-01-01T00:00:00-05:00").as_deref(),
            Some("20260101000000.000000-300")
        );
    }

    #[test]
    fn datetimes() {
        assert_eq!(
            datetime_to_dmtf("2026-12-20T08:45:29.557429-05:00").unwrap(),
            "20261220084529.557429-300"
        );
        assert_eq!(
            datetime_to_dmtf("2026-12-20T08:45:29Z").unwrap(),
            "20261220084529.000000+000"
        );
        assert_eq!(
            datetime_to_dmtf("2026-12-20T08:45:29.5+05:30").unwrap(),
            "20261220084529.500000+330"
        );
        assert_eq!(
            dmtf_to_datetime("20261220084529.557429-300").unwrap(),
            "2026-12-20T08:45:29.557429-05:00"
        );
        assert_eq!(dmtf_to_datetime("00000001000000.000000:000"), None);
    }

    #[test]
    fn native_dates() {
        let same = [
            Value::DateTime("2026-12-20T08:45:29.557429-05:00".into()).as_date_time(),
            CimValue::DateTime("20261220084529.557429-300".into()).as_date_time(),
        ];
        assert!(same[0].is_some());
        assert_eq!(same[0], same[1]);
        assert_eq!(
            Value::Interval("P1DT2H".into()).as_date_time(),
            CimValue::DateTime("00000001020000.000000:000".into()).as_date_time(),
        );
        assert_eq!(Value::DateTime("yesterday".into()).as_date_time(), None);
        assert_eq!(Value::Text("P1D".into()).as_date_time(), None);
    }

    #[test]
    fn instance_values() {
        let element = parse(
            r#"<p:Win32_Thing xmlns:p="u" xmlns:cim="c" xmlns:xsi="x" xsi:type="p:Win32_Thing_Type">
            <p:Name>a &amp; b</p:Name><p:Count>42</p:Count><p:Tags>x</p:Tags><p:Tags>y</p:Tags>
            <p:Empty xsi:nil="true"/><p:When><cim:Datetime>2026-12-20T08:45:29.557429-05:00</cim:Datetime></p:When>
            <p:Ref><a:Address>http://x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/Win32_Service</w:ResourceURI>
            <w:SelectorSet><w:Selector Name="Name">Winmgmt</w:Selector></w:SelectorSet></a:ReferenceParameters></p:Ref>
            <p:Inner xsi:type="p:Inner_Type"><p:V>1</p:V></p:Inner></p:Win32_Thing>"#,
        )
        .unwrap();
        let instance = Instance::from_element(&element);
        assert_eq!(instance.class_name.as_deref(), Some("Win32_Thing"));
        assert_eq!(instance.text("name"), Some("a & b"));
        assert_eq!(
            instance.get("Count").unwrap().to_cim(CimBaseType::Uint32.into()),
            Some(CimValue::Uint32(42))
        );
        assert_eq!(
            instance.get("Tags").unwrap().to_cim_untyped(),
            Some(CimValue::Array(vec![
                CimValue::String("x".into()),
                CimValue::String("y".into())
            ]))
        );
        assert_eq!(instance.get("Empty"), Some(&Value::Null));
        assert_eq!(
            instance.get("When").unwrap().to_cim_untyped(),
            Some(CimValue::DateTime("20261220084529.557429-300".into()))
        );
        let Some(Value::Reference(reference)) = instance.get("Ref") else {
            panic!()
        };
        assert_eq!(reference.to_path(), "Win32_Service.Name=\"Winmgmt\"");
        let Some(Value::Instance(inner)) = instance.get("Inner") else {
            panic!()
        };
        assert_eq!(inner.class_name.as_deref(), Some("Inner"));
        assert_eq!(inner.text("V"), Some("1"));
    }

    #[test]
    fn properties_roundtrip() {
        let x = properties_xml(
            "Create_INPUT",
            "http://r/Win32_Process",
            &[
                ("CommandLine", Value::from_cim(&CimValue::String("a<b".into())).unwrap()),
                ("Flags", Value::from_cim(&CimValue::Uint32(3)).unwrap()),
                ("Nothing", Value::Null),
            ],
        );
        let wrapped = format!(r#"<r xmlns:xsi="x">{x}</r>"#);
        let instance = Instance::from_element(&parse(&wrapped).unwrap().children[0]);
        assert_eq!(instance.text("CommandLine"), Some("a<b"));
        assert_eq!(instance.text("Flags"), Some("3"));
        assert_eq!(instance.get("Nothing"), Some(&Value::Null));
    }

    #[test]
    fn the_class_of_an_embedded_instance_is_escaped() {
        for uri in ["", "http://r/X"] {
            let mut instance = Instance::new(r#"X"><p:Injected/><p:Y a=""#, uri);
            if uri.is_empty() {
                instance.resource_uri = None;
            }
            let xml = properties_xml("M_INPUT", "http://r/M", &[("In", Value::Instance(instance))]);
            let element = parse(&xml).expect("well-formed");
            assert_eq!(element.children.len(), 1, "{xml}");
            assert!(element.children[0].children.is_empty(), "{xml}");
        }
    }

    #[test]
    fn embedded_instance_in_its_namespace() {
        let startup = Instance::new("Win32_ProcessStartup", "http://r/Win32_ProcessStartup")
            .with("PriorityClass", Value::Text("16384".into()));
        let x = properties_xml(
            "Create_INPUT",
            "http://r/Win32_Process",
            &[("ProcessStartupInformation", Value::Instance(startup))],
        );
        assert!(x.contains(
            r#"<p:ProcessStartupInformation xmlns:e0="http://r/Win32_ProcessStartup" xsi:type="e0:Win32_ProcessStartup_Type"><e0:PriorityClass>16384</e0:PriorityClass></p:ProcessStartupInformation>"#
        ), "{x}");
    }
}
