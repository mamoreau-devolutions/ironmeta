//! An instance as CIM-XML text.

use core::fmt::Write as _;

use ironwmi_core::{EncodeError, EncodeResult};

use crate::cim::{CimBaseType, CimType, CimValue};
use crate::object::{Encoding, InstanceType, MAX_DEPTH};

const CTX: &str = "CimXml";

/// An `INSTANCE` element of `class`, as [`InstanceType::to_cim_xml`], with the name, the type and the value of each property.
/// WMI gives the others the values that the class has for them.
///
/// # Errors
///
/// As [`InstanceType::to_cim_xml`].
pub fn instance_cim_xml<'a>(
    class: &str,
    properties: impl IntoIterator<Item = (&'a str, CimType, Option<&'a CimValue>)>,
) -> EncodeResult<String> {
    let mut text = String::new();
    write_instance(&mut text, class, properties, 0)?;
    Ok(text)
}

impl InstanceType {
    /// The instance as an `INSTANCE` element of the DMTF's CIM DTD 2.0, which some providers take as a parameter:
    /// the settings of a virtual machine, for instance. It is as the text of `ManagementBaseObject.GetText`, without
    /// what the DTD makes optional: qualifiers, class origins and the system properties (`__PATH` and others).
    ///
    /// # Errors
    ///
    /// A value has no text in XML: a control character, half of a surrogate pair, a number that is infinite or not one, a
    /// reference that is no path, or an embedded class.
    pub fn to_cim_xml(&self) -> EncodeResult<String> {
        let mut text = String::new();
        self.write(&mut text, 0)?;
        Ok(text)
    }

    fn write(&self, out: &mut String, depth: usize) -> EncodeResult<()> {
        let properties = self.class.properties.iter().zip(self.properties());
        let properties = properties.map(|(property, (name, value))| (name, property.cim_type, value));
        write_instance(out, self.class_name(), properties, depth)
    }
}

fn write_instance<'a>(
    out: &mut String,
    class: &str,
    properties: impl IntoIterator<Item = (&'a str, CimType, Option<&'a CimValue>)>,
    depth: usize,
) -> EncodeResult<()> {
    if depth > MAX_DEPTH {
        return Err(EncodeError::invalid_field(CTX, "Object", "too many levels"));
    }
    open(out, "INSTANCE", &[("CLASSNAME", class)])?;
    for (name, cim_type, value) in properties {
        let base = cim_type.base;
        let (kind, ty) = match base {
            CimBaseType::Reference => ("REF", None),
            CimBaseType::Object => ("OBJECT", None),
            _ => ("", Some(format!("{base:?}").to_ascii_lowercase())),
        };
        let element = match (kind, cim_type.array) {
            ("", false) => "PROPERTY".to_owned(),
            ("", true) => "PROPERTY.ARRAY".to_owned(),
            ("REF", false) => "PROPERTY.REFERENCE".to_owned(),
            (kind, false) => format!("PROPERTY.{kind}"),
            (kind, true) => format!("PROPERTY.{kind}ARRAY"),
        };
        let mut attributes = vec![("NAME", name)];
        attributes.extend(ty.as_deref().map(|ty| ("TYPE", ty)));
        open(out, &element, &attributes)?;
        match value {
            Some(CimValue::Array(items)) => {
                let list = format!("VALUE.{kind}ARRAY");
                open(out, &list, &[])?;
                for item in items {
                    write_value(out, item, depth)?;
                }
                close(out, &list);
            }
            Some(value) => write_value(out, value, depth)?,
            None => {}
        }
        close(out, &element);
    }
    close(out, "INSTANCE");
    Ok(())
}

fn write_value(out: &mut String, value: &CimValue, depth: usize) -> EncodeResult<()> {
    let text = match value {
        CimValue::Reference(path) => {
            out.push_str("<VALUE.REFERENCE>");
            write_path(out, path)?;
            out.push_str("</VALUE.REFERENCE>");
            return Ok(());
        }
        CimValue::Object(object) => {
            let Encoding::Instance(instance) = &object.encoding else {
                return Err(EncodeError::invalid_field(CTX, "Object", "an embedded class"));
            };
            out.push_str("<VALUE.OBJECT>");
            instance.write(out, depth + 1)?;
            out.push_str("</VALUE.OBJECT>");
            return Ok(());
        }
        CimValue::Null => {
            out.push_str("<VALUE.NULL/>");
            return Ok(());
        }
        CimValue::Array(_) => return Err(EncodeError::invalid_field(CTX, "Array", "an array in an array")),
        CimValue::Sint8(n) => n.to_string(),
        CimValue::Uint8(n) => n.to_string(),
        CimValue::Sint16(n) => n.to_string(),
        CimValue::Uint16(n) => n.to_string(),
        CimValue::Sint32(n) => n.to_string(),
        CimValue::Uint32(n) => n.to_string(),
        CimValue::Sint64(n) => n.to_string(),
        CimValue::Uint64(n) => n.to_string(),
        CimValue::Real32(n) => real(f64::from(*n), n, format!("{n:E}"))?,
        CimValue::Real64(n) => real(*n, n, format!("{n:E}"))?,
        CimValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
        CimValue::Char16(unit) => char::from_u32(u32::from(*unit))
            .ok_or_else(|| EncodeError::invalid_field(CTX, "Char16", "half of a surrogate pair"))?
            .to_string(),
        CimValue::String(text) | CimValue::DateTime(text) => text.clone(),
    };
    out.push_str("<VALUE>");
    escape(out, &text)?;
    out.push_str("</VALUE>");
    Ok(())
}

/// `0.1`, and `1E300` for what would have many zeros.
fn real(magnitude: f64, number: &dyn core::fmt::Display, scientific: String) -> EncodeResult<String> {
    if !magnitude.is_finite() {
        return Err(EncodeError::invalid_field(CTX, "Real", "not a finite number"));
    }
    let magnitude = magnitude.abs();
    Ok(if magnitude == 0.0 || (1e-5..1e15).contains(&magnitude) {
        number.to_string()
    } else {
        scientific
    })
}

fn write_path(out: &mut String, path: &str) -> EncodeResult<()> {
    let path = Path::parse(path).ok_or_else(|| EncodeError::invalid_field(CTX, "Reference", "not an object path"))?;
    let around = match (path.host, path.namespace, path.keys.is_some()) {
        (_, None, _) => "",
        (Some(_), _, true) => "INSTANCEPATH",
        (Some(_), _, false) => "CLASSPATH",
        (None, _, true) => "LOCALINSTANCEPATH",
        (None, _, false) => "LOCALCLASSPATH",
    };
    if let Some(namespace) = path.namespace {
        open(out, around, &[])?;
        if let Some(host) = path.host {
            out.push_str("<NAMESPACEPATH><HOST>");
            escape(out, host)?;
            out.push_str("</HOST>");
        }
        out.push_str("<LOCALNAMESPACEPATH>");
        for name in namespace.split(['\\', '/']).filter(|name| !name.is_empty()) {
            open(out, "NAMESPACE", &[("NAME", name)])?;
            close(out, "NAMESPACE");
        }
        out.push_str("</LOCALNAMESPACEPATH>");
        if path.host.is_some() {
            out.push_str("</NAMESPACEPATH>");
        }
    }
    if let Some(keys) = &path.keys {
        open(out, "INSTANCENAME", &[("CLASSNAME", path.class)])?;
        for (name, ty, value) in keys {
            if let Some(name) = name {
                open(out, "KEYBINDING", &[("NAME", name)])?;
            }
            open(out, "KEYVALUE", &[("VALUETYPE", ty)])?;
            escape(out, value)?;
            close(out, "KEYVALUE");
            if name.is_some() {
                close(out, "KEYBINDING");
            }
        }
        close(out, "INSTANCENAME");
    } else {
        open(out, "CLASSNAME", &[("NAME", path.class)])?;
        close(out, "CLASSNAME");
    }
    if !around.is_empty() {
        close(out, around);
    }
    Ok(())
}

/// `\\host\namespace:Class.Key="value",Other=1`: everything but the class is optional.
struct Path<'a> {
    host: Option<&'a str>,
    namespace: Option<&'a str>,
    class: &'a str,
    /// None for a class. The name of the only key can be left out.
    keys: Option<Vec<(Option<&'a str>, &'static str, String)>>,
}

impl<'a> Path<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        let (host, rest) = match path.strip_prefix("\\\\").or_else(|| path.strip_prefix("//")) {
            Some(rest) => {
                let (host, _) = rest.split_once(['\\', '/']).filter(|(host, _)| !host.is_empty())?;
                (Some(host), rest.strip_prefix(host)?)
            }
            None => (None, path),
        };
        // What is quoted can have any character.
        let unquoted = rest.split(['"', '\'']).next()?;
        let (namespace, object) = match rest.split_once(':') {
            Some((namespace, object)) if unquoted.contains(':') => (Some(namespace), object),
            _ if host.is_some() => return None,
            _ => (None, rest),
        };
        let class = object.split(['.', '=']).next()?;
        if !crate::ObjectPath::is_class_name(class) {
            return None;
        }
        let after = object.strip_prefix(class)?;
        let keys = if after.is_empty() {
            None
        } else if after == "=@" {
            Some(Vec::new())
        } else if let Some(value) = after.strip_prefix('=') {
            let (ty, value, rest) = key_value(value)?;
            if !rest.is_empty() {
                return None;
            }
            Some(vec![(None, ty, value)])
        } else {
            let mut keys = Vec::new();
            let mut rest = after.strip_prefix('.')?;
            loop {
                let (name, value) = rest.split_once('=')?;
                let name = name.trim();
                if !crate::ObjectPath::is_class_name(name) {
                    return None;
                }
                let (ty, value, after) = key_value(value)?;
                keys.push((Some(name), ty, value));
                if after.is_empty() {
                    break Some(keys);
                }
                rest = after.strip_prefix(',')?;
            }
        };
        Some(Self {
            host,
            namespace,
            class,
            keys,
        })
    }
}

/// The value of a key, its `VALUETYPE`, and what follows it.
fn key_value(text: &str) -> Option<(&'static str, String, &str)> {
    let text = text.trim_start();
    let mut chars = text.chars();
    if let Some(quote @ ('"' | '\'')) = chars.next() {
        let mut value = String::new();
        loop {
            match chars.next()? {
                c if c == quote => return Some(("string", value, chars.as_str().trim_start())),
                '\\' => value.push(chars.next()?),
                c => value.push(c),
            }
        }
    }
    let value = text.split(',').next()?;
    let rest = text.strip_prefix(value)?;
    let value = value.trim();
    let ty = if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
        "boolean"
    } else if value.parse::<i128>().is_ok() {
        "numeric"
    } else {
        return None;
    };
    Some((ty, value.to_owned(), rest))
}

fn open(out: &mut String, element: &str, attributes: &[(&str, &str)]) -> EncodeResult<()> {
    let _ = write!(out, "<{element}");
    for (name, value) in attributes {
        let _ = write!(out, " {name}=\"");
        escape(out, value)?;
        out.push('"');
    }
    out.push('>');
    Ok(())
}

fn close(out: &mut String, element: &str) {
    let _ = write!(out, "</{element}>");
}

fn escape(out: &mut String, text: &str) -> EncodeResult<()> {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // A reader makes a line feed of a carriage return, and a space of any of these in an attribute.
            '\r' | '\n' | '\t' => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            '\0'..='\x1f' | '\u{fffe}' | '\u{ffff}' => {
                return Err(EncodeError::invalid_field(
                    CTX,
                    "Value",
                    format!("U+{:04X} cannot be in XML", u32::from(c)),
                ));
            }
            c => out.push(c),
        }
    }
    Ok(())
}
