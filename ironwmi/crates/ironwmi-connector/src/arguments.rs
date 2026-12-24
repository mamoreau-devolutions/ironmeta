//! Values typed as the classes declare them.

use ironwmi_wmio::{
    CimBaseType, CimType, CimValue, ClassPart, InstanceType, PathParts, PropertyError, instance_cim_xml,
};

use crate::access::{RowError, protocol};
use crate::row::{Row, RowValue};

type Result<T> = core::result::Result<T, RowError>;

/// `path` without its namespace, which must be that of the client, `namespace`.
pub fn within<'p>(path: &'p str, namespace: &str) -> Result<&'p str> {
    let own = PathParts::parse(path).and_then(|parts| parts.namespace);
    match own {
        Some(own) if !own.eq_ignore_ascii_case(&namespace.replace('/', "\\")) => {
            let message = format!("the object is in {own}, and the client in {namespace}");
            Err(protocol(&message))
        }
        _ => Ok(PathParts::relative(path)),
    }
}

/// `value` as the type that the class declares; [`CimValue::Null`] for no value.
pub fn declared(name: &str, value: CimValue, ty: CimType) -> Result<CimValue> {
    if value == CimValue::Null {
        return Ok(value);
    }
    value.conform(ty).map_err(|value| {
        RowError::Property(PropertyError::Type {
            property: name.to_owned(),
            expected: ty,
            value,
        })
    })
}

/// A reference as WinRM gives it to WMI: with the namespace, on the local server. WMI finds the associations that it keeps
/// itself by the text of their references.
pub fn full_reference(path: &str, namespace: &str) -> String {
    let own = PathParts::parse(path).and_then(|parts| parts.namespace);
    if path.starts_with(['\\', '/']) || !path.contains('=') {
        return path.to_owned();
    }
    let namespace = own.unwrap_or_else(|| namespace.replace('/', "\\"));
    format!(r"\\.\{namespace}:{}", PathParts::relative(path))
}

pub fn is_reference(class: &ClassPart, property: &str) -> bool {
    class
        .property(property)
        .is_some_and(|p| p.cim_type.base == CimBaseType::Reference)
}

pub fn set_all(instance: &mut InstanceType, values: &[(&str, CimValue)], namespace: &str) -> Result<()> {
    let full = |value: &CimValue| match value {
        CimValue::String(path) | CimValue::Reference(path) => CimValue::Reference(full_reference(path, namespace)),
        value => value.clone(),
    };
    for (name, value) in values {
        match value {
            CimValue::Null => instance.set_null(name)?,
            CimValue::Array(items) if is_reference(&instance.class, name) => {
                instance.set(name, CimValue::Array(items.iter().map(full).collect()))?;
            }
            value if is_reference(&instance.class, name) => instance.set(name, full(value))?,
            value => instance.set(name, value.clone())?,
        }
    }
    Ok(())
}

/// The text of an instance of a class of `namespace`, whose properties have the types that `type_of` gives.
pub fn cim_xml(
    class: &str,
    type_of: impl Fn(&str) -> Option<CimType>,
    properties: &[(&str, CimValue)],
    namespace: &str,
) -> Result<String> {
    let full = |value| match value {
        CimValue::Reference(path) => CimValue::Reference(full_reference(&path, namespace)),
        value => value,
    };
    let mut typed = Vec::with_capacity(properties.len());
    for (name, value) in properties {
        let ty = type_of(name).ok_or_else(|| PropertyError::Unknown {
            class: class.to_owned(),
            property: (*name).to_owned(),
        })?;
        let value = match declared(name, value.clone(), ty)? {
            CimValue::Null => None,
            CimValue::Array(items) => Some(CimValue::Array(items.into_iter().map(full).collect())),
            value => Some(full(value)),
        };
        typed.push((*name, ty, value));
    }
    let typed = typed.iter().map(|(name, ty, value)| (*name, *ty, value.as_ref()));
    instance_cim_xml(class, typed).map_err(|error| protocol(&error.to_string()))
}

/// The properties of `row` with those of `changes` in their place.
pub fn changed<'a>(row: &'a Row, changes: &[(&'a str, CimValue)]) -> Result<Vec<(&'a str, CimValue)>> {
    let mut properties = Vec::new();
    for (name, value) in row.properties() {
        if changes.iter().any(|(changed, _)| changed.eq_ignore_ascii_case(name)) {
            continue;
        }
        let value = match value {
            None => CimValue::Null,
            Some(RowValue::Value(value)) => value.clone(),
            Some(_) => return Err(protocol(&format!("{name} is an embedded object"))),
        };
        properties.push((name, value));
    }
    properties.extend_from_slice(changes);
    Ok(properties)
}
