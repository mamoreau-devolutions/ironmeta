//! What a request may look like for a proxy with rules: nothing in it that the proxy does not know, nothing twice, so that
//! the server cannot find something that the proxy has not seen.

use std::collections::HashMap;

use ironldap_core::{DecodeError, DecodeResult};

use crate::actions::CUSTOM_ACTIONS;
use crate::operations::{DATA, DIRECTORY_ACCESS as DA, ENUMERATION as EN, LDAP_QUERY as LQ};
use crate::soap::{AD, SOAP};
use crate::xml::Element;

type Name = (&'static str, &'static str);

/// What is in what, and whether it can be there more than once.
const PARTS: &[(Name, Name, bool)] = &[
    ((DA, "BaseObjectSearchRequest"), (DA, "AttributeType"), true),
    ((DA, "BaseObjectSearchRequest"), (AD, "controls"), false),
    ((DA, "ModifyRequest"), (DA, "Change"), true),
    ((DA, "ModifyRequest"), (AD, "controls"), false),
    ((DA, "Change"), (DA, "AttributeType"), false),
    ((DA, "Change"), (DA, "AttributeValue"), false),
    ((DA, "AddRequest"), (DA, "AttributeTypeAndValue"), true),
    ((DA, "AddRequest"), (AD, "controls"), false),
    ((DA, "AttributeTypeAndValue"), (DA, "AttributeType"), false),
    ((DA, "AttributeTypeAndValue"), (DA, "AttributeValue"), false),
    ((DA, "AttributeValue"), (AD, "value"), true),
    ((EN, "Enumerate"), (EN, "Filter"), false),
    ((EN, "Enumerate"), (EN, "Expires"), false),
    ((EN, "Enumerate"), (AD, "Selection"), false),
    ((EN, "Enumerate"), (AD, "Sorting"), false),
    ((EN, "Filter"), (LQ, "LdapQuery"), false),
    ((LQ, "LdapQuery"), (LQ, "Filter"), false),
    ((LQ, "LdapQuery"), (LQ, "BaseObject"), false),
    ((LQ, "LdapQuery"), (LQ, "Scope"), false),
    ((AD, "Selection"), (AD, "SelectionProperty"), true),
    ((AD, "Sorting"), (AD, "SortingProperty"), false),
    ((EN, "Pull"), (EN, "EnumerationContext"), false),
    ((EN, "Pull"), (EN, "MaxTime"), false),
    ((EN, "Pull"), (EN, "MaxElements"), false),
    ((EN, "Pull"), (EN, "MaxCharacters"), false),
    ((EN, "Pull"), (AD, "controls"), false),
    ((EN, "Release"), (EN, "EnumerationContext"), false),
    ((AD, "controls"), (AD, "control"), true),
    ((AD, "control"), (AD, "controlValue"), false),
];

/// Checks the envelope of a request, which has one header and one body.
pub(crate) fn check(envelope: &Element) -> DecodeResult<()> {
    check_declarations(envelope, &mut HashMap::from([("ad", AD), ("addata", DATA)]))?;
    let header = envelope.child(SOAP, "Header").into_iter().flat_map(Element::elements);
    let headers: Vec<_> = header.collect();
    for (i, header) in headers.iter().enumerate() {
        if headers.iter().take(i).any(|other| is_same(other, header)) {
            return Err(twice(header));
        }
    }
    let mut body = envelope.child(SOAP, "Body").into_iter().flat_map(Element::elements);
    let request = body.next();
    if let Some(other) = body.next() {
        return Err(unknown(other));
    }
    request.map_or(Ok(()), check_parts)
}

fn check_parts(element: &Element) -> DecodeResult<()> {
    let children: Vec<_> = element.elements().collect();
    for (i, child) in children.iter().enumerate() {
        let is_seen = children.iter().take(i).any(|other| is_same(other, child));
        if element.namespace == CUSTOM_ACTIONS {
            // Their fields are read by name.
            if is_seen {
                return Err(twice(child));
            }
            continue;
        }
        let part = PARTS
            .iter()
            .find(|((namespace, name), (child_namespace, child_name), _)| {
                element.is(namespace, name) && child.is(child_namespace, child_name)
            });
        match part {
            None => return Err(unknown(child)),
            Some((_, _, false)) if is_seen => return Err(twice(child)),
            Some(_) => check_parts(child)?,
        }
    }
    Ok(())
}

/// The names of attributes have prefixes in their text: each prefix has one meaning in the whole message.
fn check_declarations<'a>(element: &'a Element, known: &mut HashMap<&'a str, &'a str>) -> DecodeResult<()> {
    for (prefix, namespace) in &element.declarations {
        if *known.entry(prefix.as_str()).or_insert(namespace.as_str()) != namespace.as_str()
            && !prefix.as_str().is_empty()
        {
            return Err(invalid(format!("the prefix {prefix} has two meanings")));
        }
    }
    element
        .elements()
        .try_for_each(|child| check_declarations(child, known))
}

fn is_same(a: &Element, b: &Element) -> bool {
    a.namespace == b.namespace && a.name == b.name
}

fn twice(element: &Element) -> DecodeError {
    invalid(format!("{} is there twice", element.name))
}

fn unknown(element: &Element) -> DecodeError {
    invalid(format!("the proxy does not know {} there", element.name))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("ADWS request", "message", reason)
}
