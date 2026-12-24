//! The operations that read the directory: Get ([MS-WSTIM]), Enumerate and Pull ([MS-WSDS]), with LDAP controls
//! ([MS-WSPELD]).
//!
//! A request takes the search of LDAP, and an object is given as an entry of LDAP, so that what `ironldap-pdu` does with
//! them applies here too.
//!
//! [MS-WSTIM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wstim/
//! [MS-WSDS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wsds/
//! [MS-WSPELD]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wspeld/

use core::fmt;

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironldap_pdu::{Control, PartialAttribute, SearchRequest, SearchResultEntry, SearchScope, ValueRange};

use crate::AdwsResult;
use crate::soap::{AD, Message};
use crate::xml::{Element, Node, Text, XmlStr};

/// The attributes of the objects.
pub const DATA: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data";
/// WS-Enumeration.
pub const ENUMERATION: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
/// The extension of WS-Transfer for some attributes of an object.
pub const DIRECTORY_ACCESS: &str = "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess";
/// The language of a search, and the namespace of its elements.
pub const LDAP_QUERY: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery";
/// The language that names attributes.
pub const SELECTION: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/XPath-Level-1";
/// The object reference of the root DSE.
pub const ROOT_DSE: &str = "11111111-1111-1111-1111-111111111111";

pub const ACTION_GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
pub const ACTION_ENUMERATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
pub const ACTION_PULL: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";
/// The action of the faults of Active Directory Web Services.
pub const AD_DATA_FAULT: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data/fault";
/// The action of the faults that are about the object or the server.
pub const ADDRESSING_FAULT: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault";
pub const ACTION_RELEASE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release";

const SCHEMA: &str = "http://www.w3.org/2001/XMLSchema";
const SCHEMA_INSTANCE: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// The services of a server. Each has its own address and its own session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    /// Get, Put and Delete.
    Resource,
    /// Create.
    ResourceFactory,
    /// Enumerate, Pull and Release.
    Enumeration,
    /// Passwords, groups and names.
    AccountManagement,
    /// The domain, the forest and their domain controllers.
    TopologyManagement,
}

impl Service {
    /// The service at `address`, a URI, whatever the name of the server is.
    pub fn of_address(address: &str) -> Option<Self> {
        let (_, path) = address.strip_prefix("net.tcp://")?.split_once('/')?;
        let services = [
            Self::Resource,
            Self::ResourceFactory,
            Self::Enumeration,
            Self::AccountManagement,
            Self::TopologyManagement,
        ];
        let name = path.strip_prefix("ActiveDirectoryWebServices/Windows/")?;
        services.into_iter().find(|service| service.name() == name)
    }

    /// The address for a client that authenticates with NTLM or Kerberos.
    pub fn address(self, host: &str, port: u16) -> String {
        let name = self.name();
        let brackets = host.contains(':') && !host.starts_with('[');
        let (open, close) = if brackets { ("[", "]") } else { ("", "") };
        format!("net.tcp://{open}{host}{close}:{port}/ActiveDirectoryWebServices/Windows/{name}")
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Resource => "Resource",
            Self::ResourceFactory => "ResourceFactory",
            Self::Enumeration => "Enumeration",
            Self::AccountManagement => "AccountManagement",
            Self::TopologyManagement => "TopologyManagement",
        }
    }
}

pub(crate) fn element(prefix: &'static str, namespace: &'static str, name: &'static str) -> Element {
    Element::new(
        XmlStr::from_static(prefix),
        XmlStr::from_static(namespace),
        XmlStr::from_static(name),
    )
}

fn ad(name: &'static str) -> Element {
    element("ad", AD, name)
}

pub(crate) fn wsen(name: &'static str) -> Element {
    element("wsen", ENUMERATION, name)
}

/// The header that says which directory service of the server a request is for, by its LDAP port: 389 for the domain, 3268
/// for the global catalog, or that of an AD LDS instance.
fn instance(port: u16) -> Element {
    ad("instance").with_text(format!("ldap:{port}"))
}

/// The reference to an object: a DN or a GUID. The empty DN is the root DSE.
fn reference(object: &str) -> &str {
    if object.is_empty() { ROOT_DSE } else { object }
}

/// Writes the name of an attribute, with the range of values that it may ask for, into an element that names attributes.
fn attribute_name(element: Element, name: &str) -> EncodeResult<Element> {
    let range = ValueRange::parse_description(name);
    let name = range.as_ref().map_or(name, |(name, _)| name.as_str());
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || !name.chars().all(valid) {
        return Err(invalid_request("attribute", "it is not the name of an attribute"));
    }
    let element = element.with_text(format!("addata:{name}"));
    let Some((_, range)) = range else {
        return Ok(element);
    };
    let high = range.high.map_or_else(|| "*".to_owned(), |high| high.to_string());
    Ok(element
        .with_attribute("", "", "RangeLow", range.low.to_string())
        .with_attribute("", "", "RangeHigh", high))
}

fn invalid_request(field: &'static str, reason: impl Into<String>) -> EncodeError {
    EncodeError::invalid_field("ADWS request", field, reason)
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("ADWS response", "object", reason)
}

fn wants_all(attributes: &[String]) -> bool {
    attributes.is_empty() || attributes.iter().any(|name| name == "*")
}

pub(crate) fn controls_element(controls: &[Control]) -> Element {
    let mut element = ad("controls");
    for control in controls {
        let mut child = ad("control")
            .with_attribute("", "", "type", control.control_type.as_str())
            .with_attribute(
                "",
                "",
                "criticality",
                if control.criticality { "true" } else { "false" },
            );
        if let Some(value) = &control.control_value {
            child = child.with_child(
                ad("controlValue")
                    .with_declaration("xsd", SCHEMA)
                    .with_attribute("xsi", SCHEMA_INSTANCE, "type", "xsd:base64Binary")
                    .with_text(value.clone()),
            );
        }
        element = element.with_child(child);
    }
    element
}

/// Reads the controls that are among `elements`.
pub(crate) fn read_controls<'a>(elements: impl IntoIterator<Item = &'a Element>) -> DecodeResult<Vec<Control>> {
    let controls = elements.into_iter().find(|element| element.is(AD, "controls"));
    controls
        .into_iter()
        .flat_map(Element::elements)
        .filter(|control| control.is(AD, "control"))
        .map(|control| {
            let attribute = |name| control.attribute("", name).map(Text::to_text).unwrap_or_default();
            let value = control.child(AD, "controlValue").map(Element::bytes).transpose()?;
            Ok(Control::new(
                attribute("type"),
                matches!(attribute("criticality").trim(), "true" | "1"),
                value,
            ))
        })
        .collect()
}

/// Reads an object, by DN or GUID. The answer goes to [`read_object`].
///
/// Without `attributes`, or with `*`, the server gives those that LDAP gives by default. Such a request takes no
/// `controls` that change the result of only some attributes.
pub fn get(
    to: &str,
    message_id: &str,
    port: u16,
    object: &str,
    attributes: &[String],
    controls: &[Control],
) -> EncodeResult<Message> {
    let mut message = Message::request(ACTION_GET, to, message_id);
    let all = wants_all(attributes);
    if !all {
        message.headers.push(
            element("da", DIRECTORY_ACCESS, "IdentityManagementOperation").with_attribute(
                "s",
                crate::soap::SOAP,
                "mustUnderstand",
                1_i64,
            ),
        );
    }
    message
        .headers
        .push(ad("objectReferenceProperty").with_text(reference(object)));
    message.headers.push(instance(port));
    if all {
        if !controls.is_empty() {
            message.body.push(controls_element(controls));
        }
        return Ok(message);
    }
    let mut request = element("da", DIRECTORY_ACCESS, "BaseObjectSearchRequest")
        .with_attribute("", "", "Dialect", XmlStr::from_static(SELECTION))
        .with_declaration("addata", XmlStr::from_static(DATA))
        .with_declaration("ad", XmlStr::from_static(AD));
    let attribute = || element("da", DIRECTORY_ACCESS, "AttributeType");
    for name in SYNTHETIC {
        request = request.with_child(attribute().with_text(format!("ad:{name}")));
    }
    for name in attributes {
        request = request.with_child(attribute_name(attribute(), name)?);
    }
    if !controls.is_empty() {
        request = request.with_child(controls_element(controls));
    }
    message.body.push(request);
    Ok(message)
}

/// What identifies an object, asked for with every read.
const SYNTHETIC: [&str; 2] = ["objectReferenceProperty", "distinguishedName"];

/// Reads the answer to [`get`].
pub fn read_object(message: &Message) -> AdwsResult<Object> {
    let mut object = Object::default();
    if let Some(partial) = message
        .body
        .iter()
        .find(|element| element.is(DIRECTORY_ACCESS, "BaseObjectSearchResponse"))
    {
        for attribute in partial
            .elements()
            .filter(|element| element.is(DIRECTORY_ACCESS, "PartialAttribute"))
        {
            object.read_attributes(attribute)?;
        }
        object.controls = read_controls(partial.elements())?;
        return Ok(object);
    }
    let object = match message.body.iter().find(|element| element.namespace == DATA) {
        Some(element) => element,
        // This gives the fault, when there is one.
        None => message.result(DATA, "top")?,
    };
    let mut object = Object::from_element(object)?;
    object.controls = read_controls(&message.body)?;
    Ok(object)
}

/// Starts a search. The answer goes to [`read_context`], and [`pull`] gives the objects.
///
/// The base, the scope, the filter and the attributes of `search` are used. `sort` is an attribute, and `true` for
/// ascending order.
pub fn enumerate(
    to: &str,
    message_id: &str,
    port: u16,
    search: &SearchRequest,
    sort: Option<(&str, bool)>,
) -> EncodeResult<Message> {
    let query = |name| element("adlq", LDAP_QUERY, name);
    let scope = match search.scope {
        SearchScope::BaseObject => "base",
        SearchScope::SingleLevel => "onelevel",
        SearchScope::WholeSubtree => "subtree",
        SearchScope::SubordinateSubtree => {
            return Err(invalid_request("scope", "the web services have no subordinate scope"));
        }
    };
    let filter = wsen("Filter")
        .with_attribute("", "", "Dialect", XmlStr::from_static(LDAP_QUERY))
        .with_child(
            query("LdapQuery")
                .with_child(query("Filter").with_text(search.filter.to_string()))
                .with_child(query("BaseObject").with_text(reference(&search.base_object)))
                .with_child(query("Scope").with_text(scope)),
        );
    let dialect = |element: Element| element.with_attribute("", "", "Dialect", XmlStr::from_static(SELECTION));
    let mut selection = dialect(ad("Selection"));
    for name in SYNTHETIC {
        selection = selection.with_child(ad("SelectionProperty").with_text(format!("ad:{name}")));
    }
    if wants_all(&search.attributes) {
        selection = selection.with_child(ad("SelectionProperty").with_text("ad:all"));
    }
    for name in search.attributes.iter().filter(|name| *name != "*") {
        selection = selection.with_child(attribute_name(ad("SelectionProperty"), name)?);
    }
    let mut request = wsen("Enumerate")
        .with_declaration("addata", XmlStr::from_static(DATA))
        .with_declaration("ad", XmlStr::from_static(AD))
        .with_child(filter)
        .with_child(selection);
    if let Some((name, ascending)) = sort {
        let property = attribute_name(ad("SortingProperty"), name)?;
        let ascending = if ascending { "true" } else { "false" };
        request = request.with_child(dialect(ad("Sorting")).with_child(property.with_attribute(
            "",
            "",
            "Ascending",
            ascending,
        )));
    }
    let mut message = Message::request(ACTION_ENUMERATE, to, message_id);
    message.headers.push(instance(port));
    message.body.push(request);
    Ok(message)
}

/// Reads the context of a search, which [`pull`] and [`release`] take.
pub fn read_context(message: &Message) -> AdwsResult<String> {
    let response = message.result(ENUMERATION, "EnumerateResponse")?;
    Ok(context_of(response).ok_or_else(|| invalid("the search has no context"))?)
}

fn context_of(element: &Element) -> Option<String> {
    let context = element
        .child(ENUMERATION, "EnumerationContext")?
        .text()
        .trim()
        .to_owned();
    (!context.is_empty()).then_some(context)
}

/// Asks for at most `count` objects of a search. `controls` are those of the search, the same in each request.
pub fn pull(
    to: &str,
    message_id: &str,
    port: u16,
    context: &str,
    count: u32,
    controls: &[Control],
) -> EncodeResult<Message> {
    if count == 0 {
        return Err(invalid_request("count", "it is zero"));
    }
    let mut request = wsen("Pull")
        .with_child(wsen("EnumerationContext").with_text(context))
        .with_child(wsen("MaxElements").with_text(i64::from(count)));
    if !controls.is_empty() {
        request = request.with_child(controls_element(controls));
    }
    let mut message = Message::request(ACTION_PULL, to, message_id);
    message.headers.push(instance(port));
    message.body.push(request);
    Ok(message)
}

/// Ends a search before its last object.
pub fn release(to: &str, message_id: &str, port: u16, context: &str) -> Message {
    let mut message = Message::request(ACTION_RELEASE, to, message_id);
    message.headers.push(instance(port));
    message
        .body
        .push(wsen("Release").with_child(wsen("EnumerationContext").with_text(context)));
    message
}

/// A part of the results of a search.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    pub objects: Vec<Object>,
    /// The context for the next part, when it is not the one of the request; `None` leaves it as it was.
    pub context: Option<String>,
    /// There is nothing after this part, and the server has forgotten the context.
    pub is_last: bool,
    pub controls: Vec<Control>,
}

/// Reads the answer to [`pull`].
pub fn read_page(message: &Message) -> AdwsResult<Page> {
    let response = message.result(ENUMERATION, "PullResponse")?;
    let items = response
        .child(ENUMERATION, "Items")
        .into_iter()
        .flat_map(Element::elements);
    Ok(Page {
        objects: items.map(Object::from_element).collect::<DecodeResult<_>>()?,
        context: context_of(response),
        is_last: response.child(ENUMERATION, "EndOfSequence").is_some(),
        controls: read_controls(response.elements())?,
    })
}

/// An object of the directory.
#[derive(Clone, Default, PartialEq)]
pub struct Object {
    /// The most specific structural class; `top` when the server does not say, and empty when only some attributes of one
    /// object were read.
    pub class: String,
    /// The GUID, as text.
    pub guid: Option<String>,
    /// The GUID of the parent, when the server gives it.
    pub parent: Option<String>,
    /// The relative DN, when the server gives it.
    pub rdn: Option<String>,
    /// The DN and the attributes. The values that are text for the web services are UTF-8 here, as those of LDAP.
    pub entry: SearchResultEntry,
    /// The controls that came with the object, not with a [`Page`].
    pub controls: Vec<Control>,
}

impl fmt::Debug for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Object")
            .field("class", &self.class)
            .field("guid", &self.guid)
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

impl Object {
    fn from_element(element: &Element) -> DecodeResult<Self> {
        let mut object = Self {
            class: element.name.to_string(),
            ..Self::default()
        };
        object.read_attributes(element)?;
        Ok(object)
    }

    fn read_attributes(&mut self, parent: &Element) -> DecodeResult<()> {
        for attribute in parent.elements() {
            let mut values = attribute.elements().filter(|value| value.is(AD, "value"));
            if attribute.namespace == AD {
                let Some(value) = values.next().map(|value| value.text().into_owned()) else {
                    continue;
                };
                match attribute.name.as_str() {
                    "distinguishedName" => self.entry.object_name = value,
                    "objectReferenceProperty" => self.guid = Some(value),
                    "container-hierarchy-parent" => self.parent = Some(value),
                    "relativeDistinguishedName" => self.rdn = Some(value),
                    _ => {}
                }
                continue;
            }
            if attribute.namespace != DATA {
                continue;
            }
            let range = |name| {
                attribute
                    .attribute("", name)
                    .map(|value| value.to_text().trim().to_owned())
            };
            let attr_type = match (range("RangeLow"), range("RangeHigh")) {
                (Some(low), Some(high)) => {
                    let name = format!("{};range={low}-{high}", attribute.name);
                    if ValueRange::parse_description(&name).is_none() {
                        return Err(invalid("an attribute has a range that is not valid"));
                    }
                    name
                }
                _ => attribute.name.to_string(),
            };
            self.entry.attributes.push(PartialAttribute {
                attr_type,
                values: values.map(value_of).collect::<DecodeResult<_>>()?,
            });
        }
        Ok(())
    }

    /// The object as the web services show it, for a server. `syntax` gives the type of an attribute.
    pub fn to_element(&self, syntax: impl Fn(&str) -> Syntax) -> EncodeResult<Element> {
        let class = if self.class.is_empty() { "top" } else { &self.class };
        let mut object = Element::new("addata", XmlStr::from_static(DATA), class);
        object.children = self
            .attribute_elements(syntax)?
            .into_iter()
            .map(Node::Element)
            .collect();
        Ok(object)
    }

    /// The attributes alone, for the answer to a [`get`] of some attributes.
    pub fn attribute_elements(&self, syntax: impl Fn(&str) -> Syntax) -> EncodeResult<Vec<Element>> {
        let value = |text: Text, kind: &'static str| {
            ad("value")
                .with_declaration("xsd", XmlStr::from_static(SCHEMA))
                .with_attribute(
                    "xsi",
                    XmlStr::from_static(SCHEMA_INSTANCE),
                    "type",
                    XmlStr::from_static(kind),
                )
                .with_text(text)
        };
        let mut elements = Vec::new();
        for (name, text) in [
            ("objectReferenceProperty", self.guid.as_deref()),
            ("container-hierarchy-parent", self.parent.as_deref()),
            ("relativeDistinguishedName", self.rdn.as_deref()),
            (
                "distinguishedName",
                Some(self.entry.object_name.as_str()).filter(|name| !name.is_empty()),
            ),
        ] {
            if let Some(text) = text {
                elements.push(ad(name).with_child(value(text.into(), "xsd:string")));
            }
        }
        for attribute in &self.entry.attributes {
            let (name, range) = attribute
                .attr_type
                .split_once(';')
                .unwrap_or((&attribute.attr_type, ""));
            let syntax = syntax(name);
            let mut element = Element::new("addata", XmlStr::from_static(DATA), name).with_attribute(
                "",
                "",
                "LdapSyntax",
                syntax.name,
            );
            if let Some((low, high)) = range.strip_prefix("range=").and_then(|range| range.split_once('-')) {
                element = element
                    .with_attribute("", "", "RangeLow", low)
                    .with_attribute("", "", "RangeHigh", high);
            }
            for bytes in &attribute.values {
                element = element.with_child(if syntax.is_binary {
                    value(bytes.clone().into(), "xsd:base64Binary")
                } else {
                    let text = String::from_utf8(bytes.clone())
                        .map_err(|_| invalid_request("attribute", format!("{name} has a value that is not text")))?;
                    value(text.into(), "xsd:string")
                });
            }
            elements.push(element);
        }
        Ok(elements)
    }
}

/// The type of an attribute, as the web services name it ([MS-ADDM] 2.3.4).
///
/// [MS-ADDM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-addm/
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syntax {
    /// Such as `UnicodeString`.
    pub name: &'static str,
    /// The values are bytes, in base64.
    pub is_binary: bool,
}

fn value_of(value: &Element) -> DecodeResult<Vec<u8>> {
    let kind = value
        .attribute(SCHEMA_INSTANCE, "type")
        .map(Text::to_text)
        .unwrap_or_default();
    if kind.trim().rsplit(':').next() == Some("base64Binary") {
        value.bytes()
    } else {
        Ok(value.text().into_owned().into_bytes())
    }
}
