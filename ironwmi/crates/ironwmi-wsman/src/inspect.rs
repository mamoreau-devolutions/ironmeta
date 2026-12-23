//! What a WS-Management request asks, read from its envelope, for a proxy or a gateway to check before it
//! forwards the request; and the envelopes it answers with when it refuses one.
//!
//! ```
//! use ironwmi_wsman::inspect::{Operation, RequestInfo};
//! use ironwmi_wsman::{Settings, request};
//!
//! let envelope = request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 32)
//!     .envelope(&Settings::new("http://server:5985/wsman"), "uuid:1");
//! let info = RequestInfo::parse(&envelope).unwrap();
//! assert_eq!(info.operation, Operation::Enumerate);
//! assert_eq!(info.namespace.as_deref(), Some("root/cimv2"));
//! assert_eq!(info.query(), Some("SELECT * FROM Win32_Process"));
//! ```

use core::fmt::Write as _;

use std::collections::HashSet;

use ironwmi_wmio::ObjectPath;

use crate::cim::Reference;
use crate::request::{
    AMT_RESOURCE_PREFIX, ASSOCIATION_DIALECT, AssociationFilter, AssociationKind, CIM_BINDING, IPS_RESOURCE_PREFIX,
    WMI_RESOURCE_PREFIX, WQL_DIALECT, action, ns,
};
use crate::xml::{Element, escape, parse};
use crate::{Error, Fault, Result};

/// The WS-Management operation of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Get,
    Put,
    Create,
    Delete,
    Enumerate,
    Pull,
    Release,
    Subscribe,
    Unsubscribe,
    /// A method call: the method name, the last segment of the action.
    Invoke(String),
    /// `Identify` (DSP0226 11), whose envelope has no action.
    Identify,
    /// Any other action (WS-Eventing `Renew`, shell actions, ...).
    Other,
}

impl Operation {
    /// Whether the operation only reads: `Get`, `Enumerate`, `Pull`, `Release`, `Identify`. Methods,
    /// subscriptions and writes are not.
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Get | Self::Enumerate | Self::Pull | Self::Release | Self::Identify
        )
    }
}

/// The filter of an `Enumerate` or a `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFilter {
    /// A WQL query (data or event query).
    Wql(String),
    /// An association filter (DSP0227 8.2): the object, and the conditions.
    Association {
        kind: AssociationKind,
        object: Reference,
        filter: AssociationFilter,
    },
    /// Another dialect, with the filter's text.
    Other { dialect: String, text: String },
}

/// The WMI context of a request, as Windows makes it of its options ([MS-WSMV] 3.1.4.1.10): an option named
/// `wmi:<name>` is the property `<name>` (a later one replaces an earlier one), the values of the options
/// named `wmiarray:<name>` are joined by commas, in order. Other options are not part of it. Values are the
/// text sent (Windows converts them by their `Type`).
pub fn wmi_context(options: &[(String, String)]) -> Vec<(String, String)> {
    let mut context: Vec<(String, String)> = Vec::new();
    for (name, value) in options {
        if let Some(name) = name.strip_prefix("wmi:") {
            context.retain(|(n, _)| n != name);
            context.push((name.to_owned(), value.clone()));
        } else if let Some(name) = name.strip_prefix("wmiarray:") {
            match context.iter_mut().find(|(n, _)| n == name) {
                Some((_, values)) => {
                    values.push(',');
                    values.push_str(value);
                }
                None => context.push((name.to_owned(), value.clone())),
            }
        }
    }
    context
}

/// What a request asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    /// The `a:Action` URI.
    pub action: String,
    pub operation: Operation,
    /// The `w:ResourceURI`.
    pub resource_uri: String,
    /// For a WMI resource URI, the namespace with `/` separators (`root/cimv2`) ...
    pub namespace: Option<String>,
    /// ... and the class (`*` for a namespace-wide query).
    pub class: Option<String>,
    /// The `w:SelectorSet`, by name; a reference-valued selector as the object path it refers to.
    pub selectors: Vec<(String, String)>,
    pub filter: Option<RequestFilter>,
    /// The input parameters of a method call, by name, in their text form (an embedded object or a
    /// reference as its XML text content).
    pub arguments: Vec<(String, String)>,
    /// The options (`w:OptionSet`): name and value, in order. [`RequestInfo::wmi_context`] gives the WMI
    /// context Windows makes of them.
    pub options: Vec<(String, String)>,
    /// The `a:MessageID`, which a refusal relates to.
    pub message_id: String,
    /// The `a:To` address.
    pub to: String,
}

/// The prefix of the DMTF CIM resource URIs of classes (`.../cim-schema/2/Win32_Process`), which WinRM maps to
/// WMI classes.
pub use crate::request::CIM_RESOURCE_PREFIX;

/// The header blocks [`RequestInfo`] reads.
const HEADERS_READ: [&str; 6] = ["Action", "ResourceURI", "SelectorSet", "OptionSet", "MessageID", "To"];

/// The child of `parent` with local name `name`, refusing two. Names are compared without their namespace, so
/// a policy reading the first of two (`x:Action` and `a:Action`) could judge another request than the one the
/// server, which reads the right namespace, performs.
fn single<'e>(parent: &'e Element, name: &'e str) -> Result<Option<&'e Element>> {
    let mut found = parent.children_named(name);
    let first = found.next();
    if found.next().is_some() {
        return Err(Error::Xml(format!("two {name} elements")));
    }
    Ok(first)
}

/// The namespaces of the elements that [`RequestInfo`] reads, by the parent and the name; `None` for the others.
fn namespaces(parent: &str, name: &str) -> Option<&'static [&'static str]> {
    Some(match (parent, name) {
        ("", "Envelope") | ("Envelope", "Header" | "Body") => &[ns::SOAP],
        ("Header", "Action" | "MessageID" | "To") | ("Object", "ReferenceParameters") => &[ns::ADDRESSING],
        ("Header", "ResourceURI" | "SelectorSet" | "OptionSet")
        | ("ReferenceParameters", "ResourceURI" | "SelectorSet")
        | ("SelectorSet", "Selector")
        | ("OptionSet", "Option") => &[ns::WSMAN],
        ("Body", "Enumerate") => &[ns::ENUMERATION],
        ("Body", "Subscribe") => &[ns::EVENTING],
        ("Enumerate", "Filter") => &[ns::WSMAN, ns::ENUMERATION],
        ("Subscribe", "Filter") => &[ns::WSMAN, ns::EVENTING],
        ("Filter", "AssociatedInstances" | "AssociationInstances")
        | (
            "AssociatedInstances" | "AssociationInstances",
            "Object" | "AssociationClassName" | "ResultClassName" | "Role" | "ResultRole",
        ) => &[CIM_BINDING],
        _ => return None,
    })
}

/// Checks that the server reads the envelope as [`RequestInfo`] does, by local names and the first element of a name:
/// each element that it reads must be alone, and in its namespace. The envelope was parsed, which bounds its depth.
fn check(envelope: &str) -> Result<()> {
    use quick_xml::events::Event;
    use quick_xml::name::{Namespace, ResolveResult};

    // Windows reads `&#65;` as these five characters, others as `A`.
    if envelope.contains("&#") {
        return Err(Error::Xml("a character reference".to_owned()));
    }

    // The open elements, from the root's parent down: the name and the children of those that are read.
    let mut open: Vec<Option<(String, HashSet<String>)>> = vec![Some((String::new(), HashSet::new()))];
    let mut reader = quick_xml::NsReader::from_str(envelope);
    loop {
        let (namespace, event) = reader
            .read_resolved_event()
            .map_err(|error| Error::Xml(error.to_string()))?;
        let (element, is_empty) = match &event {
            Event::Start(element) => (element, false),
            Event::Empty(element) => (element, true),
            Event::End(_) => {
                open.pop();
                continue;
            }
            Event::DocType(_) => return Err(Error::Xml("a DOCTYPE is not allowed".to_owned())),
            Event::Eof => return Ok(()),
            _ => continue,
        };
        let mut child = None;
        if let Some(Some((parent, siblings))) = open.last_mut() {
            let local = element.local_name();
            let name: &str = local.as_ref();
            if (parent == "Body" || parent == "Filter") && !siblings.is_empty() {
                return Err(Error::Xml(format!("more than one element in {parent}")));
            }
            let mut key = name.to_owned();
            if let Some(expected) = namespaces(parent, name) {
                if !matches!(namespace, ResolveResult::Bound(Namespace(uri)) if expected.contains(&uri)) {
                    return Err(Error::Xml(format!("{name} is not in its namespace")));
                }
                if matches!(name, "Selector" | "Option" | "Filter") {
                    for attribute in element.attributes() {
                        let attribute = attribute.map_err(|error| Error::Xml(error.to_string()))?;
                        let local = attribute.key.local_name();
                        let local: &str = local.as_ref();
                        if attribute.key.prefix().is_some_and(|prefix| !prefix.is_xmlns())
                            && matches!(local, "Name" | "Dialect")
                        {
                            return Err(Error::Xml(format!("{name} is ambiguous")));
                        }
                        if name == "Selector" && local == "Name" {
                            let value = crate::xml::attribute_value(&attribute)?;
                            key = format!("{name} {}", value.to_ascii_uppercase());
                        }
                    }
                }
                // Options may repeat: those of an array do.
                if name != "Option" && siblings.contains(&key) {
                    return Err(Error::Xml(format!("two {key} elements")));
                }
                child = Some((name.to_owned(), HashSet::new()));
            } else if parent.is_empty() {
                return Err(Error::Xml("no s:Envelope".to_owned()));
            }
            siblings.insert(key);
        }
        if !is_empty {
            open.push(child);
        }
    }
}

impl RequestInfo {
    /// Reads the request envelope `envelope`.
    ///
    /// Refuses one that a server could read otherwise: an element it reads that comes twice, or that is not in its
    /// namespace, a DOCTYPE, and a character reference (`&#65;`).
    pub fn parse(envelope: &str) -> Result<Self> {
        let document = envelope;
        let envelope = parse(document)?;
        check(document)?;
        let header = single(&envelope, "Header")?.ok_or_else(|| Error::Xml("no s:Header".to_owned()))?;
        let body = single(&envelope, "Body")?.ok_or_else(|| Error::Xml("no s:Body".to_owned()))?;
        for name in HEADERS_READ {
            single(header, name)?;
        }
        let text = |name: &str| header.child(name).map(|e| e.text.trim().to_owned()).unwrap_or_default();
        let action = text("Action");
        let resource_uri = text("ResourceURI");
        let selectors: Vec<(String, String)> = header
            .child("SelectorSet")
            .map(|set| {
                set.children_named("Selector")
                    .map(|s| {
                        let value = s
                            .child("EndpointReference")
                            .and_then(Reference::from_element)
                            .map_or_else(|| s.text.clone(), |r| r.to_path());
                        (s.attribute("Name").unwrap_or_default().to_owned(), value)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let selector = |wanted: &str| {
            selectors
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.clone())
        };
        let (namespace, class) = if resource_uri == crate::request::CIM_XML_SCHEMA_URI {
            // The definition of a class: the class is a selector, as is its namespace.
            (
                Some(selector("__cimnamespace").unwrap_or_else(|| "root/cimv2".to_owned())),
                selector("ClassName").filter(|class| !class.is_empty()),
            )
        } else if let Some((namespace, class)) = resource_uri
            .strip_prefix(WMI_RESOURCE_PREFIX)
            .and_then(|path| path.rsplit_once('/'))
        {
            (Some(namespace.to_owned()), Some(class.to_owned()))
        } else if let Some(class) = [CIM_RESOURCE_PREFIX, AMT_RESOURCE_PREFIX, IPS_RESOURCE_PREFIX]
            .iter()
            .find_map(|prefix| resource_uri.strip_prefix(prefix))
            .filter(|class| !class.is_empty())
        {
            // WinRM serves the DMTF CIM URI of a class from the `__cimnamespace` selector, root/cimv2 without.
            // The path is read as the target reads it, `<namespace>/<class>` split at its last `/`: a class such
            // as `cimv2/Win32_Process` with `__cimnamespace=root` names Win32_Process in root/cimv2.
            let namespace = selectors
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("__cimnamespace"))
                .map_or_else(|| "root/cimv2".to_owned(), |(_, value)| value.clone());
            let path = format!("{}/{class}", namespace.trim_matches('/'));
            let (namespace, class) = path.rsplit_once('/').unwrap_or(("", &path));
            (Some(namespace.to_owned()), Some(class.to_owned()))
        } else {
            (None, None)
        };
        let operation = match action.as_str() {
            "" if body.child("Identify").is_some() => Operation::Identify,
            action::GET => Operation::Get,
            action::PUT => Operation::Put,
            action::CREATE => Operation::Create,
            action::DELETE => Operation::Delete,
            action::ENUMERATE => Operation::Enumerate,
            action::PULL => Operation::Pull,
            action::RELEASE => Operation::Release,
            action::SUBSCRIBE => Operation::Subscribe,
            action::UNSUBSCRIBE => Operation::Unsubscribe,
            other => match other
                .strip_prefix(resource_uri.as_str())
                .and_then(|m| m.strip_prefix('/'))
            {
                Some(method) if !resource_uri.is_empty() && !method.is_empty() && !method.contains('/') => {
                    Operation::Invoke(method.to_owned())
                }
                _ => Operation::Other,
            },
        };
        let filter = match operation {
            Operation::Enumerate => body.path(&["Enumerate", "Filter"]).map(read_filter),
            Operation::Subscribe => body.path(&["Subscribe", "Filter"]).map(read_filter),
            _ => None,
        };
        let arguments = match &operation {
            Operation::Invoke(method) => body
                .child(&format!("{method}_INPUT"))
                .map(|input| {
                    input
                        .children
                        .iter()
                        .map(|argument| (argument.name.clone(), element_text(argument)))
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        Ok(Self {
            action,
            operation,
            resource_uri,
            namespace,
            class,
            selectors,
            filter,
            arguments,
            options: header
                .child("OptionSet")
                .map(|set| {
                    set.children_named("Option")
                        .map(|o| (o.attribute("Name").unwrap_or_default().to_owned(), o.text.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            message_id: text("MessageID"),
            to: text("To"),
        })
    }

    /// The WMI context of the request ([`wmi_context`] of its options): what the provider gets as its
    /// `IWbemContext`, such as `__ProviderArchitecture`.
    pub fn wmi_context(&self) -> Vec<(String, String)> {
        wmi_context(&self.options)
    }

    /// The WQL text of a query or event subscription.
    pub fn query(&self) -> Option<&str> {
        match &self.filter {
            Some(RequestFilter::Wql(query)) => Some(query),
            _ => None,
        }
    }

    /// The classes the request names, for a filter to decide on: the class of its resource URI (not `*`), the
    /// classes of its WQL query ([`ironwmi_wmio::query_classes`]), and for an association filter the class of
    /// the object and the association and result classes. Without duplicates (compared without case).
    pub fn classes(&self) -> Vec<String> {
        let mut classes: Vec<String> = Vec::new();
        let mut push = |class: &str| {
            if !class.is_empty() && class != "*" && !classes.iter().any(|c| c.eq_ignore_ascii_case(class)) {
                classes.push(class.to_owned());
            }
        };
        if let Some(class) = &self.class {
            push(class);
        }
        match &self.filter {
            Some(RequestFilter::Wql(query)) => {
                for class in ironwmi_wmio::query_classes(query) {
                    push(&class);
                }
            }
            Some(RequestFilter::Association { object, filter, .. }) => {
                // Its resource URI may be the name of the class alone.
                push(object.class_name());
                for class in [&filter.association_class, &filter.result_class].into_iter().flatten() {
                    push(class);
                }
            }
            Some(RequestFilter::Other { .. }) | None => {}
        }
        classes
    }

    /// The classes of [`RequestInfo::classes`]; `None` when the request may name another one, so that a filter refuses
    /// it: a query that cannot be read, a filter in another dialect, or a name that a class cannot have. Empty for a
    /// request that names none, such as a `Pull`, and for a resource that is not WMI's.
    pub fn readable_classes(&self) -> Option<Vec<String>> {
        let readable = match &self.filter {
            Some(RequestFilter::Wql(query)) => ObjectPath::classes_of_query(query).is_some(),
            Some(RequestFilter::Association { object, .. }) => ObjectPath::is_class_name(object.class_name()),
            Some(RequestFilter::Other { .. }) => false,
            None => true,
        };
        let classes = self.classes();
        (readable && classes.iter().all(|class| ObjectPath::is_class_name(class))).then_some(classes)
    }

    /// The value of the selector `name` (ASCII case-insensitive, as WMI key names are).
    pub fn selector(&self, name: &str) -> Option<&str> {
        self.selectors
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The text of `element` and of its descendants, in document order.
fn element_text(element: &Element) -> String {
    let mut text = element.text.clone();
    for child in &element.children {
        text.push_str(&element_text(child));
    }
    text
}

fn read_filter(filter: &Element) -> RequestFilter {
    let dialect = filter.attribute("Dialect").map_or(WQL_DIALECT, str::trim);
    if dialect.eq_ignore_ascii_case(WQL_DIALECT) {
        return RequestFilter::Wql(filter.text.trim().to_owned());
    }
    if dialect == ASSOCIATION_DIALECT {
        for (name, kind) in [
            ("AssociatedInstances", AssociationKind::Associators),
            ("AssociationInstances", AssociationKind::References),
        ] {
            let Some(element) = filter.child(name) else { continue };
            let Some(object) = element.child("Object").and_then(Reference::from_element) else {
                continue;
            };
            let condition = |name: &str| element.child(name).map(|e| e.text.trim().to_owned());
            return RequestFilter::Association {
                kind,
                object,
                filter: AssociationFilter {
                    association_class: condition("AssociationClassName"),
                    role: condition("Role"),
                    result_class: condition("ResultClassName"),
                    result_role: condition("ResultRole"),
                },
            };
        }
    }
    RequestFilter::Other {
        dialect: dialect.to_owned(),
        text: element_text(filter),
    }
}

/// The `w:AccessDenied` fault ([MS-WSMV] 2.2.4.x, `ERROR_ACCESS_DENIED`) a refused request is answered with.
pub fn access_denied(reason: &str) -> Fault {
    Fault {
        code: "s:Sender".to_owned(),
        subcode: Some("w:AccessDenied".to_owned()),
        reason: reason.to_owned(),
        wsman_code: Some(5),
        message: None,
        cim_error: None,
    }
}

/// The envelope of `fault`, in reply to the request whose `a:MessageID` is `relates_to`.
pub fn fault_envelope(relates_to: &str, fault: &Fault) -> String {
    let mut x = format!(
        r#"<s:Envelope xmlns:s="{}" xmlns:a="{}" xmlns:w="{}"><s:Header><a:Action>{}</a:Action><a:MessageID>uuid:{}</a:MessageID><a:To>{}</a:To><a:RelatesTo>{}</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>{}</s:Value>"#,
        ns::SOAP,
        ns::ADDRESSING,
        ns::WSMAN,
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault",
        message_number(relates_to),
        // The client of Windows takes no answer without it.
        ns::ANONYMOUS,
        escape(relates_to),
        escape(&fault.code)
    );
    if let Some(subcode) = &fault.subcode {
        let _ = write!(x, "<s:Subcode><s:Value>{}</s:Value></s:Subcode>", escape(subcode));
    }
    let _ = write!(
        x,
        r#"</s:Code><s:Reason><s:Text xml:lang="en-US">{}</s:Text></s:Reason>"#,
        escape(&fault.reason)
    );
    if let Some(code) = fault.wsman_code {
        let _ = write!(
            x,
            r#"<s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="{code}"><f:Message>{}</f:Message></f:WSManFault></s:Detail>"#,
            escape(fault.message.as_deref().unwrap_or(&fault.reason))
        );
    }
    x.push_str("</s:Fault></s:Body></s:Envelope>");
    x
}

/// A message ID for a reply, derived from the request's (no randomness needed: it only has to differ from
/// it).
fn message_number(relates_to: &str) -> String {
    let hash = relates_to.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
        hash >> 32,
        (hash >> 16) & 0xffff,
        hash & 0xffff,
        (hash >> 48) & 0xffff,
        hash & 0xffff_ffff_ffff
    )
}

/// Replaces the text of the element at `path` (local names below the envelope's root, such as
/// `["Header", "To"]` or `["Body", "Enumerate", "Filter"]`) by `text` (escaped), for a proxy that rewrites a
/// request. At each step the first child of that name is taken, as [`RequestInfo::parse`] reads it, so what
/// was checked is what gets rewritten; comments and CDATA are not mistaken for elements. The element must
/// hold text only. `None` when there is no such element, or when the document is not well-formed up to it.
pub fn replace_text(envelope: &str, path: &[&str], text: &str) -> Option<String> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    fn local(name: &str) -> Option<&str> {
        Some(name.rsplit(':').next().unwrap_or(name))
    }

    if path.is_empty() {
        return None;
    }
    let mut reader = Reader::from_str(envelope);
    let position = |reader: &Reader<&[u8]>| usize::try_from(reader.buffer_position()).ok();
    // The depth below the root of the current element (0: the root), and how many steps of `path` the open
    // elements match.
    let mut depth = 0usize;
    let mut matched = 0usize;
    let mut root_seen = false;
    loop {
        let before = position(&reader)?;
        let event = reader.read_event().ok()?;
        let after = position(&reader)?;
        match event {
            Event::Start(_) if !root_seen => root_seen = true,
            Event::Empty(_) if !root_seen => return None,
            Event::Start(e) => {
                depth += 1;
                if depth == matched + 1 && local(e.name().as_ref())? == path[matched] {
                    matched += 1;
                    if matched == path.len() {
                        // The content runs to the end tag; refused if it holds an element.
                        loop {
                            let end = position(&reader)?;
                            match reader.read_event().ok()? {
                                Event::Start(_) | Event::Empty(_) | Event::Eof => return None,
                                Event::End(_) => {
                                    let mut out = String::with_capacity(envelope.len() + text.len());
                                    out.push_str(envelope.get(..after)?);
                                    out.push_str(&escape(text));
                                    out.push_str(envelope.get(end..)?);
                                    return Some(out);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Event::Empty(e) => {
                if depth == matched && local(e.name().as_ref())? == path[matched] {
                    if matched + 1 != path.len() {
                        // The first element of this step has no children.
                        return None;
                    }
                    let raw = envelope.get(before..after)?;
                    let name = e.name();
                    let qname: &str = name.as_ref();
                    let mut out = String::with_capacity(envelope.len() + text.len() + qname.len() + 3);
                    out.push_str(envelope.get(..before)?);
                    out.push_str(raw.strip_suffix("/>")?.trim_end());
                    let _ = write!(out, ">{}</{qname}>", escape(text));
                    out.push_str(envelope.get(after..)?);
                    return Some(out);
                }
            }
            Event::End(_) => {
                // The first element of a step ended without the next step: as parse reads it, there is none.
                if depth == 0 || depth == matched {
                    return None;
                }
                depth -= 1;
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{self, Settings};
    use crate::{Value, response};

    fn envelope(request: &request::Request) -> String {
        request.envelope(&Settings::new("http://proxy:5985/wsman"), "uuid:42")
    }

    // A policy reading the first of two same-named blocks would judge another request than the server runs.
    // Windows does not read them: a policy would decide on another text than the one the server gets.
    #[test]
    fn character_references_are_refused() {
        let request = |text: &str| {
            envelope(&request::enumerate_wql("root/cimv2", "SELECT * FROM Win32_Share", 1)).replace("Win32_Share", text)
        };
        assert!(RequestInfo::parse(&request("Win32_Share")).is_ok());
        for text in ["Win32_&#83;hare", "Win32_&#x53;hare"] {
            assert!(RequestInfo::parse(&request(text)).is_err(), "{text}");
        }
    }

    #[test]
    fn duplicate_blocks_are_refused() {
        let service = crate::wmi_resource_uri("root\\cimv2", "Win32_Service");
        let get = envelope(&request::get(&service, &[("Name", "WinRM")]));
        let foreign = "<x:Action xmlns:x=\"urn:x\">http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</x:Action>";
        let smuggled = get.replacen("<a:Action", &format!("{foreign}<a:Action"), 1);
        assert!(RequestInfo::parse(&smuggled).is_err());
        let two_headers = get.replacen("<s:Body", "<s:Header/><s:Body", 1);
        assert!(RequestInfo::parse(&two_headers).is_err());
        assert!(RequestInfo::parse(&get).is_ok());
    }

    // Read by its local name, an element or attribute of another namespace could hide the one the server reads.
    #[test]
    fn elements_the_server_does_not_read_are_refused() {
        let good = envelope(&request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Service", 5));
        assert!(RequestInfo::parse(&good).is_ok());
        let decoy = "<x:Filter xmlns:x=\"urn:x\">SELECT * FROM Win32_Share</x:Filter>";
        for hidden in [
            good.replacen("<w:Filter", &format!("{decoy}<w:Filter"), 1),
            good.replacen(
                "<n:Enumerate>",
                &format!("<x:Enumerate xmlns:x=\"urn:x\">{decoy}</x:Enumerate><n:Enumerate>"),
                1,
            ),
            good.replacen("Dialect=", "xmlns:x=\"urn:x\" x:Dialect=\"urn:x\" Dialect=", 1),
            good.replacen("<w:ResourceURI", "<x:ResourceURI xmlns:x=\"urn:x\"", 1)
                .replacen("</w:ResourceURI>", "</x:ResourceURI>", 1),
            format!("<!DOCTYPE x>{good}"),
            format!("{good}{good}"),
        ] {
            assert_ne!(hidden, good);
            assert!(RequestInfo::parse(&hidden).is_err(), "{hidden}");
        }
    }

    // The server takes the last segment of the resource URI, or all of it.
    #[test]
    fn the_object_of_an_association_may_name_only_its_class() {
        let mut object = Reference::new("root\\cimv2", "Win32_Process", &[("Handle", "4")]);
        object.resource_uri = "Win32_Process".to_owned();
        let filter = AssociationFilter::default();
        let request = request::enumerate_associated("root\\cimv2", &object, AssociationKind::References, &filter, 10);
        let info = RequestInfo::parse(&envelope(&request)).unwrap();
        assert_eq!(info.classes(), ["Win32_Process"]);
    }

    // WinRM runs a DMTF CIM URI as the WMI class of the same name: a class policy must see it.
    #[test]
    fn a_dmtf_cim_uri_names_its_class() {
        let uri = format!("{CIM_RESOURCE_PREFIX}Win32_Process");
        let create = RequestInfo::parse(&envelope(&request::invoke(&uri, &[], "Create", &[]))).unwrap();
        assert_eq!(create.classes(), ["Win32_Process"]);
        assert_eq!(create.namespace.as_deref(), Some("root/cimv2"));
        let other = RequestInfo::parse(&envelope(&request::get(
            &uri,
            &[("__cimnamespace", "root/StandardCimv2")],
        )))
        .unwrap();
        assert_eq!(other.namespace.as_deref(), Some("root/StandardCimv2"));
        // Part of the namespace in the URI: the server serves Win32_Process of root/cimv2, which a class policy
        // used not to see (no class).
        let split = RequestInfo::parse(&envelope(&request::get(
            &format!("{CIM_RESOURCE_PREFIX}cimv2/Win32_Process"),
            &[("__cimnamespace", "root"), ("Handle", "4")],
        )))
        .unwrap();
        assert_eq!(split.classes(), ["Win32_Process"]);
        assert_eq!(split.namespace.as_deref(), Some("root/cimv2"));
        // The definition of a class names it in a selector, which a class policy used not to see.
        let schema = RequestInfo::parse(&envelope(&request::get_class("root\\cimv2", "Win32_Process"))).unwrap();
        assert_eq!(schema.classes(), ["Win32_Process"]);
        assert_eq!(schema.namespace.as_deref(), Some("root/cimv2"));
    }

    #[test]
    fn operations() {
        let service = crate::wmi_resource_uri("root\\cimv2", "Win32_Service");
        let get = RequestInfo::parse(&envelope(&request::get(&service, &[("Name", "WinRM")]))).unwrap();
        assert_eq!(get.operation, Operation::Get);
        assert_eq!(get.class.as_deref(), Some("Win32_Service"));
        assert_eq!(get.selector("name"), Some("WinRM"));
        assert_eq!(get.message_id, "uuid:42");
        assert_eq!(get.to, "http://proxy:5985/wsman");
        assert!(get.operation.is_read_only());

        let process = crate::wmi_resource_uri("root\\cimv2", "Win32_Process");
        let invoke = RequestInfo::parse(&envelope(&request::invoke(
            &process,
            &[],
            "Create",
            &[("CommandLine", Value::Text("notepad.exe".into()))],
        )))
        .unwrap();
        assert_eq!(invoke.operation, Operation::Invoke("Create".into()));
        assert_eq!(invoke.arguments, [("CommandLine".to_owned(), "notepad.exe".to_owned())]);
        assert_eq!(invoke.classes(), ["Win32_Process"]);
        assert!(!invoke.operation.is_read_only());

        let environment = crate::wmi_resource_uri("root\\cimv2", "Win32_Environment");
        let delete = RequestInfo::parse(&envelope(&request::delete(
            &environment,
            &[("Name", "X"), ("UserName", "<SYSTEM>")],
        )))
        .unwrap();
        assert_eq!(delete.operation, Operation::Delete);
        assert_eq!(delete.selector("UserName"), Some("<SYSTEM>"));

        let subscribe = RequestInfo::parse(&envelope(&request::subscribe_wql(
            "root\\cimv2",
            "SELECT * FROM __InstanceCreationEvent WITHIN 1",
        )))
        .unwrap();
        assert_eq!(subscribe.operation, Operation::Subscribe);
        assert_eq!(subscribe.classes(), ["__InstanceCreationEvent"]);
        assert_eq!(
            subscribe.query(),
            Some("SELECT * FROM __InstanceCreationEvent WITHIN 1")
        );

        let identify = RequestInfo::parse(&request::identify_envelope()).unwrap();
        assert_eq!(identify.operation, Operation::Identify);
    }

    /// The options of a request, and the WMI context Windows makes of them.
    #[test]
    fn options_and_context() {
        let mut settings = Settings::new("http://proxy:5985/wsman");
        settings.options = vec![
            crate::WsOption::wmi_int("__ProviderArchitecture", 32),
            crate::WsOption::typed("wmiarray:Tags", "a", "xs:string"),
            crate::WsOption::typed("wmiarray:Tags", "b", "xs:string"),
        ];
        let process = crate::wmi_resource_uri("root\\cimv2", "Win32_Process");
        let invoke = request::invoke(&process, &[], "Create", &[]);
        let info = RequestInfo::parse(&invoke.envelope(&settings, "uuid:1")).unwrap();
        assert_eq!(
            info.options[0],
            ("msftwinrm:UsePreciseArrays".to_owned(), "true".to_owned())
        );
        assert_eq!(info.options.len(), 4);
        assert_eq!(
            info.wmi_context(),
            [("__ProviderArchitecture", "32"), ("Tags", "a,b")].map(|(n, v)| (n.to_owned(), v.to_owned()))
        );
        let get = RequestInfo::parse(&envelope(&request::get(&process, &[]))).unwrap();
        assert!(get.options.is_empty() && get.wmi_context().is_empty());
    }

    #[test]
    fn association_filters() {
        let object = Reference::new("root\\cimv2", "Win32_Service", &[("Name", "Winmgmt")]);
        let filter = AssociationFilter {
            association_class: Some("Win32_DependentService".into()),
            role: Some("Dependent".into()),
            ..AssociationFilter::default()
        };
        let request = request::enumerate_associated("root\\cimv2", &object, AssociationKind::Associators, &filter, 10);
        let info = RequestInfo::parse(&envelope(&request)).unwrap();
        assert_eq!(info.classes(), ["Win32_Service", "Win32_DependentService"]);
        let Some(RequestFilter::Association {
            kind,
            object: read,
            filter: conditions,
        }) = info.filter
        else {
            panic!("{:?}", info.filter)
        };
        assert_eq!(kind, AssociationKind::Associators);
        assert_eq!(read.to_path(), object.to_path());
        assert_eq!(conditions, filter);
    }

    #[test]
    fn refusals_and_rewrites() {
        let refusal = fault_envelope("uuid:42", &access_denied("not allowed <here>"));
        let to = parse(&refusal).unwrap();
        assert_eq!(to.path(&["Header", "To"]).unwrap().text, ns::ANONYMOUS);
        let Err(Error::Fault(fault)) = response::body(&refusal) else {
            panic!("not a fault")
        };
        assert_eq!(fault.subcode.as_deref(), Some("w:AccessDenied"));
        assert_eq!(fault.reason, "not allowed <here>");

        let original = envelope(&request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 5));
        let padded = original.replacen(WQL_DIALECT, &format!("{WQL_DIALECT} "), 1);
        assert_eq!(
            RequestInfo::parse(&padded).unwrap().query(),
            Some("SELECT * FROM Win32_Process")
        );
        let filter = ["Body", "Enumerate", "Filter"];
        let rewritten = replace_text(&original, &filter, "SELECT Name FROM Win32_Process WHERE Handle = '4'").unwrap();
        let info = RequestInfo::parse(&rewritten).unwrap();
        assert_eq!(info.query(), Some("SELECT Name FROM Win32_Process WHERE Handle = '4'"));
        let moved = replace_text(&rewritten, &["Header", "To"], "http://server:5985/wsman").unwrap();
        assert_eq!(RequestInfo::parse(&moved).unwrap().to, "http://server:5985/wsman");
        assert_eq!(replace_text(&original, &["Header"], "x"), None, "not text only");
        assert_eq!(replace_text(&original, &["Header", "NoSuchElement"], "x"), None);
        let empty = replace_text("<a><b:OptimizeEnumeration/></a>", &["OptimizeEnumeration"], "1").unwrap();
        assert_eq!(empty, "<a><b:OptimizeEnumeration>1</b:OptimizeEnumeration></a>");

        // A decoy in a comment, in CDATA or in a second Header is not what gets rewritten.
        let decoy = "<s:E><!-- <s:Header><a:To>decoy</a:To></s:Header> --><s:Header><x/><a:To><![CDATA[<a:To>]]>real</a:To></s:Header><s:Header><a:To>second</a:To></s:Header><s:Body/></s:E>";
        let rewritten = replace_text(decoy, &["Header", "To"], "new").unwrap();
        assert_eq!(
            rewritten,
            "<s:E><!-- <s:Header><a:To>decoy</a:To></s:Header> --><s:Header><x/><a:To>new</a:To></s:Header><s:Header><a:To>second</a:To></s:Header><s:Body/></s:E>"
        );
        // Two Headers: refused, as a server could read the other one.
        assert!(RequestInfo::parse(&rewritten).is_err());
        // Only in a later Header: parse reads the first one, which has none.
        assert_eq!(
            replace_text("<E><Header/><Header><To>x</To></Header></E>", &["Header", "To"], "y"),
            None
        );
        assert_eq!(
            replace_text(
                "<E><Header><Y/></Header><Header><To>x</To></Header></E>",
                &["Header", "To"],
                "y"
            ),
            None
        );
    }
}
