//! The sans-I/O WS-Management responder: one request envelope in, one response envelope out.

use core::fmt::Write as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ironwmi_wsman::cim::properties_xml;
use ironwmi_wsman::request::{
    ASSOCIATION_DIALECT, CIM_XML_SCHEMA_URI, WMI_RESOURCE_PREFIX, WQL_DIALECT, action, duration, ns, parse_duration,
};
use ironwmi_wsman::xml::{Element, escape, parse};
use ironwmi_wsman::{CimError, Fault, Instance, Reference, Value, wmi_resource_uri};

use crate::repository::{NAMESPACE_CLASS, Repository, normalize};
use crate::wql;

/// The namespace of `WSManFault` details.
const WSMAN_FAULT: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";
/// The namespace of `MSFT_WmiError` instances.
const WMI_ERROR: &str = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/MSFT_WmiError";
/// Some of the codes of WMI ([MS-WMI] 2.2.11).
const WBEM_E_NOT_FOUND: u32 = 0x8004_1002;
const WBEM_E_INVALID_CLASS: u32 = 0x8004_1010;
const WBEM_E_INVALID_QUERY: u32 = 0x8004_1017;
const WBEM_E_INVALID_METHOD: u32 = 0x8004_1055;

/// An enumeration in progress: its remaining items and their resource URI.
struct Enumeration {
    items: Vec<String>,
}

/// An event subscription: its namespace, query and end, from the `e:Expires` of the `Subscribe`.
struct Subscription {
    namespace: String,
    query: wql::Query,
    expires: Instant,
    /// The sequence number of the next event to look at.
    cursor: u64,
}

/// The lifetime of a subscription whose `Subscribe` asks for none, as WinRM answers.
const DEFAULT_SUBSCRIPTION_MS: u32 = 600_000;
/// The longest lifetime granted to a subscription: one day.
const MAX_LIFETIME_MS: u64 = 86_400_000;

/// The lifetime asked for by the `Expires` child of `element`, capped; `Err` for an invalid duration.
fn requested_lifetime(element: &Element) -> Result<Option<u32>, Fault> {
    let Some(expires) = element.child("Expires") else {
        return Ok(None);
    };
    let ms = parse_duration(&expires.text).ok_or_else(|| {
        fault(
            "s:Sender",
            "e:InvalidExpirationTime",
            "The expiration time is not valid.",
            None,
        )
    })?;
    Ok(Some(u32::try_from(ms.min(MAX_LIFETIME_MS)).unwrap_or(u32::MAX)))
}

/// The longest a subscription `Pull` waits for events, whatever its `n:MaxTime`.
const MAX_PULL_WAIT_MS: u64 = 5 * 60 * 1000;
/// The octets of a response envelope around its items (header, enumeration context aside), for
/// `w:MaxEnvelopeSize`.
const ENVELOPE_OVERHEAD: usize = 1536;
/// How often a waiting subscription `Pull` looks for new events.
const EVENT_POLL: Duration = Duration::from_millis(50);

fn deadline(ms: u32) -> Instant {
    Instant::now() + Duration::from_millis(u64::from(ms))
}

fn invalid_context() -> Fault {
    fault(
        "s:Sender",
        "n:InvalidEnumerationContext",
        "The enumeration context supplied in the message is not valid.",
        None,
    )
}

/// Answers request envelopes from a shared [`Repository`]; keeps the enumerations and subscriptions of its
/// connections.
pub struct Responder {
    repository: Arc<Mutex<Repository>>,
    enumerations: HashMap<String, Enumeration>,
    subscriptions: HashMap<String, Subscription>,
    next_id: u64,
    /// The `n:MaxTime` of the last request, a subscription `Pull` that found no event: how long the caller
    /// may wait for one and ask again.
    wait_for_events: Option<Duration>,
    /// The `w:MaxEnvelopeSize` of the request being answered.
    max_envelope_size: Option<usize>,
}

impl core::fmt::Debug for Responder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Responder")
            .field("enumerations", &self.enumerations.len())
            .field("subscriptions", &self.subscriptions.len())
            .finish_non_exhaustive()
    }
}

fn too_large() -> Fault {
    fault(
        "s:Sender",
        "w:EncodingLimit",
        "The response that the WS-Management service computed exceeds the maximum envelope size in the request.",
        None,
    )
}

/// The output of a method, which has to fit in an envelope whole.
fn fitting(output: String, max_envelope_size: Option<usize>) -> Result<String, Fault> {
    match max_envelope_size {
        Some(max) if output.len() > max => Err(too_large()),
        _ => Ok(output),
    }
}

/// The header fields of a request.
struct Header {
    action: String,
    /// The method that the action calls, `<resource URI>/<method>`, with the URI as the client sent it.
    method: Option<String>,
    resource_uri: String,
    message_id: String,
    selectors: Vec<(String, String)>,
    /// The `wse:Identifier` of an `Unsubscribe`.
    identifier: Option<String>,
    /// The options (`w:OptionSet`): name and value.
    options: Vec<(String, String)>,
    /// The `w:MaxEnvelopeSize` of the response, in octets.
    max_envelope_size: Option<usize>,
}

fn fault(code: &str, subcode: &str, reason: &str, wsman_code: Option<u32>) -> Fault {
    Fault {
        code: code.to_owned(),
        subcode: Some(subcode.to_owned()),
        reason: reason.to_owned(),
        wsman_code,
        message: None,
        cim_error: None,
    }
}

/// Selectors must name one instance: those matching several (none, or properties that are not keys) used to
/// pick the first of them for a Get, a Put or a method call, and all of them for a Delete.
fn one_instance(
    repository: &Repository,
    namespace: &str,
    class: &str,
    selectors: &[(String, String)],
) -> Result<(), Fault> {
    if repository.matching(namespace, class, selectors) > 1 {
        return Err(fault(
            "s:Sender",
            "w:InvalidSelectors",
            "the selectors match more than one instance",
            None,
        ));
    }
    Ok(())
}

/// The enumerations, and the subscriptions, a connection may keep open at once.
const MAX_OPEN_OPERATIONS: usize = 256;

/// The fault WinRM answers when a quota of operations is exceeded.
fn quota_limit() -> Fault {
    fault(
        "s:Sender",
        "w:QuotaLimit",
        "too many open enumerations or subscriptions on this connection",
        None,
    )
}

fn not_found(what: &str) -> Fault {
    fault(
        "s:Sender",
        "w:InvalidSelectors",
        &format!("{what} not found"),
        Some(WBEM_E_NOT_FOUND),
    )
}

/// `(namespace, class)` of a WMI resource URI; the class is `*` for WQL enumerations.
fn split_resource_uri(uri: &str) -> Result<(String, String), Fault> {
    uri.strip_prefix(WMI_RESOURCE_PREFIX)
        .and_then(|path| path.rsplit_once('/'))
        .map(|(namespace, class)| (namespace.to_owned(), class.to_owned()))
        .ok_or_else(|| {
            fault(
                "s:Sender",
                "a:DestinationUnreachable",
                "The resource URI is missing or it has an incorrect format.",
                Some(0x8033_8000),
            )
        })
}

/// The fault of WinRM when a class or a namespace does not exist: `status` is a CIM status (DSP0200).
fn missing(subcode: &str, reason: &str, code: u32, status: u16, message: String) -> Fault {
    Fault {
        message: Some(message),
        cim_error: Some(Box::new(CimError {
            status: status.into(),
            message_id: format!("HRESULT {code:#010x}"),
        })),
        ..fault("s:Sender", subcode, reason, Some(code))
    }
}

/// The fault for a resource URI of something that does not exist.
fn unreachable(status: u16, what: &str) -> Fault {
    missing(
        "a:DestinationUnreachable",
        "The WS-Management service cannot process the request. The service cannot find the resource identified by the \
         resource URI and selectors.",
        0x8033_8000,
        status,
        format!("The WS-Management service cannot process the request. {what}"),
    )
}

const INVALID_NAMESPACE: u16 = 3;
const INVALID_CLASS: u16 = 5;

fn check_namespace(repository: &Repository, namespace: &str) -> Result<(), Fault> {
    if repository.has_namespace(namespace) {
        return Ok(());
    }
    let what = format!("The CIM namespace {namespace} is invalid.");
    Err(unreachable(INVALID_NAMESPACE, &what))
}

fn no_class(namespace: &str, class: &str) -> String {
    format!("The class {class} does not exist in the {namespace} namespace.")
}

/// Checks the class of a resource URI, `*` for any.
fn check_class(repository: &Repository, namespace: &str, class: &str) -> Result<(), Fault> {
    check_namespace(repository, namespace)?;
    if class == "*" || repository.has_class(namespace, class) {
        return Ok(());
    }
    Err(unreachable(INVALID_CLASS, &no_class(namespace, class)))
}

/// Checks the class that a query selects from.
fn check_queried(repository: &Repository, namespace: &str, class: &str) -> Result<(), Fault> {
    check_namespace(repository, namespace)?;
    if repository.has_class(namespace, class) {
        return Ok(());
    }
    Err(missing(
        "n:CannotProcessFilter",
        "The data source could not process the filter. The filter might be missing or it might be invalid. Change the filter \
         and try the request again.",
        0x8033_801A,
        INVALID_CLASS,
        "The specified class does not exist in the given namespace.".to_owned(),
    ))
}

fn instance_body(instance: &Instance, resource_uri: &str) -> String {
    let properties: Vec<(&str, Value)> = instance
        .properties
        .iter()
        .map(|(n, v)| (n.as_str(), v.clone()))
        .collect();
    match &instance.class_name {
        Some(class) => properties_xml(class, resource_uri, &properties),
        None => {
            // A projection: `w:XmlFragment`, whose properties are in the class namespace.
            let inner = properties_xml("X", resource_uri, &properties);
            let start = inner.find('>').map_or(0, |i| i + 1);
            let end = inner.rfind("</p:X>").unwrap_or(inner.len());
            format!(
                r#"<w:XmlFragment xmlns:p="{}">{}</w:XmlFragment>"#,
                escape(resource_uri),
                inner.get(start..end).unwrap_or_default()
            )
        }
    }
}

fn enumeration_mode(enumerate: &Element) -> Option<String> {
    enumerate.child("EnumerationMode").map(|m| m.text.trim().to_owned())
}

/// An item of an enumeration in `mode`: `selected`, the properties of `instance` that the query selects, its endpoint
/// reference or both.
fn item(mode: Option<&str>, uri: &str, keys: &[String], instance: &Instance, selected: &Instance) -> String {
    let epr = || {
        format!(
            "<a:EndpointReference>{}</a:EndpointReference>",
            instance_epr(uri, keys, instance)
        )
    };
    match mode {
        Some("EnumerateObjectAndEPR") => format!("<w:Item>{}{}</w:Item>", instance_body(selected, uri), epr()),
        Some("EnumerateEPR") => format!("<w:Item>{}</w:Item>", epr()),
        _ => instance_body(selected, uri),
    }
}

/// The content of the endpoint reference of `instance` (resource URI `uri`): its key properties as
/// selectors, a reference-valued key as a nested endpoint reference (DSP0226 5.1.2.2).
fn instance_epr(uri: &str, keys: &[String], instance: &Instance) -> String {
    let mut x = format!(
        "<a:Address>{}</a:Address><a:ReferenceParameters><w:ResourceURI>{}</w:ResourceURI><w:SelectorSet>",
        Reference::ANONYMOUS,
        escape(uri)
    );
    for key in keys {
        match instance.get(key) {
            Some(Value::Reference(reference)) => {
                let _ = write!(
                    x,
                    r#"<w:Selector Name="{}"><a:EndpointReference>{}</a:EndpointReference></w:Selector>"#,
                    escape(key),
                    reference.epr_xml()
                );
            }
            Some(value) => {
                let text = crate::repository::value_text(value).unwrap_or_default();
                let _ = write!(x, r#"<w:Selector Name="{}">{}</w:Selector>"#, escape(key), escape(text));
            }
            None => {}
        }
    }
    x.push_str("</w:SelectorSet></a:ReferenceParameters>");
    x
}

impl Responder {
    pub fn new(repository: Arc<Mutex<Repository>>) -> Self {
        Self {
            repository,
            enumerations: HashMap::new(),
            subscriptions: HashMap::new(),
            next_id: 1,
            wait_for_events: None,
            max_envelope_size: None,
        }
    }

    /// Answers `request` as [`respond`](Self::respond), but a subscription `Pull` that finds no event waits
    /// for one up to its `n:MaxTime` (DSP0226 10.2.3) instead of timing out at once, which made clients ask
    /// again in a tight loop.
    pub async fn respond_waiting(&mut self, request: &str) -> String {
        let start = tokio::time::Instant::now();
        loop {
            let response = self.respond(request);
            let Some(max) = self.wait_for_events.take() else {
                return response;
            };
            let left = max.saturating_sub(start.elapsed());
            if left.is_zero() {
                return response;
            }
            tokio::time::sleep(left.min(EVENT_POLL)).await;
        }
    }

    fn new_id(&mut self) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("uuid:00000000-0000-0000-0000-{id:012X}")
    }

    /// The response envelope to the request envelope `request`: a result or a SOAP fault.
    pub fn respond(&mut self, request: &str) -> String {
        self.wait_for_events = None;
        if let Some(response) = identify_response(request, true) {
            return response;
        }
        let (header, body) = match parse_request(request) {
            Ok(parsed) => parsed,
            Err(f) => return self.envelope("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", "", &fault_xml(&f)),
        };
        match self.dispatch(&header, &body) {
            Ok(response) => self.envelope(&format!("{}Response", header.action), &header.message_id, &response),
            Err(f) => self.envelope(
                "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault",
                &header.message_id,
                &fault_xml(&f),
            ),
        }
    }

    fn envelope(&mut self, action: &str, relates_to: &str, body: &str) -> String {
        let id = self.new_id();
        format!(
            concat!(
                r#"<s:Envelope xmlns:s="{soap}" xmlns:a="{addressing}" xmlns:w="{wsman}" xmlns:n="{enumeration}" "#,
                r#"xmlns:t="{transfer}" xmlns:e="{eventing}" xmlns:xsi="{xsi}" xml:lang="en-US"><s:Header>"#,
                r#"<a:Action>{action}</a:Action><a:MessageID>{id}</a:MessageID>"#,
                r#"<a:To>{anonymous}</a:To><a:RelatesTo>{relates}</a:RelatesTo></s:Header>"#,
                r#"<s:Body>{body}</s:Body></s:Envelope>"#
            ),
            soap = ns::SOAP,
            addressing = ns::ADDRESSING,
            wsman = ns::WSMAN,
            enumeration = ns::ENUMERATION,
            transfer = ns::TRANSFER,
            eventing = ns::EVENTING,
            xsi = ns::XSI,
            action = escape(action),
            id = id,
            anonymous = ns::ANONYMOUS,
            relates = escape(relates_to),
            body = body,
        )
    }

    fn repository(&self) -> std::sync::MutexGuard<'_, Repository> {
        self.repository.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn dispatch(&mut self, header: &Header, body: &Element) -> Result<String, Fault> {
        self.max_envelope_size = header.max_envelope_size;
        match header.action.as_str() {
            action::GET if header.resource_uri == CIM_XML_SCHEMA_URI => {
                let selector = |name: &str| {
                    header
                        .selectors
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.as_str())
                        .unwrap_or_default()
                };
                let (namespace, class) = (selector("__cimnamespace"), selector("ClassName"));
                let repository = self.repository();
                check_namespace(&repository, namespace)?;
                repository.class_definition(namespace, class).ok_or_else(|| Fault {
                    code: "s:Receiver".to_owned(),
                    ..missing(
                        "w:InternalError",
                        "",
                        WBEM_E_INVALID_CLASS,
                        INVALID_CLASS,
                        format!(
                            "The WS-Management service cannot process the request. {}",
                            no_class(namespace, class)
                        ),
                    )
                })
            }
            action::GET => {
                let (namespace, class) = split_resource_uri(&header.resource_uri)?;
                let repository = self.repository();
                check_class(&repository, &namespace, &class)?;
                if class.eq_ignore_ascii_case(NAMESPACE_CLASS) {
                    return (repository.child_instances(&namespace).iter())
                        .find(|instance| crate::repository::matches(instance, &header.selectors))
                        .map(|instance| instance_body(instance, &header.resource_uri))
                        .ok_or_else(|| not_found(&class));
                }
                one_instance(&repository, &namespace, &class, &header.selectors)?;
                let instance = repository
                    .find(&namespace, &class, &header.selectors)
                    .ok_or_else(|| not_found(&class))?;
                Ok(instance_body(instance, &header.resource_uri))
            }
            action::DELETE => {
                let (namespace, class) = split_resource_uri(&header.resource_uri)?;
                check_class(&self.repository(), &namespace, &class)?;
                // Without selectors every instance of the class would match: name the instance to delete.
                if header.selectors.is_empty() {
                    return Err(fault(
                        "s:Sender",
                        "w:InvalidSelectors",
                        "the instance to delete has no selectors",
                        None,
                    ));
                }
                one_instance(&self.repository(), &namespace, &class, &header.selectors)?;
                if self.repository().remove(&namespace, &class, &header.selectors) {
                    Ok(String::new())
                } else {
                    Err(not_found(&class))
                }
            }
            action::PUT => {
                let (namespace, class) = split_resource_uri(&header.resource_uri)?;
                let update = body
                    .children
                    .first()
                    .map(Instance::from_element)
                    .ok_or_else(|| fault("s:Sender", "w:SchemaValidationError", "empty Put", None))?;
                let mut repository = self.repository();
                check_class(&repository, &namespace, &class)?;
                one_instance(&repository, &namespace, &class, &header.selectors)?;
                let instance = repository
                    .find_mut(&namespace, &class, &header.selectors)
                    .ok_or_else(|| not_found(&class))?;
                for (name, value) in update.properties {
                    match instance
                        .properties
                        .iter_mut()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    {
                        Some((_, existing)) => *existing = value,
                        None => instance.properties.push((name, value)),
                    }
                }
                Ok(instance_body(instance, &header.resource_uri))
            }
            action::CREATE => {
                let (namespace, class) = split_resource_uri(&header.resource_uri)?;
                let mut instance = body
                    .children
                    .first()
                    .map(Instance::from_element)
                    .ok_or_else(|| fault("s:Sender", "w:SchemaValidationError", "empty Create", None))?;
                instance.class_name = Some(class.clone());
                let mut repository = self.repository();
                check_class(&repository, &namespace, &class)?;
                let keys = repository.keys(&namespace, &class).to_vec();
                let selectors = instance
                    .properties
                    .iter()
                    .filter(|(n, _)| keys.is_empty() || keys.iter().any(|k| k.eq_ignore_ascii_case(n)))
                    .filter_map(|(n, v)| Some((n.clone(), crate::repository::key_text(v)?)))
                    .collect::<Vec<_>>();
                // Two instances with the same keys: a Get would see the first only, and a Delete remove both.
                if !selectors.is_empty() && repository.matching(&namespace, &class, &selectors) > 0 {
                    return Err(fault(
                        "s:Sender",
                        "w:AlreadyExists",
                        "an instance with these keys exists",
                        Some(0x8033_8033),
                    ));
                }
                let names: Vec<String> = selectors.into_iter().map(|(name, _)| name).collect();
                let reference = instance_epr(&header.resource_uri, &names, &instance);
                repository.add(&namespace, instance);
                Ok(format!("<t:ResourceCreated>{reference}</t:ResourceCreated>"))
            }
            action::ENUMERATE => self.enumerate(header, body),
            action::PULL => self.pull(body),
            action::RELEASE => {
                let context = body.path(&["EnumerationContext"]).map(|c| c.text.trim().to_owned());
                if let Some(context) = context {
                    self.enumerations.remove(&context);
                    self.subscriptions.remove(&context);
                }
                Ok(String::new())
            }
            action::SUBSCRIBE => self.subscribe(header, body),
            // As WinRM, which keeps a subscription for its `e:Expires` but cannot extend it.
            action::RENEW => Err(fault(
                "s:Receiver",
                "e:UnableToRenew",
                "The WS-Management service cannot renew the event subscription. Create a new subscription.",
                Some(0x8033_8024),
            )),
            action::UNSUBSCRIBE => {
                let identifier = header.identifier.clone().unwrap_or_default();
                if self.subscriptions.remove(&identifier).is_some() {
                    Ok(String::new())
                } else {
                    Err(fault("s:Sender", "e:InvalidMessage", "unknown subscription", None))
                }
            }
            other => match &header.method {
                Some(method) => fitting(self.invoke(header, method, body)?, header.max_envelope_size),
                None => Err(fault(
                    "s:Sender",
                    "a:ActionNotSupported",
                    &format!("the action {other} is not supported"),
                    None,
                )),
            },
        }
    }

    fn enumerate(&mut self, header: &Header, body: &Element) -> Result<String, Fault> {
        let enumerate = body
            .child("Enumerate")
            .ok_or_else(|| fault("s:Sender", "w:SchemaValidationError", "no n:Enumerate", None))?;
        let (namespace, class) = split_resource_uri(&header.resource_uri)?;
        check_class(&self.repository(), &namespace, &class)?;
        let query = match enumerate.child("Filter") {
            Some(filter) if filter.attribute("Dialect").map(str::trim) == Some(ASSOCIATION_DIALECT) => {
                let items = self.associations(&namespace, enumerate, filter)?;
                return self.start_enumeration(enumerate, items);
            }
            Some(filter)
                if filter.attribute("Dialect").map(str::trim) == Some(WQL_DIALECT)
                    && is_association_query(&filter.text) =>
            {
                let query = wql::parse_association(&filter.text).ok_or_else(|| {
                    fault(
                        "s:Sender",
                        "w:CannotProcessFilter",
                        "invalid query",
                        Some(WBEM_E_INVALID_QUERY),
                    )
                })?;
                let items = self.evaluate_associations(&namespace, enumerate, &query)?;
                return self.start_enumeration(enumerate, items);
            }
            Some(filter) => {
                if filter.attribute("Dialect").map(str::trim) != Some(WQL_DIALECT) {
                    return Err(fault(
                        "s:Sender",
                        "w:FilteringRequestedUnavailable",
                        "unknown dialect",
                        None,
                    ));
                }
                wql::parse(filter.text.trim()).ok_or_else(|| {
                    fault(
                        "s:Sender",
                        "w:CannotProcessFilter",
                        "invalid query",
                        Some(WBEM_E_INVALID_QUERY),
                    )
                })?
            }
            None => wql::Query {
                properties: None,
                class,
                filter: None,
            },
        };
        let uri = wmi_resource_uri(&namespace, &query.class);
        let mode = enumeration_mode(enumerate);
        let repository = self.repository();
        let keys = repository.keys(&namespace, &query.class);
        check_queried(&repository, &namespace, &query.class)?;
        let namespaces;
        let instances: Vec<&Instance> = if query.class.eq_ignore_ascii_case(NAMESPACE_CLASS) {
            namespaces = repository.child_instances(&namespace);
            namespaces.iter().collect()
        } else {
            repository.instances(&namespace, &query.class).collect()
        };
        let items: Vec<String> = instances
            .into_iter()
            .filter(|i| query.selects(i))
            .map(|i| item(mode.as_deref(), &uri, keys, i, &query.project(i, keys)))
            .collect();
        drop(repository);
        self.start_enumeration(enumerate, items)
    }

    /// Keeps `items` as a new enumeration and answers the `Enumerate` with its first page (optimized
    /// enumeration) or its context.
    fn start_enumeration(&mut self, enumerate: &Element, items: Vec<String>) -> Result<String, Fault> {
        // As WinRM, which does not let enumeration contexts expire.
        if enumerate.child("Expires").is_some() {
            return Err(fault(
                "s:Sender",
                "w:UnsupportedFeature",
                "The WS-Management service does not support the expiration time.",
                Some(0x8033_8068),
            ));
        }
        // Contexts do not expire, so a client that never pulls nor releases them would grow the map forever.
        if self.enumerations.len() >= MAX_OPEN_OPERATIONS {
            return Err(quota_limit());
        }
        let context = self.new_id();
        self.enumerations.insert(context.clone(), Enumeration { items });
        if enumerate.child("OptimizeEnumeration").is_some() {
            let max = max_elements(enumerate);
            let page = self.page(&context, max)?;
            Ok(format!("<n:EnumerateResponse>{page}</n:EnumerateResponse>"))
        } else {
            Ok(format!(
                "<n:EnumerateResponse><n:EnumerationContext>{context}</n:EnumerationContext></n:EnumerateResponse>"
            ))
        }
    }

    /// An association query (DSP0227 8.2): the association instances of `namespace` with a reference to the
    /// object, or the instances they associate it with.
    fn associations(&mut self, namespace: &str, enumerate: &Element, filter: &Element) -> Result<Vec<String>, Fault> {
        let invalid = |reason: &str| fault("s:Sender", "w:CannotProcessFilter", reason, Some(WBEM_E_INVALID_QUERY));
        let (query, associators) = match (
            filter.child("AssociatedInstances"),
            filter.child("AssociationInstances"),
        ) {
            (Some(query), None) => (query, true),
            (None, Some(query)) => (query, false),
            _ => return Err(invalid("expected one b:AssociatedInstances or b:AssociationInstances")),
        };
        let object = query
            .child("Object")
            .and_then(Reference::from_element)
            .ok_or_else(|| invalid("no valid b:Object"))?;
        let condition = |name: &str| query.child(name).map(|e| e.text.trim().to_owned());
        let association = wql::AssociationQuery {
            associators,
            class: object.class_name().to_owned(),
            selectors: object.selectors.clone(),
            association_class: condition("AssociationClassName").filter(|_| associators),
            result_class: condition("ResultClassName"),
            role: condition("Role"),
            result_role: condition("ResultRole").filter(|_| associators),
        };
        self.evaluate_associations(namespace, enumerate, &association)
    }

    /// The instances an association query returns, as `w:Items` content.
    fn evaluate_associations(
        &mut self,
        namespace: &str,
        enumerate: &Element,
        query: &wql::AssociationQuery,
    ) -> Result<Vec<String>, Fault> {
        let mode = enumeration_mode(enumerate);
        let repository = self.repository();
        check_queried(&repository, namespace, &query.class)?;
        let results = association_results(&repository, namespace, query);
        let items = results.iter().map(|instance| {
            let class = instance.class_name.as_deref().unwrap_or_default();
            let keys = repository.keys(namespace, class);
            item(
                mode.as_deref(),
                &wmi_resource_uri(namespace, class),
                keys,
                instance,
                instance,
            )
        });
        Ok(items.collect())
    }

    /// The next `max` items of the enumeration `context`, with the context or the end of sequence: fewer when
    /// they would not fit in the request's `w:MaxEnvelopeSize` (DSP0226 6.2, as WinRM: a smaller page, not a
    /// fault), which used to be ignored. An item too large for an envelope of its own is a `w:EncodingLimit`
    /// fault, and stays in the enumeration.
    fn page(&mut self, context: &str, max: usize) -> Result<String, Fault> {
        let budget = self
            .max_envelope_size
            .map(|size| size.saturating_sub(ENVELOPE_OVERHEAD + context.len()));
        let Some(enumeration) = self.enumerations.get_mut(context) else {
            return Ok(String::new());
        };
        let mut count = max.min(enumeration.items.len());
        if let Some(budget) = budget {
            let mut used = 0usize;
            let fitting = enumeration
                .items
                .iter()
                .take(count)
                .take_while(|item| {
                    used += item.len();
                    used <= budget
                })
                .count();
            if fitting == 0 && count > 0 {
                return Err(too_large());
            }
            count = fitting;
        }
        let rest = enumeration.items.split_off(count);
        let items = core::mem::replace(&mut enumeration.items, rest);
        let mut x = String::new();
        if enumeration.items.is_empty() {
            self.enumerations.remove(context);
            x.push_str("<w:Items>");
            x.extend(items);
            x.push_str("</w:Items><w:EndOfSequence/>");
        } else {
            let _ = write!(x, "<n:EnumerationContext>{context}</n:EnumerationContext><w:Items>");
            x.extend(items);
            x.push_str("</w:Items>");
        }
        Ok(x)
    }

    /// Ends the subscriptions whose lifetime is over.
    fn drop_expired(&mut self) {
        let now = Instant::now();
        self.subscriptions.retain(|_, s| s.expires > now);
    }

    fn pull(&mut self, body: &Element) -> Result<String, Fault> {
        let pull = body
            .child("Pull")
            .ok_or_else(|| fault("s:Sender", "w:SchemaValidationError", "no n:Pull", None))?;
        let context = pull
            .child("EnumerationContext")
            .map(|c| c.text.trim().to_owned())
            .unwrap_or_default();
        let max = max_elements(pull);
        self.drop_expired();
        let repository = Arc::clone(&self.repository);
        if let Some(subscription) = self.subscriptions.get_mut(&context) {
            let namespace = normalize(&subscription.namespace);
            let query = subscription.query.clone();
            let selected = repository.lock().unwrap_or_else(PoisonError::into_inner).take_events(
                &namespace,
                &query,
                &mut subscription.cursor,
                max,
            );
            if selected.is_empty() {
                self.wait_for_events = pull
                    .child("MaxTime")
                    .and_then(|t| parse_duration(&t.text))
                    .map(|ms| Duration::from_millis(ms.min(MAX_PULL_WAIT_MS)));
                return Err(fault("s:Receiver", "w:TimedOut", "The operation timed out.", None));
            }
            let uri = wmi_resource_uri(&namespace, &query.class);
            let mut x = format!("<n:PullResponse><n:EnumerationContext>{context}</n:EnumerationContext><w:Items>");
            for event in &selected {
                x.push_str(&instance_body(&query.project(event, &[]), &uri));
            }
            x.push_str("</w:Items></n:PullResponse>");
            return Ok(x);
        }
        if !self.enumerations.contains_key(&context) {
            return Err(invalid_context());
        }
        let page = self.page(&context, max)?;
        Ok(format!("<n:PullResponse>{page}</n:PullResponse>"))
    }

    fn subscribe(&mut self, header: &Header, body: &Element) -> Result<String, Fault> {
        let subscribe = body
            .child("Subscribe")
            .ok_or_else(|| fault("s:Sender", "w:SchemaValidationError", "no e:Subscribe", None))?;
        // Only pull mode is served: a push subscriber (events sent to its NotifyTo) used to get a pull
        // subscription and wait for events that never came (WS-Eventing 4.1).
        let mode = subscribe.child("Delivery").and_then(|d| d.attribute("Mode"));
        if mode.is_some_and(|mode| mode.trim() != ironwmi_wsman::request::PULL_DELIVERY) {
            return Err(fault(
                "s:Sender",
                "e:DeliveryModeRequestedUnavailable",
                "only pull delivery is supported",
                None,
            ));
        }
        let (namespace, _) = split_resource_uri(&header.resource_uri)?;
        let filter = subscribe
            .child("Filter")
            .filter(|f| f.attribute("Dialect").map(str::trim) == Some(WQL_DIALECT))
            .ok_or_else(|| {
                fault(
                    "s:Sender",
                    "w:FilteringRequestedUnavailable",
                    "a WQL filter is needed",
                    None,
                )
            })?;
        let query = wql::parse(filter.text.trim()).ok_or_else(|| {
            fault(
                "s:Sender",
                "e:EventSourceUnableToProcess",
                "invalid query",
                Some(WBEM_E_INVALID_QUERY),
            )
        })?;
        let ms = requested_lifetime(subscribe)?.unwrap_or(DEFAULT_SUBSCRIPTION_MS);
        if self.subscriptions.len() >= MAX_OPEN_OPERATIONS {
            return Err(quota_limit());
        }
        let identifier = self.new_id();
        let cursor = self.repository().event_cursor();
        self.subscriptions.insert(
            identifier.clone(),
            Subscription {
                namespace,
                query,
                expires: deadline(ms),
                cursor,
            },
        );
        // As WinRM: the identifier in reference properties, used both for Unsubscribe and as the context.
        Ok(format!(
            concat!(
                "<e:SubscribeResponse><e:SubscriptionManager><a:Address>{anonymous}</a:Address>",
                "<a:ReferenceProperties><e:Identifier>{id}</e:Identifier></a:ReferenceProperties>",
                "</e:SubscriptionManager><e:Expires>{expires}</e:Expires>",
                "<n:EnumerationContext>{id}</n:EnumerationContext></e:SubscribeResponse>"
            ),
            anonymous = ns::ANONYMOUS,
            id = identifier,
            expires = duration(ms)
        ))
    }

    fn invoke(&mut self, header: &Header, method: &str, body: &Element) -> Result<String, Fault> {
        let (namespace, class) = split_resource_uri(&header.resource_uri)?;
        let input = body.children.first().map(Instance::from_element).unwrap_or_default();
        let repository = self.repository();
        check_class(&repository, &namespace, &class)?;
        let handler = repository.method(&namespace, &class, method).ok_or_else(|| {
            fault(
                "s:Sender",
                "w:ActionNotSupported",
                &format!("{class}.{method} is not implemented"),
                Some(WBEM_E_INVALID_METHOD),
            )
        })?;
        let target = if header.selectors.is_empty() {
            None
        } else {
            one_instance(&repository, &namespace, &class, &header.selectors)?;
            let target = repository
                .instances(&namespace, &class)
                .find(|i| crate::repository::matches(i, &header.selectors))
                .ok_or_else(|| not_found(&class))?;
            Some(target)
        };
        let output = handler(target, &input, &ironwmi_wsman::inspect::wmi_context(&header.options))?;
        let output: Vec<(&str, Value)> = output.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
        Ok(properties_xml(
            &format!("{method}_OUTPUT"),
            &header.resource_uri,
            &output,
        ))
    }
}

/// The instances an `ASSOCIATORS OF` (the associated instances) or `REFERENCES OF` (the associations) query
/// selects in `namespace`.
pub(crate) fn association_results(
    repository: &Repository,
    namespace: &str,
    query: &wql::AssociationQuery,
) -> Vec<Instance> {
    let wql::AssociationQuery {
        associators,
        association_class,
        result_class,
        role,
        result_role,
        ..
    } = query;
    let associators = *associators;
    // A single unnamed key (`Class="value"`) is the class's only key.
    let mut selectors = query.selectors.clone();
    if let ([(name, _)], [key]) = (selectors.as_mut_slice(), repository.keys(namespace, &query.class))
        && name.is_empty()
    {
        name.clone_from(key);
    }
    let object = Reference {
        address: String::new(),
        resource_uri: wmi_resource_uri(namespace, &query.class),
        selectors,
    };
    let same = |a: &Option<String>, b: &str| a.as_ref().is_none_or(|a| a.eq_ignore_ascii_case(b));
    let refers_to_object = |reference: &Reference| {
        reference.class_name().eq_ignore_ascii_case(object.class_name())
            && reference.selectors.len() == object.selectors.len()
            && object.selectors.iter().all(|(name, value)| {
                reference
                    .selectors
                    .iter()
                    .any(|(n, v)| n.eq_ignore_ascii_case(name) && v.eq_ignore_ascii_case(value))
            })
    };
    let mut items = Vec::new();
    let mut seen = Vec::new();
    for association in repository.instances_in(namespace) {
        let Some(association_name) = association.class_name.as_deref() else {
            continue;
        };
        // The role through which the association refers to the object.
        let Some((object_role, _)) = association
            .properties
            .iter()
            .find(|(name, value)| matches!(value, Value::Reference(r) if refers_to_object(r)) && same(role, name))
        else {
            continue;
        };
        if !associators {
            if same(result_class, association_name) {
                items.push(association.clone());
            }
            continue;
        }
        if !same(association_class, association_name) {
            continue;
        }
        for (name, value) in &association.properties {
            let Value::Reference(other) = value else { continue };
            if name.eq_ignore_ascii_case(object_role)
                || !same(result_role, name)
                || !same(result_class, other.class_name())
            {
                continue;
            }
            let Some(instance) = repository.find(namespace, other.class_name(), &other.selectors) else {
                continue;
            };
            let path = other.to_path().to_ascii_lowercase();
            if !seen.contains(&path) {
                seen.push(path);
                items.push(instance.clone());
            }
        }
    }
    items
}

/// Whether the WQL text is an `ASSOCIATORS OF` or `REFERENCES OF` query.
pub(crate) fn is_association_query(text: &str) -> bool {
    text.split_whitespace()
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("ASSOCIATORS") || w.eq_ignore_ascii_case("REFERENCES"))
}

fn max_elements(element: &Element) -> usize {
    element
        .child("MaxElements")
        .and_then(|m| m.text.trim().parse().ok())
        .unwrap_or(1)
        .max(1)
}

/// The answer to an `Identify` request (DSP0226 11), or `None` when `request` is something else. As WinRM,
/// the server gives its security profiles (and an OS version) only to an authenticated request.
pub(crate) fn identify_response(request: &str, authenticated: bool) -> Option<String> {
    let envelope = parse(request).ok()?;
    let body = envelope.children.iter().find(|c| c.name == "Body")?;
    body.child("Identify")?;
    let (version, profiles) = if authenticated {
        let profiles: String = ["http", "https"]
            .iter()
            .map(|scheme| {
                format!(
                    "<wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/{scheme}/spnego-kerberos</wsmid:SecurityProfileName>"
                )
            })
            .collect();
        (
            "OS: 10.0.0 SP: 0.0 Stack: 3.0",
            format!("<wsmid:SecurityProfiles>{profiles}</wsmid:SecurityProfiles>"),
        )
    } else {
        ("OS: 0.0.0 SP: 0.0 Stack: 3.0", String::new())
    };
    Some(format!(
        r#"<s:Envelope xmlns:s="{}" xmlns:wsmid="{}"><s:Header/><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>{}</wsmid:ProtocolVersion><wsmid:ProductVendor>ironwmi</wsmid:ProductVendor><wsmid:ProductVersion>{version}</wsmid:ProductVersion>{profiles}</wsmid:IdentifyResponse></s:Body></s:Envelope>"#,
        ns::SOAP,
        ns::IDENTITY,
        ns::WSMAN
    ))
}

fn parse_request(request: &str) -> Result<(Header, Element), Fault> {
    let invalid = |reason: &str| fault("s:Sender", "w:SchemaValidationError", reason, None);
    let envelope = parse(request).map_err(|e| invalid(&e.to_string()))?;
    let mut header = None;
    let mut body = None;
    for child in envelope.children {
        match child.name.as_str() {
            "Header" => header = Some(child),
            "Body" => body = Some(child),
            _ => {}
        }
    }
    let header = header.ok_or_else(|| invalid("no s:Header"))?;
    let body = body.ok_or_else(|| invalid("no s:Body"))?;
    let text = |name: &str| header.child(name).map(|e| e.text.trim().to_owned());
    let action = text("Action").ok_or_else(|| invalid("no a:Action"))?;
    let resource_uri = text("ResourceURI").unwrap_or_default();
    let mut parsed = Header {
        method: action
            .strip_prefix(resource_uri.as_str())
            .and_then(|m| m.strip_prefix('/'))
            .filter(|method| !resource_uri.is_empty() && !method.is_empty())
            .map(str::to_owned),
        action,
        resource_uri,
        message_id: text("MessageID").unwrap_or_default(),
        selectors: header
            .child("SelectorSet")
            .map(|set| {
                set.children_named("Selector")
                    .map(|s| {
                        let reference = s.child("EndpointReference").and_then(Reference::from_element);
                        let value = reference.map_or_else(|| s.text.clone(), |r| r.to_path());
                        (s.attribute("Name").unwrap_or_default().to_owned(), value)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        identifier: text("Identifier"),
        options: header
            .child("OptionSet")
            .map(|set| {
                set.children_named("Option")
                    .map(|o| (o.attribute("Name").unwrap_or_default().to_owned(), o.text.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        max_envelope_size: text("MaxEnvelopeSize").and_then(|t| t.parse().ok()),
    };
    cim_to_wmi(&mut parsed);
    Ok((parsed, body))
}

/// The DMTF CIM resource URI of a class, as Windows' CIM cmdlets send it, with the namespace in the
/// `__cimnamespace` selector (`root/cimv2` without it).
use ironwmi_wsman::request::{AMT_RESOURCE_PREFIX, CIM_RESOURCE_PREFIX, IPS_RESOURCE_PREFIX};

/// The resource of a query, whose text names the class, in the same terms.
const CIM_ALL_CLASSES: &str = "http://schemas.dmtf.org/wbem/wscim/1/*";

/// Makes a DMTF CIM resource URI the WMI one of the same class, as WinRM treats them alike.
fn cim_to_wmi(header: &mut Header) {
    let class = if header.resource_uri == CIM_ALL_CLASSES {
        "*".to_owned()
    } else if let Some(class) = [CIM_RESOURCE_PREFIX, AMT_RESOURCE_PREFIX, IPS_RESOURCE_PREFIX]
        .iter()
        .find_map(|prefix| header.resource_uri.strip_prefix(prefix))
    {
        class.to_owned()
    } else {
        if header.resource_uri.starts_with(WMI_RESOURCE_PREFIX) {
            // The CIM cmdlets send the selector with these URIs too, which have the namespace already.
            header
                .selectors
                .retain(|(n, _)| !n.eq_ignore_ascii_case("__cimnamespace"));
        }
        return;
    };
    let namespace = header
        .selectors
        .iter()
        .position(|(n, _)| n.eq_ignore_ascii_case("__cimnamespace"))
        .map(|i| header.selectors.remove(i).1)
        .unwrap_or_else(|| "root/cimv2".to_owned());
    header.resource_uri = format!("{WMI_RESOURCE_PREFIX}{}/{class}", namespace.trim_matches('/'));
}

fn fault_xml(fault: &Fault) -> String {
    let mut x = format!("<s:Fault><s:Code><s:Value>{}</s:Value>", escape(&fault.code));
    if let Some(subcode) = &fault.subcode {
        let _ = write!(x, "<s:Subcode><s:Value>{}</s:Value></s:Subcode>", escape(subcode));
    }
    let _ = write!(
        x,
        r#"</s:Code><s:Reason><s:Text xml:lang="en-US">{}</s:Text></s:Reason>"#,
        escape(&fault.reason)
    );
    if let Some(cim_error) = &fault.cim_error {
        let message = escape(fault.message.as_deref().unwrap_or(&fault.reason));
        let _ = write!(
            x,
            r#"<s:Detail><p:MSFT_WmiError xmlns:p="{WMI_ERROR}" xmlns:b="http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd" b:IsCIM_Error="true"><p:CIMStatusCode>{}</p:CIMStatusCode><p:Message>{message}</p:Message><p:MessageID>{}</p:MessageID><p:error_Code>{}</p:error_Code><p:error_Type>HRESULT</p:error_Type><p:error_WindowsErrorMessage>{message}</p:error_WindowsErrorMessage></p:MSFT_WmiError></s:Detail>"#,
            cim_error.status,
            escape(&cim_error.message_id),
            fault.wsman_code.unwrap_or_default(),
        );
    } else if let Some(code) = fault.wsman_code {
        let _ = write!(
            x,
            r#"<s:Detail><f:WSManFault xmlns:f="{WSMAN_FAULT}" Code="{code}"><f:Message>{}</f:Message></f:WSManFault></s:Detail>"#,
            escape(fault.message.as_deref().unwrap_or(&fault.reason))
        );
    }
    x.push_str("</s:Fault>");
    x
}

#[cfg(test)]
mod tests {
    use ironwmi_wsman::response::{self, EnumerationPage};
    use ironwmi_wsman::{Error, Settings, request};

    use super::*;

    #[test]
    fn a_dmtf_cim_resource_uri_is_the_wmi_class() {
        let mut header = Header {
            action: String::new(),
            method: None,
            resource_uri: format!("{CIM_RESOURCE_PREFIX}Win32_Process"),
            message_id: String::new(),
            selectors: vec![
                ("__cimnamespace".to_owned(), "root/StandardCimv2".to_owned()),
                ("Handle".to_owned(), "4".to_owned()),
            ],
            identifier: None,
            options: Vec::new(),
            max_envelope_size: None,
        };
        cim_to_wmi(&mut header);
        assert_eq!(
            header.resource_uri,
            format!("{WMI_RESOURCE_PREFIX}root/StandardCimv2/Win32_Process")
        );
        assert_eq!(header.selectors, [("Handle".to_owned(), "4".to_owned())]);
        header.resource_uri = format!("{CIM_RESOURCE_PREFIX}Win32_Service");
        cim_to_wmi(&mut header);
        assert_eq!(
            header.resource_uri,
            format!("{WMI_RESOURCE_PREFIX}root/cimv2/Win32_Service")
        );
        header.resource_uri = CIM_ALL_CLASSES.to_owned();
        cim_to_wmi(&mut header);
        assert_eq!(header.resource_uri, format!("{WMI_RESOURCE_PREFIX}root/cimv2/*"));
        header.selectors.push(("__CimNamespace".to_owned(), "root".to_owned()));
        cim_to_wmi(&mut header);
        assert_eq!(header.resource_uri, format!("{WMI_RESOURCE_PREFIX}root/cimv2/*"));
        assert_eq!(header.selectors, [("Handle".to_owned(), "4".to_owned())]);
    }

    fn settings() -> Settings {
        Settings::new("http://localhost:5985/wsman")
    }

    fn responder() -> Responder {
        let mut repository = Repository::new();
        for (name, pid) in [("System", "4"), ("cmd.exe", "100"), ("notepad.exe", "200")] {
            repository.add(
                "root\\cimv2",
                Instance::new("Win32_Process", "")
                    .with("Name", Value::Text(name.into()))
                    .with("Handle", Value::Text(pid.into())),
            );
        }
        repository.on_method(
            "root/cimv2",
            "Win32_Process",
            "Terminate",
            Box::new(|target, _| {
                assert!(target.is_some());
                Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])
            }),
        );
        Responder::new(Arc::new(Mutex::new(repository)))
    }

    fn send(responder: &mut Responder, request: &request::Request) -> String {
        responder.respond(&request.envelope(&settings(), "uuid:1"))
    }

    // The server rewrites the DMTF URI of a class, and then did not find it in the action any more.
    /// As Windows Server 2025 answers.
    #[test]
    fn classes_and_namespaces_that_do_not_exist() {
        let mut responder = responder();
        let mut ask = |request: &request::Request| {
            let answer = send(&mut responder, request);
            let Err(Error::Fault(fault)) = response::body(&answer) else {
                panic!("{answer}");
            };
            let error = fault.cim_error.expect("a CIM error");
            (error.status, error.message_id, fault.subcode.unwrap_or_default())
        };
        let expected = |status, message_id: &str, subcode: &str| (status, message_id.to_owned(), subcode.to_owned());
        for (namespace, class, status) in [
            ("root/cimv2", "Win32_Nope", 5),
            ("root/nope", "Win32_Nope", 3),
            ("root/nope", "Win32_Process", 3),
        ] {
            let uri = wmi_resource_uri(namespace, class);
            let unreachable = expected(status, "HRESULT 0x80338000", "a:DestinationUnreachable");
            let handle = [("Handle", "4")];
            for request in [
                request::get(&uri, &handle),
                request::enumerate(&uri, 10),
                request::delete(&uri, &handle),
                request::invoke(&uri, &[], "Create", &[]),
            ] {
                assert_eq!(ask(&request), unreachable);
            }
            let query = if status == 5 {
                expected(5, "HRESULT 0x8033801a", "n:CannotProcessFilter")
            } else {
                unreachable
            };
            for wql in [
                format!("SELECT * FROM {class}"),
                format!("ASSOCIATORS OF {{{class}.Handle='4'}}"),
            ] {
                assert_eq!(ask(&request::enumerate_wql(namespace, &wql, 10)), query, "{wql}");
            }
        }
    }

    #[test]
    fn namespaces_are_instances() {
        let mut repository = Repository::new();
        repository.add("root/cimv2/security", Instance::new("Win32_Tpm", ""));
        repository.add(
            "ROOT",
            Instance::new("__NAMESPACE", "").with("Name", Value::Text("CIMV2".into())),
        );
        repository.add(
            "root",
            Instance::new("__NAMESPACE", "").with("Name", Value::Text("empty".into())),
        );
        repository.on_method("root/default", "StdRegProv", "EnumKey", Box::new(|_, _| Ok(Vec::new())));
        let mut responder = Responder::new(Arc::new(Mutex::new(repository)));
        let mut names = |namespace: &str, query: &str| {
            let answer = send(&mut responder, &request::enumerate_wql(namespace, query, 10));
            let page = EnumerationPage::decode(&answer).unwrap_or_else(|error| panic!("{error}: {answer}"));
            let names = page.items.iter().map(|item| item.text("Name").unwrap().to_owned());
            names.collect::<Vec<_>>()
        };
        assert_eq!(
            names("root", "SELECT * FROM __NAMESPACE"),
            ["CIMV2", "empty", "default"]
        );
        assert_eq!(
            names("root", "SELECT Name FROM __Namespace WHERE Name LIKE 'd%'"),
            ["default"]
        );
        assert_eq!(names("root/cimv2", "SELECT Name FROM __NAMESPACE"), ["security"]);
        assert!(names("root/empty", "SELECT Name FROM __NAMESPACE").is_empty());
        let uri = wmi_resource_uri("root/cimv2", "__NAMESPACE");
        let answer = send(&mut responder, &request::get(&uri, &[("Name", "security")]));
        assert_eq!(response::instance(&answer).unwrap().text("Name"), Some("security"));
    }

    #[test]
    fn a_method_through_the_dmtf_uri() {
        let request = request::invoke(
            &format!("{CIM_RESOURCE_PREFIX}Win32_Process"),
            &[("__cimnamespace", "root/cimv2"), ("Handle", "200")],
            "Terminate",
            &[],
        );
        let answer = send(&mut responder(), &request);
        let output = response::method_output(&answer).unwrap_or_else(|error| panic!("{error}: {answer}"));
        assert_eq!(output.text("ReturnValue"), Some("0"));
    }

    /// `wmi:` options become context properties, `wmiarray:` ones arrays (joined by commas); others do not.
    #[test]
    fn options_as_wmi_context() {
        let options = [
            ("wmi:__ProviderArchitecture", "64"),
            ("msftwinrm:UsePreciseArrays", "true"),
            ("wmiarray:Tags", "a"),
            ("wmi:__ProviderArchitecture", "32"),
            ("wmiarray:Tags", "b"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()));
        let context = ironwmi_wsman::inspect::wmi_context(&options);
        assert_eq!(
            context,
            [("Tags", "a,b"), ("__ProviderArchitecture", "32")].map(|(n, v)| (n.to_owned(), v.to_owned()))
        );
    }

    // Contexts never expire: a client opening enumerations without pulling them used to grow the map forever.
    #[test]
    fn open_enumerations_are_bounded() {
        let mut r = responder();
        let enumerate = request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 1);
        for _ in 0..MAX_OPEN_OPERATIONS {
            assert!(!send(&mut r, &enumerate).contains("QuotaLimit"));
        }
        assert!(send(&mut r, &enumerate).contains("QuotaLimit"));
        assert_eq!(r.enumerations.len(), MAX_OPEN_OPERATIONS);
    }

    // Without selectors every instance of the class matched, and all were deleted.
    #[test]
    fn a_delete_without_selectors_is_refused() {
        let mut r = responder();
        let uri = wmi_resource_uri("root\\cimv2", "Win32_Process");
        let answer = send(&mut r, &request::delete(&uri, &[]));
        assert!(answer.contains("InvalidSelectors"), "{answer}");
        let page = EnumerationPage::decode(&send(
            &mut r,
            &request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 10),
        ))
        .unwrap();
        assert_eq!(page.items.len(), 3);
    }

    // A subscription Pull with no event timed out at once whatever its MaxTime, so clients asked in a loop.
    #[tokio::test]
    async fn a_pull_waits_for_events_up_to_its_max_time() {
        let mut r = responder();
        let answer = send(&mut r, &request::subscribe_wql("root\\cimv2", "SELECT * FROM Event"));
        let context = answer
            .split_once("<n:EnumerationContext>")
            .and_then(|(_, rest)| rest.split_once('<'))
            .map(|(context, _)| context.to_owned())
            .expect(&answer);
        let uri = wmi_resource_uri("root\\cimv2", "Event");
        let settings = settings();

        // No event within MaxTime: timed out, after MaxTime.
        let start = Instant::now();
        let pull = request::pull_events(&uri, &context, 10, 300).envelope(&settings, "uuid:2");
        let answer = r.respond_waiting(&pull).await;
        assert!(answer.contains("TimedOut"), "{answer}");
        assert!(start.elapsed() >= Duration::from_millis(250), "{:?}", start.elapsed());

        // An event raised while the Pull waits: delivered by that Pull.
        let repository = Arc::clone(&r.repository);
        let raise = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            repository.lock().unwrap().raise_event(
                "root\\cimv2",
                Instance::new("Event", "").with("N", Value::Text("1".into())),
            );
        });
        let pull = request::pull_events(&uri, &context, 10, 10_000).envelope(&settings, "uuid:3");
        let answer = r.respond_waiting(&pull).await;
        raise.await.unwrap();
        assert!(answer.contains("<w:Items>"), "{answer}");
        assert!(!answer.contains("Fault"), "{answer}");
    }

    // MaxEnvelopeSize was ignored: an optimized enumeration or a Pull answered MaxElements items whatever
    // their size.
    #[test]
    fn pages_fit_in_the_max_envelope_size() {
        let mut r = responder();
        for i in 0..20 {
            r.repository().add(
                "root\\cimv2",
                Instance::new("Big", "")
                    .with("N", Value::Text(i.to_string()))
                    .with("Data", Value::Text("x".repeat(2000))),
            );
        }
        let mut settings = settings();
        settings.max_envelope_size = 8192;
        let mut response =
            r.respond(&request::enumerate_wql("root\\cimv2", "SELECT * FROM Big", 100).envelope(&settings, "uuid:1"));
        let uri = wmi_resource_uri("root\\cimv2", "Big");
        let mut seen = 0;
        loop {
            assert!(response.len() <= 8192, "{} octets", response.len());
            let page = EnumerationPage::decode(&response).unwrap();
            assert!(page.items.len() < 20);
            seen += page.items.len();
            let Some(context) = page.context else { break };
            response = r.respond(&request::pull(&uri, &context, 100).envelope(&settings, "uuid:2"));
        }
        assert_eq!(seen, 20);

        // An item larger than the envelope: a fault, not a truncated response.
        r.repository().add(
            "root\\cimv2",
            Instance::new("Huge", "").with("Data", Value::Text("x".repeat(10_000))),
        );
        let response =
            r.respond(&request::enumerate_wql("root\\cimv2", "SELECT * FROM Huge", 100).envelope(&settings, "uuid:3"));
        assert!(response.contains("w:EncodingLimit"), "{response}");
    }

    // A push subscription used to be taken for a pull one.
    #[test]
    fn push_delivery_is_refused() {
        let mut r = responder();
        let pull = request::subscribe_wql("root\\cimv2", "SELECT * FROM __InstanceCreationEvent WITHIN 1");
        let mut push = pull.clone();
        push.body = push.body.replace(
            request::PULL_DELIVERY,
            "http://schemas.xmlsoap.org/ws/2004/08/eventing/DeliveryModes/Push",
        );
        assert_ne!(push.body, pull.body);
        let answer = send(&mut r, &push);
        assert!(answer.contains("DeliveryModeRequestedUnavailable"), "{answer}");
        assert!(r.subscriptions.is_empty());
        assert!(!send(&mut r, &pull).contains("Fault"));
    }

    // Selectors that match several instances picked the first for a Put, and deleted all of them.
    #[test]
    fn selectors_must_name_one_instance() {
        let mut r = responder();
        let uri = wmi_resource_uri("root\\cimv2", "Win32_Process");
        let renamed = ironwmi_wsman::instance_xml("Win32_Process", &uri, &[("Name", Value::Text("renamed".into()))]);
        let answer = send(&mut r, &request::put(&uri, &[], renamed));
        assert!(answer.contains("InvalidSelectors"), "{answer}");
        r.repository().add(
            "root\\cimv2",
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text("cmd.exe".into()))
                .with("Handle", Value::Text("300".into())),
        );
        let answer = send(&mut r, &request::delete(&uri, &[("Name", "cmd.exe")]));
        assert!(answer.contains("InvalidSelectors"), "{answer}");
        let page = EnumerationPage::decode(&send(
            &mut r,
            &request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 10),
        ))
        .unwrap();
        assert_eq!(page.items.len(), 4, "nothing renamed or deleted");
        assert!(page.items.iter().all(|i| i.text("Name") != Some("renamed")));
        // A Create of the keys of an instance that exists is refused.
        let process = ironwmi_wsman::instance_xml(
            "Win32_Process",
            &uri,
            &[
                ("Name", Value::Text("again".into())),
                ("Handle", Value::Text("4".into())),
            ],
        );
        r.repository().set_keys("root\\cimv2", "Win32_Process", &["Handle"]);
        let answer = send(&mut r, &request::create(&uri, process));
        assert!(answer.contains("AlreadyExists"), "{answer}");
        // Naming one is fine.
        assert!(!send(&mut r, &request::delete(&uri, &[("Handle", "300")])).contains("Fault"));
    }

    #[test]
    fn enumerate_pull_get_invoke_delete() {
        let mut r = responder();
        let page = EnumerationPage::decode(&send(
            &mut r,
            &request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 2),
        ))
        .unwrap();
        assert_eq!(page.items.len(), 2);
        let context = page.context.unwrap();
        let uri = wmi_resource_uri("root\\cimv2", "*");
        let last = EnumerationPage::decode(&send(&mut r, &request::pull(&uri, &context, 2))).unwrap();
        assert_eq!(last.items.len(), 1);
        assert!(last.context.is_none());

        let fragment = EnumerationPage::decode(&send(
            &mut r,
            &request::enumerate_wql(
                "root\\cimv2",
                "SELECT Handle FROM Win32_Process WHERE Name = 'CMD.EXE'",
                10,
            ),
        ))
        .unwrap();
        assert_eq!(fragment.items.len(), 1);
        assert_eq!(fragment.items[0].class_name, None);
        assert_eq!(fragment.items[0].text("Handle"), Some("100"));

        let class_uri = wmi_resource_uri("root\\cimv2", "Win32_Process");
        let got = response::instance(&send(&mut r, &request::get(&class_uri, &[("Handle", "200")]))).unwrap();
        assert_eq!(got.text("Name"), Some("notepad.exe"));
        let output = response::method_output(&send(
            &mut r,
            &request::invoke(&class_uri, &[("Handle", "200")], "Terminate", &[]),
        ))
        .unwrap();
        assert_eq!(output.text("ReturnValue"), Some("0"));
        response::body(&send(&mut r, &request::delete(&class_uri, &[("Handle", "200")]))).unwrap();
        let missing = response::instance(&send(&mut r, &request::get(&class_uri, &[("Handle", "200")])));
        let Err(Error::Fault(fault)) = missing else {
            panic!("{missing:?}")
        };
        assert_eq!(fault.wsman_code, Some(WBEM_E_NOT_FOUND));
        let unknown = response::method_output(&send(&mut r, &request::invoke(&class_uri, &[], "Create", &[])));
        assert!(matches!(unknown, Err(Error::Fault(_))));
    }
}
