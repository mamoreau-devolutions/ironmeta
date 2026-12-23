//! Request envelopes ([MS-WSMV] 3.1.4, DSP0226): WS-Transfer, WS-Enumeration and custom actions (methods).

use core::fmt::Write as _;

use crate::cim::Reference;
use crate::xml::escape;

pub mod ns {
    pub const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
    pub const ADDRESSING: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    pub const WSMAN: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    pub const MS_WSMAN: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd";
    pub const ENUMERATION: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
    pub const TRANSFER: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer";
    pub const EVENTING: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing";
    pub const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
    pub const ANONYMOUS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
    /// WS-Management identity (`wsmid`, DSP0226 11).
    pub const IDENTITY: &str = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd";
}

/// The `Identify` request (DSP0226 11): an envelope with an empty header and no addressing. WinRM answers it
/// without authentication when the HTTP request carries `WSMANIDENTIFY: unauthenticated` ([MS-WSMV]
/// 3.1.4.1.23).
pub fn identify_envelope() -> String {
    format!(
        r#"<s:Envelope xmlns:s="{}" xmlns:wsmid="{}"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"#,
        ns::SOAP,
        ns::IDENTITY
    )
}

pub mod action {
    pub const GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
    pub const PUT: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put";
    pub const CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
    pub const DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
    pub const ENUMERATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
    pub const PULL: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";
    pub const RELEASE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release";
    pub const SUBSCRIBE: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe";
    pub const UNSUBSCRIBE: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Unsubscribe";
    pub const RENEW: &str = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Renew";
}

/// The filter dialect of WQL queries ([MS-WSMV] 2.2.4.15).
pub const WQL_DIALECT: &str = "http://schemas.microsoft.com/wbem/wsman/1/WQL";

/// The resource URI prefix of WMI classes ([MS-WSMV] 2.2.4.40).
pub const WMI_RESOURCE_PREFIX: &str = "http://schemas.microsoft.com/wbem/wsman/1/wmi/";

/// The resource URI of a WMI class: `namespace` with `\` or `/` separators, such as `root\cimv2`. A class of
/// `*` addresses the whole namespace, as WQL enumerations need.
pub fn wmi_resource_uri(namespace: &str, class: &str) -> String {
    let namespace = namespace.replace('\\', "/");
    format!("{WMI_RESOURCE_PREFIX}{}/{class}", namespace.trim_matches('/'))
}

/// One `w:Option` of a `w:OptionSet` ([MS-WSMV] 3.1.4.1.10): a name, a value and an optional XML Schema
/// type (`xs:int`, `xs:boolean`, `xs:string`, ...). For a CIM/WMI resource, Windows adds the options named
/// `wmi:<name>` to the `IWbemContext` of the call under `<name>`, and groups the values of the options named
/// `wmiarray:<name>` into an array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsOption {
    pub name: String,
    pub value: String,
    /// The `Type` attribute, such as `xs:int`.
    pub type_name: Option<String>,
}

impl WsOption {
    /// An option without a type.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            type_name: None,
        }
    }

    /// An option of type `type_name` (`xs:int`, `xs:boolean`, ...).
    pub fn typed(name: impl Into<String>, value: impl Into<String>, type_name: impl Into<String>) -> Self {
        Self {
            type_name: Some(type_name.into()),
            ..Self::new(name, value)
        }
    }

    /// The `wmi:` option for the WMI context property `name` (`__ProviderArchitecture`, say), typed from its
    /// value.
    pub fn wmi_int(name: &str, value: i32) -> Self {
        Self::typed(format!("wmi:{name}"), value.to_string(), "xs:int")
    }

    /// The `wmi:` option for a boolean WMI context property.
    pub fn wmi_bool(name: &str, value: bool) -> Self {
        Self::typed(format!("wmi:{name}"), value.to_string(), "xs:boolean")
    }

    /// The `wmi:` option for a string WMI context property.
    pub fn wmi_string(name: &str, value: impl Into<String>) -> Self {
        Self::typed(format!("wmi:{name}"), value, "xs:string")
    }

    /// The `wmiarray:` options, one for each item, for a WMI context property that is an array of strings, such as the
    /// `LocalPort` of a new `MSFT_NetFirewallRule`.
    pub fn wmi_strings<T: Into<String>>(name: &str, values: impl IntoIterator<Item = T>) -> Vec<Self> {
        let values = values.into_iter();
        values
            .map(|value| Self::typed(format!("wmiarray:{name}"), value, "xs:string"))
            .collect()
    }
}

/// Settings shared by every request of a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The endpoint, such as `http://server:5985/wsman`.
    pub to: String,
    /// `w:MaxEnvelopeSize`, in octets.
    pub max_envelope_size: u32,
    /// `w:OperationTimeout`, in seconds.
    pub operation_timeout: u32,
    /// `w:Locale` and `p:DataLocale`, such as `en-US`.
    pub locale: String,
    /// Options sent with every request, after the request's own (an option of the request wins over one
    /// of the same name here): the WMI context of a session, say.
    pub options: Vec<WsOption>,
    /// Leaves out what only Windows has, for other servers, such as Intel AMT: the languages, and the options whose names
    /// begin with `msftwinrm:`. Leaves out `w:MaxEnvelopeSize` too, whose smallest value differs.
    pub is_standard: bool,
}

impl Settings {
    pub fn new(to: impl Into<String>) -> Self {
        Self {
            to: to.into(),
            max_envelope_size: 512_000,
            operation_timeout: 60,
            locale: "en-US".to_owned(),
            options: Vec::new(),
            is_standard: false,
        }
    }
}

/// The prefix of the DMTF CIM resource URIs of classes.
pub const CIM_RESOURCE_PREFIX: &str = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/";
/// The prefix of the resource URIs of the classes of Intel AMT whose names begin with `AMT_`.
pub const AMT_RESOURCE_PREFIX: &str = "http://intel.com/wbem/wscim/1/amt-schema/1/";
/// The prefix of the resource URIs of the classes of Intel AMT whose names begin with `IPS_`.
pub const IPS_RESOURCE_PREFIX: &str = "http://intel.com/wbem/wscim/1/ips-schema/1/";

/// The resource URI of `class` on a server that is not Windows, such as Intel AMT, by the schema that the name begins
/// with: `CIM_`, `AMT_` or `IPS_`. None for another schema.
pub fn standard_resource_uri(class: &str) -> Option<String> {
    let prefix = match class.split_once('_')?.0 {
        "CIM" => CIM_RESOURCE_PREFIX,
        "AMT" => AMT_RESOURCE_PREFIX,
        "IPS" => IPS_RESOURCE_PREFIX,
        _ => return None,
    };
    Some(format!("{prefix}{class}"))
}

/// One request: header fields and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub resource_uri: String,
    pub action: String,
    /// The selectors (keys) of an instance, by name.
    pub selectors: Vec<(String, String)>,
    /// The selectors whose value is a reference, such as those of an association: servers do not find the instance by the
    /// text of a path.
    pub references: Vec<(String, Reference)>,
    /// The body content (inside `s:Body`), already serialized.
    pub body: String,
    /// The options (`w:OptionSet`) of this request.
    pub options: Vec<WsOption>,
    /// More header elements, already serialized (such as the `wse:Identifier` of a subscription).
    pub headers: Vec<String>,
}

impl Request {
    /// The SOAP envelope, with message ID `message_id` (a `uuid:...` URI, unique per request).
    pub fn envelope(&self, settings: &Settings, message_id: &str) -> String {
        let (size, languages) = if settings.is_standard {
            Default::default()
        } else {
            let locale = escape(&settings.locale);
            (
                format!(
                    r#"<w:MaxEnvelopeSize s:mustUnderstand="true">{}</w:MaxEnvelopeSize>"#,
                    settings.max_envelope_size
                ),
                format!(
                    r#"<w:Locale xml:lang="{locale}" s:mustUnderstand="false"/><p:DataLocale xml:lang="{locale}" s:mustUnderstand="false"/>"#
                ),
            )
        };
        let mut x = String::with_capacity(1024 + self.body.len());
        let _ = write!(
            x,
            concat!(
                r#"<s:Envelope xmlns:s="{soap}" xmlns:a="{addressing}" xmlns:w="{wsman}" xmlns:p="{ms}" "#,
                r#"xmlns:n="{enumeration}" xmlns:xsi="{xsi}"><s:Header>"#,
                r#"<a:To>{to}</a:To>"#,
                r#"<w:ResourceURI s:mustUnderstand="true">{resource}</w:ResourceURI>"#,
                r#"<a:ReplyTo><a:Address s:mustUnderstand="true">{anonymous}</a:Address></a:ReplyTo>"#,
                r#"<a:Action s:mustUnderstand="true">{action}</a:Action>"#,
                r#"{size}<a:MessageID>{id}</a:MessageID>{languages}"#,
                r#"<w:OperationTimeout>PT{timeout}.000S</w:OperationTimeout>"#,
            ),
            soap = ns::SOAP,
            addressing = ns::ADDRESSING,
            wsman = ns::WSMAN,
            ms = ns::MS_WSMAN,
            enumeration = ns::ENUMERATION,
            xsi = ns::XSI,
            to = escape(&settings.to),
            resource = escape(&self.resource_uri),
            anonymous = ns::ANONYMOUS,
            action = escape(&self.action),
            size = size,
            id = escape(message_id),
            languages = languages,
            timeout = settings.operation_timeout,
        );
        if !self.selectors.is_empty() || !self.references.is_empty() {
            x.push_str("<w:SelectorSet>");
            for (name, value) in &self.selectors {
                let _ = write!(
                    x,
                    r#"<w:Selector Name="{}">{}</w:Selector>"#,
                    escape(name),
                    escape(value)
                );
            }
            for (name, reference) in &self.references {
                let _ = write!(
                    x,
                    r#"<w:Selector Name="{}"><a:EndpointReference>{}</a:EndpointReference></w:Selector>"#,
                    escape(name),
                    reference.epr_xml()
                );
            }
            x.push_str("</w:SelectorSet>");
        }
        let shared = settings
            .options
            .iter()
            .filter(|o| !self.options.iter().any(|own| own.name == o.name));
        let options = self.options.iter().chain(shared);
        let mut options = options
            .filter(|o| !settings.is_standard || !o.name.starts_with("msftwinrm:"))
            .peekable();
        if options.peek().is_some() {
            x.push_str(r#"<w:OptionSet s:mustUnderstand="true">"#);
            for option in options {
                let _ = write!(x, r#"<w:Option Name="{}""#, escape(&option.name));
                if let Some(type_name) = &option.type_name {
                    let _ = write!(x, r#" Type="{}""#, escape(type_name));
                }
                let _ = write!(x, ">{}</w:Option>", escape(&option.value));
            }
            x.push_str("</w:OptionSet>");
        }
        for header in &self.headers {
            x.push_str(header);
        }
        x.push_str("</s:Header><s:Body>");
        x.push_str(&self.body);
        x.push_str("</s:Body></s:Envelope>");
        x
    }
}

fn request(resource_uri: &str, action: &str, selectors: &[(&str, &str)], body: String) -> Request {
    Request {
        resource_uri: resource_uri.to_owned(),
        action: action.to_owned(),
        selectors: selectors
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        references: Vec::new(),
        body,
        options: Vec::new(),
        headers: Vec::new(),
    }
}

/// WS-Transfer `Get` of the instance with `selectors` (none for a singleton).
pub fn get(resource_uri: &str, selectors: &[(&str, &str)]) -> Request {
    request(resource_uri, action::GET, selectors, String::new())
}

/// The resource URI of class definitions in CIM-XML ([MS-WSMV] 3.1.4.1.38, DSP0227 15.4).
pub const CIM_XML_SCHEMA_URI: &str = "http://schemas.dmtf.org/wbem/cim-xml/2/cim-schema/2/*";

/// WS-Transfer `Get` of the definition of `class` in `namespace` (`root\\cimv2`), in CIM-XML, with its
/// qualifiers and inherited properties.
pub fn get_class(namespace: &str, class: &str) -> Request {
    let namespace = namespace.replace('\\', "/");
    let mut request = request(
        CIM_XML_SCHEMA_URI,
        action::GET,
        &[("__cimnamespace", namespace.trim_matches('/')), ("ClassName", class)],
        String::new(),
    );
    request.options = vec![
        WsOption::new("IncludeQualifiers", "true"),
        WsOption::new("IncludeInheritedElements", "true"),
    ];
    request
}

/// WS-Transfer `Delete` of the instance with `selectors`.
pub fn delete(resource_uri: &str, selectors: &[(&str, &str)]) -> Request {
    request(resource_uri, action::DELETE, selectors, String::new())
}

/// WS-Transfer `Put`: replaces the instance with `selectors` by `instance` (see [`crate::instance_xml`]).
pub fn put(resource_uri: &str, selectors: &[(&str, &str)], instance: String) -> Request {
    request(resource_uri, action::PUT, selectors, instance)
}

/// WS-Transfer `Create` of `instance` (see [`crate::instance_xml`]).
pub fn create(resource_uri: &str, instance: String) -> Request {
    request(resource_uri, action::CREATE, &[], instance)
}

/// WS-Enumeration `Enumerate` of the WQL query `query` in `namespace`, with the first `max_elements` results
/// in the response (`w:OptimizeEnumeration`).
pub fn enumerate_wql(namespace: &str, query: &str, max_elements: u32) -> Request {
    request(
        &wmi_resource_uri(namespace, "*"),
        action::ENUMERATE,
        &[],
        format!(
            r#"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{max_elements}</w:MaxElements><w:Filter Dialect="{WQL_DIALECT}">{}</w:Filter></n:Enumerate>"#,
            escape(query)
        ),
    )
}

/// The association query dialect of the WS-Management CIM binding (DSP0227 8.2), which WinRM supports on
/// CIM resource URIs ([MS-WSMV] 3.1.4.1.13).
pub const ASSOCIATION_DIALECT: &str = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter";

/// The namespace of the WS-Management CIM binding elements (`wsmb`).
pub const CIM_BINDING: &str = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd";

/// What an association query returns, like WQL `ASSOCIATORS OF` and `REFERENCES OF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationKind {
    /// The instances associated with the object (`wsmb:AssociatedInstances`).
    Associators,
    /// The association instances that refer to the object (`wsmb:AssociationInstances`).
    References,
}

/// The optional conditions of an association query (DSP0227 8.2.1): each one left `None` is not applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssociationFilter {
    /// The association class through which the instances are associated (associators only; for
    /// references, use `result_class`).
    pub association_class: Option<String>,
    /// The role of the object in the association.
    pub role: Option<String>,
    /// The class of the results: the associated class, or for references the association class.
    pub result_class: Option<String>,
    /// The role of the results in the association (associators only).
    pub result_role: Option<String>,
}

/// WS-Enumeration `Enumerate` of the instances associated with `object`, or of the associations that refer
/// to it, in `namespace` (DSP0227 8.2).
pub fn enumerate_associated(
    namespace: &str,
    object: &Reference,
    kind: AssociationKind,
    filter: &AssociationFilter,
    max_elements: u32,
) -> Request {
    let mut conditions = String::new();
    let mut condition = |name: &str, value: &Option<String>| {
        if let Some(value) = value {
            let _ = write!(conditions, "<b:{name}>{}</b:{name}>", escape(value));
        }
    };
    let element = match kind {
        AssociationKind::Associators => {
            condition("AssociationClassName", &filter.association_class);
            condition("Role", &filter.role);
            condition("ResultClassName", &filter.result_class);
            condition("ResultRole", &filter.result_role);
            "AssociatedInstances"
        }
        AssociationKind::References => {
            condition("ResultClassName", &filter.result_class);
            condition("Role", &filter.role);
            "AssociationInstances"
        }
    };
    request(
        &wmi_resource_uri(namespace, "*"),
        action::ENUMERATE,
        &[],
        format!(
            r#"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{max_elements}</w:MaxElements><w:Filter Dialect="{ASSOCIATION_DIALECT}"><b:{element} xmlns:b="{CIM_BINDING}"><b:Object>{}</b:Object>{conditions}</b:{element}></w:Filter></n:Enumerate>"#,
            object.epr_xml()
        ),
    )
}

/// [`enumerate_wql`] in `EnumerateObjectAndEPR` mode (DSP0226 8.7, [MS-WSMV] 3.1.4.1.17): each item also
/// carries the endpoint reference of its instance, in [`crate::Instance::reference`].
pub fn enumerate_wql_with_references(namespace: &str, query: &str, max_elements: u32) -> Request {
    request(
        &wmi_resource_uri(namespace, "*"),
        action::ENUMERATE,
        &[],
        format!(
            r#"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{max_elements}</w:MaxElements><w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode><w:Filter Dialect="{WQL_DIALECT}">{}</w:Filter></n:Enumerate>"#,
            escape(query)
        ),
    )
}

/// What each item of an enumeration holds (DSP0226 8.7, `w:EnumerationMode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EnumerationMode {
    /// The objects.
    #[default]
    Objects,
    /// The objects with their endpoint references (`EnumerateObjectAndEPR`).
    ObjectsAndReferences,
    /// Only the endpoint references (`EnumerateEPR`).
    References,
}

/// The options of an `Enumerate` ([`enumerate_with`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumerateOptions {
    /// The most items per response.
    pub max_elements: u32,
    /// Whether the `EnumerateResponse` already holds the first items (`w:OptimizeEnumeration`), saving a
    /// round trip.
    pub optimize: bool,
    pub mode: EnumerationMode,
    /// A WQL filter; `None` enumerates the class of the resource URI.
    pub wql: Option<String>,
    /// How long the server keeps the enumeration context between pulls (`n:Expires`), in milliseconds. WinRM
    /// refuses it (`w:UnsupportedFeature`).
    pub expires_ms: Option<u32>,
}

impl Default for EnumerateOptions {
    fn default() -> Self {
        Self {
            max_elements: 32,
            optimize: true,
            mode: EnumerationMode::Objects,
            wql: None,
            expires_ms: None,
        }
    }
}

/// An `xs:duration` of `ms` milliseconds: `PT12.345S`.
pub fn duration(ms: u32) -> String {
    format!("PT{}.{:03}S", ms / 1000, ms % 1000)
}

/// Reads an `xs:duration` of days, hours, minutes and seconds (`PT600S`, `P1DT2H`, `PT0.5S`) in
/// milliseconds; `None` for years or months, a negative duration, or invalid text.
pub fn parse_duration(text: &str) -> Option<u64> {
    let text = text.trim().strip_prefix('P')?;
    let (days, time) = match text.split_once('T') {
        Some((days, time)) => (days, time),
        None => (text, ""),
    };
    let mut ms: u64 = 0;
    if !days.is_empty() {
        let days: u64 = days.strip_suffix('D')?.parse().ok()?;
        ms = days.checked_mul(86_400_000)?;
    }
    let mut number = String::new();
    for c in time.chars() {
        let unit: f64 = match c {
            'H' => 3_600_000.0,
            'M' => 60_000.0,
            'S' => 1000.0,
            c if c.is_ascii_digit() || c == '.' => {
                number.push(c);
                continue;
            }
            _ => return None,
        };
        let value: f64 = core::mem::take(&mut number).parse().ok()?;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a non-negative duration, rounded to milliseconds"
        )]
        let part = (value * unit).round() as u64;
        ms = ms.checked_add(part)?;
    }
    (number.is_empty() && (text != "T")).then_some(ms)
}

/// WS-Enumeration `Enumerate` at `resource_uri` with `options`; for a WQL filter, the resource URI is the
/// all-classes one of the namespace (`wmi_resource_uri(namespace, "*")`).
pub fn enumerate_with(resource_uri: &str, options: &EnumerateOptions) -> Request {
    let mut body = String::from("<n:Enumerate>");
    if let Some(ms) = options.expires_ms {
        let _ = write!(body, "<n:Expires>{}</n:Expires>", duration(ms));
    }
    if options.optimize {
        let _ = write!(
            body,
            "<w:OptimizeEnumeration/><w:MaxElements>{}</w:MaxElements>",
            options.max_elements
        );
    }
    match options.mode {
        EnumerationMode::Objects => {}
        EnumerationMode::ObjectsAndReferences => {
            body.push_str("<w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode>");
        }
        EnumerationMode::References => body.push_str("<w:EnumerationMode>EnumerateEPR</w:EnumerationMode>"),
    }
    if let Some(wql) = &options.wql {
        let _ = write!(body, r#"<w:Filter Dialect="{WQL_DIALECT}">{}</w:Filter>"#, escape(wql));
    }
    body.push_str("</n:Enumerate>");
    request(resource_uri, action::ENUMERATE, &[], body)
}

/// WS-Enumeration `Enumerate` of all the instances of the class at `resource_uri`.
pub fn enumerate(resource_uri: &str, max_elements: u32) -> Request {
    request(
        resource_uri,
        action::ENUMERATE,
        &[],
        format!("<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{max_elements}</w:MaxElements></n:Enumerate>"),
    )
}

/// WS-Enumeration `Pull` of up to `max_elements` more results. `resource_uri` is that of the `Enumerate`.
pub fn pull(resource_uri: &str, context: &str, max_elements: u32) -> Request {
    request(
        resource_uri,
        action::PULL,
        &[],
        format!(
            "<n:Pull><n:EnumerationContext>{}</n:EnumerationContext><n:MaxElements>{max_elements}</n:MaxElements></n:Pull>",
            escape(context)
        ),
    )
}

/// The pull delivery mode of WS-Eventing subscriptions (DSP0226 10.2.9.4).
pub const PULL_DELIVERY: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull";

/// WS-Eventing `Subscribe` to the WQL event query `query` in `namespace` (the all-classes resource URI,
/// DSP0227 10.2.1.1), with pull delivery: read the events with [`pull_events`], end with [`unsubscribe`].
pub fn subscribe_wql(namespace: &str, query: &str) -> Request {
    subscribe_wql_expiring(namespace, query, None)
}

/// [`subscribe_wql`] for a subscription that ends after `expires_ms` milliseconds unless renewed
/// ([`renew`]); `None` lets the server choose.
pub fn subscribe_wql_expiring(namespace: &str, query: &str, expires_ms: Option<u32>) -> Request {
    let expires = expires_ms.map_or_else(String::new, |ms| format!("<e:Expires>{}</e:Expires>", duration(ms)));
    request(
        &wmi_resource_uri(namespace, "*"),
        action::SUBSCRIBE,
        &[],
        format!(
            r#"<e:Subscribe xmlns:e="{}"><e:Delivery Mode="{PULL_DELIVERY}"></e:Delivery>{expires}<w:Filter Dialect="{WQL_DIALECT}">{}</w:Filter></e:Subscribe>"#,
            ns::EVENTING,
            escape(query)
        ),
    )
}

/// WS-Eventing `Renew` of a subscription for `expires_ms` more milliseconds, addressed to its subscription
/// manager.
pub fn renew(manager: &crate::response::SubscriptionManager, expires_ms: u32) -> Request {
    let mut request = unsubscribe(manager);
    request.action = action::RENEW.to_owned();
    request.body = format!(
        r#"<e:Renew xmlns:e="{}"><e:Expires>{}</e:Expires></e:Renew>"#,
        ns::EVENTING,
        duration(expires_ms)
    );
    request
}

/// WS-Enumeration `Pull` of the events of a pull-mode subscription: waits at most `max_time_ms`
/// milliseconds for up to `max_elements` events. A `w:TimedOut` fault means no event came.
pub fn pull_events(resource_uri: &str, context: &str, max_elements: u32, max_time_ms: u32) -> Request {
    request(
        resource_uri,
        action::PULL,
        &[],
        format!(
            "<n:Pull><n:EnumerationContext>{}</n:EnumerationContext><n:MaxTime>PT{}.{:03}S</n:MaxTime><n:MaxElements>{max_elements}</n:MaxElements></n:Pull>",
            escape(context),
            max_time_ms / 1000,
            max_time_ms % 1000
        ),
    )
}

/// WS-Eventing `Unsubscribe`, addressed to the subscription manager of a `SubscribeResponse`.
pub fn unsubscribe(manager: &crate::response::SubscriptionManager) -> Request {
    let mut request = request(
        &manager.resource_uri,
        action::UNSUBSCRIBE,
        &[],
        format!(r#"<e:Unsubscribe xmlns:e="{}"/>"#, ns::EVENTING),
    );
    request.selectors = manager.selectors.clone();
    if let Some(identifier) = &manager.identifier {
        request.headers.push(format!(
            r#"<e:Identifier xmlns:e="{}">{}</e:Identifier>"#,
            ns::EVENTING,
            escape(identifier)
        ));
    }
    request
}

/// WS-Enumeration `Release` of an enumeration not read to its end.
pub fn release(resource_uri: &str, context: &str) -> Request {
    request(
        resource_uri,
        action::RELEASE,
        &[],
        format!(
            "<n:Release><n:EnumerationContext>{}</n:EnumerationContext></n:Release>",
            escape(context)
        ),
    )
}

/// The custom action that calls `method` on the class at `resource_uri` (no selectors: a static method) or
/// on one of its instances, with the input parameters `parameters` ([MS-WSMV] 3.1.4.1.32).
pub fn invoke(
    resource_uri: &str,
    selectors: &[(&str, &str)],
    method: &str,
    parameters: &[(&str, crate::cim::Value)],
) -> Request {
    let body = crate::cim::properties_xml(&format!("{method}_INPUT"), resource_uri, parameters);
    let mut request = request(resource_uri, &format!("{resource_uri}/{method}"), selectors, body);
    // Without this option (which PowerShell's CIM cmdlets send), WMI rejects embedded instances in input
    // parameters with "invalid parameter".
    request.options = vec![WsOption::new("msftwinrm:UsePreciseArrays", "true")];
    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    #[test]
    fn envelope_is_well_formed() {
        let settings = Settings::new("http://server:5985/wsman");
        let request = enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Service WHERE Name = 'a<b'", 50);
        assert_eq!(
            request.resource_uri,
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*"
        );
        let envelope = parse(&request.envelope(&settings, "uuid:00000000-0000-0000-0000-000000000001")).unwrap();
        assert_eq!(envelope.path(&["Header", "Action"]).unwrap().text, action::ENUMERATE);
        assert_eq!(
            envelope.path(&["Body", "Enumerate", "Filter"]).unwrap().text,
            "SELECT * FROM Win32_Service WHERE Name = 'a<b'"
        );
        assert_eq!(
            envelope
                .path(&["Body", "Enumerate", "Filter"])
                .unwrap()
                .attribute("Dialect"),
            Some(WQL_DIALECT)
        );

        let get = get(&wmi_resource_uri("root/cimv2", "Win32_Service"), &[("Name", "Winmgmt")]);
        let envelope = parse(&get.envelope(&settings, "uuid:1")).unwrap();
        let selector = envelope.path(&["Header", "SelectorSet", "Selector"]).unwrap();
        assert_eq!(
            (selector.attribute("Name"), selector.text.as_str()),
            (Some("Name"), "Winmgmt")
        );
    }

    /// The options of the settings follow the request's, which win over those of the same name.
    #[test]
    fn shared_options() {
        let mut settings = Settings::new("http://server:5985/wsman");
        settings.options = vec![
            WsOption::wmi_int("__ProviderArchitecture", 32),
            WsOption::new("msftwinrm:UsePreciseArrays", "false"),
        ];
        let request = invoke(&wmi_resource_uri("root/cimv2", "Win32_Process"), &[], "Create", &[]);
        let envelope = parse(&request.envelope(&settings, "uuid:1")).unwrap();
        let options: Vec<_> = envelope
            .path(&["Header", "OptionSet"])
            .unwrap()
            .children_named("Option")
            .map(|o| (o.attribute("Name"), o.attribute("Type"), o.text.as_str()))
            .collect();
        assert_eq!(
            options,
            [
                (Some("msftwinrm:UsePreciseArrays"), None, "true"),
                (Some("wmi:__ProviderArchitecture"), Some("xs:int"), "32"),
            ]
        );
        let plain = get(&wmi_resource_uri("root/cimv2", "Win32_Service"), &[]);
        assert!(
            !plain
                .envelope(&Settings::new("http://s/wsman"), "uuid:2")
                .contains("OptionSet")
        );
    }

    #[test]
    fn durations_and_enumerate_options() {
        assert_eq!(duration(1500), "PT1.500S");
        assert_eq!(parse_duration("PT600S"), Some(600_000));
        assert_eq!(parse_duration("PT1.5S"), Some(1500));
        assert_eq!(parse_duration("P1DT2H3M"), Some(86_400_000 + 7_200_000 + 180_000));
        assert_eq!(parse_duration("P1D"), Some(86_400_000));
        for bad in ["600", "P1Y", "PT", "PT5", "-PT1S"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        let options = EnumerateOptions {
            optimize: false,
            mode: EnumerationMode::References,
            wql: Some("SELECT * FROM A WHERE B < 1".into()),
            expires_ms: Some(30_000),
            ..EnumerateOptions::default()
        };
        let body = enumerate_with(&wmi_resource_uri("root/cimv2", "*"), &options).body;
        assert_eq!(
            body,
            format!(
                "<n:Enumerate><n:Expires>PT30.000S</n:Expires><w:EnumerationMode>EnumerateEPR</w:EnumerationMode>\
                 <w:Filter Dialect=\"{WQL_DIALECT}\">SELECT * FROM A WHERE B &lt; 1</w:Filter></n:Enumerate>"
            )
        );
    }
}
