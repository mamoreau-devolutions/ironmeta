//! Request envelopes ([MS-WSMV] 3.1.4, DSP0226): WS-Transfer, WS-Enumeration and custom actions (methods).

use core::fmt::Write as _;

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
}

impl Settings {
    pub fn new(to: impl Into<String>) -> Self {
        Self {
            to: to.into(),
            max_envelope_size: 512_000,
            operation_timeout: 60,
            locale: "en-US".to_owned(),
        }
    }
}

/// One request: header fields and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub resource_uri: String,
    pub action: String,
    /// The selectors (keys) of an instance, by name.
    pub selectors: Vec<(String, String)>,
    /// The body content (inside `s:Body`), already serialized.
    pub body: String,
    /// The options (`w:OptionSet`), by name.
    pub options: Vec<(String, String)>,
    /// More header elements, already serialized (such as the `wse:Identifier` of a subscription).
    pub headers: Vec<String>,
}

impl Request {
    /// The SOAP envelope, with message ID `message_id` (a `uuid:...` URI, unique per request).
    pub fn envelope(&self, settings: &Settings, message_id: &str) -> String {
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
                r#"<w:MaxEnvelopeSize s:mustUnderstand="true">{max}</w:MaxEnvelopeSize>"#,
                r#"<a:MessageID>{id}</a:MessageID>"#,
                r#"<w:Locale xml:lang="{locale}" s:mustUnderstand="false"/>"#,
                r#"<p:DataLocale xml:lang="{locale}" s:mustUnderstand="false"/>"#,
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
            max = settings.max_envelope_size,
            id = escape(message_id),
            locale = escape(&settings.locale),
            timeout = settings.operation_timeout,
        );
        if !self.selectors.is_empty() {
            x.push_str("<w:SelectorSet>");
            for (name, value) in &self.selectors {
                let _ = write!(
                    x,
                    r#"<w:Selector Name="{}">{}</w:Selector>"#,
                    escape(name),
                    escape(value)
                );
            }
            x.push_str("</w:SelectorSet>");
        }
        if !self.options.is_empty() {
            x.push_str(r#"<w:OptionSet s:mustUnderstand="true">"#);
            for (name, value) in &self.options {
                let _ = write!(x, r#"<w:Option Name="{}">{}</w:Option>"#, escape(name), escape(value));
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
        ("IncludeQualifiers".to_owned(), "true".to_owned()),
        ("IncludeInheritedElements".to_owned(), "true".to_owned()),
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
    request(
        &wmi_resource_uri(namespace, "*"),
        action::SUBSCRIBE,
        &[],
        format!(
            r#"<e:Subscribe xmlns:e="{}"><e:Delivery Mode="{PULL_DELIVERY}"></e:Delivery><w:Filter Dialect="{WQL_DIALECT}">{}</w:Filter></e:Subscribe>"#,
            ns::EVENTING,
            escape(query)
        ),
    )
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
    request.options = vec![("msftwinrm:UsePreciseArrays".to_owned(), "true".to_owned())];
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
}
