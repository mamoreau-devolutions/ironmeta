//! Response envelopes: faults, WS-Transfer, WS-Enumeration and method outputs.

use crate::cim::{Instance, Reference};
use crate::error::{Error, Fault, Result};
use crate::xml::{Element, parse};

/// The `s:Body` of a response; a SOAP fault becomes [`Error::Fault`].
pub fn body(document: &str) -> Result<Element> {
    let envelope = parse(document)?;
    if envelope.name != "Envelope" {
        return Err(Error::Protocol(format!("expected s:Envelope, got {}", envelope.name)));
    }
    let body = envelope
        .children
        .into_iter()
        .find(|c| c.name == "Body")
        .ok_or_else(|| Error::Protocol("no s:Body".into()))?;
    if let Some(fault) = body.child("Fault") {
        return Err(Error::Fault(parse_fault(fault)));
    }
    Ok(body)
}

fn deep_text(element: &Element) -> String {
    let mut text = element.text.clone();
    for child in &element.children {
        text.push_str(&deep_text(child));
    }
    text
}

fn parse_fault(fault: &Element) -> Fault {
    let text = |path: &[&str]| fault.path(path).map(|e| e.text.trim().to_owned());
    let detail = fault.child("Detail");
    let wsman = detail.and_then(|d| d.child("WSManFault"));
    let wmi_error = detail.and_then(|d| d.child("MSFT_WmiError"));
    Fault {
        code: text(&["Code", "Value"]).unwrap_or_default(),
        subcode: text(&["Code", "Subcode", "Value"]),
        reason: text(&["Reason", "Text"]).unwrap_or_default(),
        wsman_code: wsman.and_then(|w| w.attribute("Code")).and_then(|code| {
            code.strip_prefix("0x")
                .map_or_else(|| code.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
        }),
        message: wsman
            .and_then(|w| w.child("Message"))
            .map(deep_text)
            .or_else(|| wmi_error.and_then(|e| e.child("Message")).map(|m| m.text.clone()))
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty()),
    }
}

fn first_child(body: &Element, what: &str) -> Result<Instance> {
    body.children
        .first()
        .map(Instance::from_element)
        .ok_or_else(|| Error::Protocol(format!("empty {what} response")))
}

/// The instance of a `Get` or `Put` response.
pub fn instance(document: &str) -> Result<Instance> {
    first_child(&body(document)?, "Get")
}

/// The output parameters of a method call (`Method_OUTPUT`).
pub fn method_output(document: &str) -> Result<Instance> {
    first_child(&body(document)?, "method")
}

/// The reference of the instance made by a `Create` (`t:ResourceCreated`).
pub fn created(document: &str) -> Result<Reference> {
    let body = body(document)?;
    body.child("ResourceCreated")
        .and_then(Reference::from_element)
        .ok_or_else(|| Error::Protocol("Create response without t:ResourceCreated".into()))
}

/// A page of an enumeration: the response of `Enumerate` (optimized) or `Pull`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnumerationPage {
    pub items: Vec<Instance>,
    /// The context for the next `Pull`; `None` once the enumeration ended.
    pub context: Option<String>,
}

impl EnumerationPage {
    pub fn decode(document: &str) -> Result<Self> {
        let body = body(document)?;
        let response = body
            .children
            .iter()
            .find(|c| matches!(c.name.as_str(), "EnumerateResponse" | "PullResponse"))
            .ok_or_else(|| Error::Protocol("expected EnumerateResponse or PullResponse".into()))?;
        let ended = response.child("EndOfSequence").is_some();
        let items = response
            .child("Items")
            .map(|items| items.children.iter().map(Instance::from_element).collect())
            .unwrap_or_default();
        let context = response
            .child("EnumerationContext")
            .map(|c| c.text.trim().to_owned())
            .filter(|c| !ended && !c.is_empty());
        Ok(Self { items, context })
    }
}

/// The subscription manager of a subscription (`wse:SubscriptionManager`), to address `Unsubscribe` to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionManager {
    pub address: String,
    pub resource_uri: String,
    pub selectors: Vec<(String, String)>,
    /// The `wse:Identifier` reference parameter.
    pub identifier: Option<String>,
}

/// The response of a pull-mode `Subscribe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subscription {
    pub manager: SubscriptionManager,
    /// The enumeration context to pull the events with.
    pub context: String,
}

impl Subscription {
    pub fn decode(document: &str) -> Result<Self> {
        let body = body(document)?;
        let response = body
            .child("SubscribeResponse")
            .ok_or_else(|| Error::Protocol("expected SubscribeResponse".into()))?;
        let manager = response
            .child("SubscriptionManager")
            .ok_or_else(|| Error::Protocol("SubscribeResponse without SubscriptionManager".into()))?;
        // WS-Addressing 2004/08 has both reference parameters and reference properties.
        let parameters = manager
            .child("ReferenceParameters")
            .or_else(|| manager.child("ReferenceProperties"));
        let context = response
            .child("EnumerationContext")
            .map(|c| c.text.trim().to_owned())
            .ok_or_else(|| Error::Protocol("pull-mode SubscribeResponse without EnumerationContext".into()))?;
        Ok(Self {
            manager: SubscriptionManager {
                address: manager
                    .child("Address")
                    .map(|a| a.text.trim().to_owned())
                    .unwrap_or_default(),
                resource_uri: parameters
                    .and_then(|p| p.child("ResourceURI"))
                    .map(|r| r.text.trim().to_owned())
                    .unwrap_or_default(),
                selectors: parameters
                    .and_then(|p| p.child("SelectorSet"))
                    .map(|set| {
                        set.children_named("Selector")
                            .map(|s| (s.attribute("Name").unwrap_or_default().to_owned(), s.text.clone()))
                            .collect()
                    })
                    .unwrap_or_default(),
                identifier: [
                    manager.child("ReferenceParameters"),
                    manager.child("ReferenceProperties"),
                ]
                .into_iter()
                .flatten()
                .find_map(|p| p.child("Identifier"))
                .map(|i| i.text.trim().to_owned()),
            },
            context,
        })
    }
}

/// The events of a `Pull` on a subscription; a `w:TimedOut` fault gives no event. The enumeration context
/// may change: pull next with the returned one.
pub fn events(document: &str, context: &str) -> Result<EnumerationPage> {
    match EnumerationPage::decode(document) {
        Ok(page) => Ok(page),
        Err(Error::Fault(fault)) if fault.subcode.as_deref().is_some_and(|s| s.ends_with("TimedOut")) => {
            Ok(EnumerationPage {
                items: Vec::new(),
                context: Some(context.to_owned()),
            })
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENVELOPE: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="a" xmlns:w="w" xmlns:n="n"><s:Header/><s:Body>"#;

    #[test]
    fn enumeration_pages() {
        let doc = format!(
            r#"{ENVELOPE}<n:EnumerateResponse><n:EnumerationContext>uuid:C1</n:EnumerationContext><w:Items><p:Win32_OperatingSystem xmlns:p="u"><p:Caption>Windows</p:Caption></p:Win32_OperatingSystem></w:Items></n:EnumerateResponse></s:Body></s:Envelope>"#
        );
        let page = EnumerationPage::decode(&doc).unwrap();
        assert_eq!(page.context.as_deref(), Some("uuid:C1"));
        assert_eq!(page.items[0].text("Caption"), Some("Windows"));

        let doc = format!(
            r#"{ENVELOPE}<n:PullResponse><n:Items><w:XmlFragment><Name>a</Name></w:XmlFragment></n:Items><n:EndOfSequence/></n:PullResponse></s:Body></s:Envelope>"#
        );
        let page = EnumerationPage::decode(&doc).unwrap();
        assert_eq!(page.context, None);
        assert_eq!(page.items[0].class_name, None);
        assert_eq!(page.items[0].text("Name"), Some("a"));
    }

    #[test]
    fn subscriptions() {
        let doc = format!(
            r#"{ENVELOPE}<e:SubscribeResponse xmlns:e="e"><e:SubscriptionManager><a:Address>http://h:5985/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*</w:ResourceURI><e:Identifier>uuid:S1</e:Identifier></a:ReferenceParameters></e:SubscriptionManager><e:Expires>PT600S</e:Expires><n:EnumerationContext>uuid:C9</n:EnumerationContext></e:SubscribeResponse></s:Body></s:Envelope>"#
        );
        let subscription = Subscription::decode(&doc).unwrap();
        assert_eq!(subscription.context, "uuid:C9");
        assert_eq!(subscription.manager.identifier.as_deref(), Some("uuid:S1"));
        let request = crate::request::unsubscribe(&subscription.manager);
        let envelope = parse(&request.envelope(&crate::Settings::new("http://h:5985/wsman"), "uuid:1")).unwrap();
        assert_eq!(envelope.path(&["Header", "Identifier"]).unwrap().text, "uuid:S1");

        let timed_out = format!(
            r#"{ENVELOPE}<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text>timed out</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#
        );
        let page = events(&timed_out, "uuid:C9").unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.context.as_deref(), Some("uuid:C9"));
    }

    #[test]
    fn faults() {
        let doc = format!(
            r#"{ENVELOPE}<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:InvalidSelectors</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">The selectors are invalid.</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="f" Code="2150858843" Machine="m"><f:Message><f:ProviderFault>Not found </f:ProviderFault></f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>"#
        );
        let Err(Error::Fault(fault)) = body(&doc) else { panic!() };
        assert_eq!(fault.code, "s:Sender");
        assert_eq!(fault.subcode.as_deref(), Some("w:InvalidSelectors"));
        assert_eq!(fault.wsman_code, Some(2_150_858_843));
        assert_eq!(fault.message.as_deref(), Some("Not found"));
    }
}
