//! Response envelopes: faults, WS-Transfer, WS-Enumeration and method outputs.

use crate::cim::{Instance, Reference};
use crate::error::{CimError, Error, Fault, Result};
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

/// An `IdentifyResponse` (DSP0226 11): what the WS-Management service is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The supported protocol versions, such as `http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd`.
    pub protocol_versions: Vec<String>,
    /// `Microsoft Corporation` for WinRM.
    pub product_vendor: String,
    /// For WinRM `OS: 10.0.20348 SP: 0.0 Stack: 3.0` (`OS: 0.0.0 SP: 0.0 Stack: 3.0` unauthenticated).
    pub product_version: String,
    /// The enabled security profiles, such as `.../secprofile/http/spnego-kerberos`; WinRM gives them only
    /// to an authenticated request.
    pub security_profiles: Vec<String>,
}

impl Identity {
    pub fn decode(document: &str) -> Result<Self> {
        let body = body(document)?;
        let response = body
            .child("IdentifyResponse")
            .ok_or_else(|| Error::Protocol("no wsmid:IdentifyResponse".into()))?;
        let text = |name: &str| {
            response
                .child(name)
                .map(|e| e.text.trim().to_owned())
                .unwrap_or_default()
        };
        Ok(Self {
            protocol_versions: response
                .children_named("ProtocolVersion")
                .map(|e| e.text.trim().to_owned())
                .collect(),
            product_vendor: text("ProductVendor"),
            product_version: text("ProductVersion"),
            security_profiles: response
                .child("SecurityProfiles")
                .map(|profiles| {
                    profiles
                        .children_named("SecurityProfileName")
                        .map(|e| e.text.trim().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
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
        wsman_code: wsman
            .and_then(|w| w.attribute("Code"))
            .or_else(|| {
                wmi_error
                    .and_then(|e| e.child("error_Code"))
                    .map(|code| code.text.trim())
            })
            .and_then(|code| {
                code.strip_prefix("0x")
                    .map_or_else(|| code.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
            }),
        message: wsman
            .and_then(|w| w.child("Message"))
            .map(deep_text)
            .or_else(|| wmi_error.and_then(|e| e.child("Message")).map(|m| m.text.clone()))
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty()),
        cim_error: wmi_error.and_then(|e| {
            Some(Box::new(CimError {
                status: e.child("CIMStatusCode")?.text.trim().parse().ok()?,
                message_id: e.child("MessageID")?.text.trim().to_owned(),
            }))
        }),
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

/// The pages in a row with no items and a context that a client pulls before giving up on an enumeration: a
/// server answering every `Pull` with an empty page would otherwise keep the client pulling forever (WinRM
/// answers a `Pull` with no items in time with a `w:TimedOut` fault instead).
pub const MAX_EMPTY_PAGES: u32 = 64;

impl EnumerationPage {
    /// Counts this page in `empty`, the pages in a row with no items: an error once a context has followed
    /// [`MAX_EMPTY_PAGES`] of them.
    pub fn check_progress(&self, empty: &mut u32) -> Result<()> {
        if !self.items.is_empty() || self.context.is_none() {
            *empty = 0;
            return Ok(());
        }
        *empty += 1;
        if *empty > MAX_EMPTY_PAGES {
            return Err(Error::Protocol(format!(
                "the server sent {MAX_EMPTY_PAGES} empty enumeration pages in a row"
            )));
        }
        Ok(())
    }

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
            .map(|items| items.children.iter().filter_map(item).collect())
            .unwrap_or_default();
        let context = response
            .child("EnumerationContext")
            .map(|c| c.text.trim().to_owned())
            .filter(|c| !ended && !c.is_empty());
        Ok(Self { items, context })
    }
}

/// One enumeration item: an instance; with `EnumerateObjectAndEPR` a `w:Item` holding the instance and its
/// `a:EndpointReference`; with `EnumerateEPR` a bare `a:EndpointReference` (or a `w:Item` holding only one),
/// read as an instance without properties whose class comes from the reference.
fn item(element: &Element) -> Option<Instance> {
    let reference_only = |element: &Element| {
        let reference = Reference::from_element(element)?;
        Some(Instance {
            class_name: Some(reference.class_name().to_owned()),
            properties: Vec::new(),
            resource_uri: None,
            reference: Some(reference),
        })
    };
    match element.name.as_str() {
        "EndpointReference" => return reference_only(element),
        "Item" => {}
        _ => return Some(Instance::from_element(element)),
    }
    let Some(object) = element.children.iter().find(|c| c.name != "EndpointReference") else {
        return element.child("EndpointReference").and_then(reference_only);
    };
    let mut instance = Instance::from_element(object);
    instance.reference = element.child("EndpointReference").and_then(Reference::from_element);
    Some(instance)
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
    /// When the subscription ends unless renewed, in milliseconds from now (`e:Expires`), if the server says.
    pub expires_ms: Option<u64>,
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
            expires_ms: expires(response),
        })
    }
}

fn expires(response: &Element) -> Option<u64> {
    crate::request::parse_duration(&response.child("Expires")?.text)
}

/// The `RenewResponse` of a `Renew`: the new lifetime of the subscription in milliseconds, if the server says.
pub fn renewed(document: &str) -> Result<Option<u64>> {
    let body = body(document)?;
    let response = body
        .child("RenewResponse")
        .ok_or_else(|| Error::Protocol("expected RenewResponse".into()))?;
    Ok(expires(response))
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
    #[test]
    fn items_with_references() {
        let page = EnumerationPage::decode(&format!(
            r#"{ENVELOPE}<n:EnumerateResponse><w:Items><w:Item><p:Win32_DependentService xmlns:p="p"><p:TypeOfDependency xsi:nil="true"/></p:Win32_DependentService><a:EndpointReference><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_DependentService</w:ResourceURI><w:SelectorSet><w:Selector Name="Antecedent"><a:EndpointReference><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI><w:SelectorSet><w:Selector Name="Name">RpcSs</w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference></w:Selector></w:SelectorSet></a:ReferenceParameters></a:EndpointReference></w:Item><w:Item><a:EndpointReference><a:Address>x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/Win32_OperatingSystem</w:ResourceURI></a:ReferenceParameters></a:EndpointReference></w:Item></w:Items><w:EndOfSequence/></n:EnumerateResponse></s:Body></s:Envelope>"#
        ))
        .unwrap();
        // The item with only a reference is an instance without properties.
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[1].class_name.as_deref(), Some("Win32_OperatingSystem"));
        assert!(page.items[1].properties.is_empty() && page.items[1].reference.is_some());
        let item = &page.items[0];
        assert_eq!(item.class_name.as_deref(), Some("Win32_DependentService"));
        assert_eq!(
            item.reference.as_ref().unwrap().to_path(),
            r#"Win32_DependentService.Antecedent="Win32_Service.Name=\"RpcSs\"""#
        );
        let singleton = Reference::new("root\\cimv2", "Win32_OperatingSystem", &[]);
        assert_eq!(singleton.to_path(), "Win32_OperatingSystem=@");
    }

    #[test]
    fn identify() {
        let identity = Identity::decode(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 0.0.0 SP: 0.0 Stack: 3.0</wsmid:ProductVersion><wsmid:SecurityProfiles><wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/http/spnego-kerberos</wsmid:SecurityProfileName></wsmid:SecurityProfiles></wsmid:IdentifyResponse></s:Body></s:Envelope>"#,
        )
        .unwrap();
        assert_eq!(identity.product_vendor, "Microsoft Corporation");
        assert_eq!(identity.product_version, "OS: 0.0.0 SP: 0.0 Stack: 3.0");
        assert_eq!(
            identity.protocol_versions,
            ["http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"]
        );
        assert_eq!(identity.security_profiles.len(), 1);
        assert!(Identity::decode(&crate::request::identify_envelope()).is_err());
    }

    use super::*;

    // A server answering every Pull with a context and no items used to keep the clients pulling forever.
    #[test]
    fn empty_pages_in_a_row_end_the_enumeration() {
        let empty = EnumerationPage {
            items: vec![],
            context: Some("uuid:1".into()),
        };
        let mut streak = 0;
        for _ in 0..MAX_EMPTY_PAGES {
            empty.check_progress(&mut streak).unwrap();
        }
        assert!(empty.check_progress(&mut streak).is_err());
        // Items, or the end, start the count again.
        let mut streak = MAX_EMPTY_PAGES;
        let full = EnumerationPage {
            items: vec![Instance::new("C", "")],
            context: Some("uuid:1".into()),
        };
        full.check_progress(&mut streak).unwrap();
        assert_eq!(streak, 0);
    }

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
        assert_eq!(fault.cim_error, None);

        let doc = format!(
            r#"{ENVELOPE}<s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text>x</s:Text></s:Reason><s:Detail><p:MSFT_WmiError xmlns:p="p"><p:CIMStatusCode>5</p:CIMStatusCode><p:Message>No class. </p:Message><p:MessageID>HRESULT 0x80338000</p:MessageID><p:error_Code>2150858752</p:error_Code></p:MSFT_WmiError></s:Detail></s:Fault></s:Body></s:Envelope>"#
        );
        let Err(Error::Fault(fault)) = body(&doc) else { panic!() };
        assert_eq!(fault.wsman_code, Some(0x8033_8000));
        assert_eq!(fault.message.as_deref(), Some("No class."));
        let cim_error = fault.cim_error.unwrap();
        assert_eq!(
            (cim_error.status, cim_error.message_id.as_str()),
            (5, "HRESULT 0x80338000")
        );
    }
}
