//! SOAP 1.2 messages with WS-Addressing, and their faults.

use core::fmt;

use ironldap_core::{DecodeError, DecodeResult};

use crate::actions::ActionError;
use crate::xml::{Element, Node, XmlStr};

/// SOAP 1.2.
pub const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
/// WS-Addressing 1.0.
pub const ADDRESSING: &str = "http://www.w3.org/2005/08/addressing";
/// The headers and elements that Active Directory Web Services add.
pub const AD: &str = "http://schemas.microsoft.com/2008/1/ActiveDirectory";

const ANONYMOUS: &str = "http://www.w3.org/2005/08/addressing/anonymous";

/// A message: what WS-Addressing says of it, its other headers and its body.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Message {
    pub action: String,
    pub to: String,
    /// Of a request; the answer has it in `relates_to`.
    pub message_id: Option<String>,
    pub relates_to: Option<String>,
    pub headers: Vec<Element>,
    pub body: Vec<Element>,
}

impl Message {
    /// A request, which needs an answer.
    pub fn request(action: impl Into<String>, to: impl Into<String>, message_id: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            to: to.into(),
            message_id: Some(message_id.into()),
            ..Self::default()
        }
    }

    /// The answer to the request `message_id`.
    pub fn response(action: impl Into<String>, message_id: Option<String>) -> Self {
        Self {
            action: action.into(),
            to: ANONYMOUS.to_owned(),
            relates_to: message_id,
            ..Self::default()
        }
    }

    pub fn to_element(&self) -> Element {
        let addressing = |name: &'static str, value: &str| {
            Element::new(A, XmlStr::from_static(ADDRESSING), XmlStr::from_static(name)).with_text(value)
        };
        let understood = |element: Element| {
            element.with_attribute(
                S,
                XmlStr::from_static(SOAP),
                XmlStr::from_static("mustUnderstand"),
                1_i64,
            )
        };
        let mut header = soap("Header").with_child(understood(addressing("Action", &self.action)));
        header.children.extend(self.headers.iter().cloned().map(Node::Element));
        if let Some(id) = &self.message_id {
            let reply_to = Element::new(A, XmlStr::from_static(ADDRESSING), XmlStr::from_static("ReplyTo"));
            header = header
                .with_child(addressing("MessageID", id))
                .with_child(reply_to.with_child(addressing("Address", ANONYMOUS)));
        }
        if let Some(id) = &self.relates_to {
            header = header.with_child(addressing("RelatesTo", id));
        }
        header = header.with_child(understood(addressing("To", &self.to)));
        let mut body = soap("Body");
        body.children.extend(self.body.iter().cloned().map(Node::Element));
        soap("Envelope")
            .with_declaration(A, XmlStr::from_static(ADDRESSING))
            .with_child(header)
            .with_child(body)
    }

    pub fn from_element(envelope: &Element) -> DecodeResult<Self> {
        if !envelope.is(SOAP, "Envelope") {
            return Err(invalid("it is not a SOAP 1.2 envelope"));
        }
        let mut message = Self::default();
        for header in envelope.child(SOAP, "Header").into_iter().flat_map(Element::elements) {
            if header.namespace != ADDRESSING {
                message.headers.push(header.clone());
                continue;
            }
            let value = header.text().trim().to_owned();
            match header.name.as_str() {
                "Action" => message.action = value,
                "To" => message.to = value,
                "MessageID" => message.message_id = Some(value),
                "RelatesTo" => message.relates_to = Some(value),
                _ => {}
            }
        }
        let body = envelope.child(SOAP, "Body").ok_or_else(|| invalid("it has no body"))?;
        message.body = body.elements().cloned().collect();
        Ok(message)
    }

    /// A header of Active Directory Web Services.
    pub fn header(&self, name: &str) -> Option<&Element> {
        self.headers.iter().find(|header| header.is(AD, name))
    }

    /// Gives the fault as an error when the body has one.
    pub fn check(&self) -> crate::AdwsResult<()> {
        match self.body.iter().find(|element| element.is(SOAP, "Fault")) {
            Some(fault) => Err(crate::AdwsError::Fault(Box::new(Fault::from_element(fault)))),
            None => Ok(()),
        }
    }

    /// The element `name` of the body; the fault as an error when the body has one.
    pub fn result(&self, namespace: &str, name: &str) -> crate::AdwsResult<&Element> {
        self.check()?;
        self.body
            .iter()
            .find(|element| element.is(namespace, name))
            .ok_or_else(|| invalid(format!("its body has no {name}")).into())
    }
}

const S: XmlStr = XmlStr::from_static("s");
const A: XmlStr = XmlStr::from_static("a");

fn soap(name: &'static str) -> Element {
    Element::new(S, XmlStr::from_static(SOAP), XmlStr::from_static(name))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("SOAP", "message", reason)
}

/// Why the server refused an operation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fault {
    /// `Sender` or `Receiver`: who has to change something.
    pub code: String,
    /// The error, without its prefix, such as `InvalidPropertyFault`.
    pub subcode: String,
    /// For a person, in the language of the server.
    pub reason: String,
    pub detail: Option<Element>,
}

impl Fault {
    pub fn from_element(fault: &Element) -> Self {
        let local = |element: Option<&Element>| {
            let text = element
                .map(|element| element.text().trim().to_owned())
                .unwrap_or_default();
            text.rsplit(':').next().unwrap_or_default().to_owned()
        };
        let code = fault.child(SOAP, "Code");
        let subcode = code.and_then(|code| code.child(SOAP, "Subcode"));
        let reason = fault
            .child(SOAP, "Reason")
            .and_then(|reason| reason.child(SOAP, "Text"));
        Self {
            code: local(code.and_then(|code| code.child(SOAP, "Value"))),
            subcode: local(subcode.and_then(|subcode| subcode.child(SOAP, "Value"))),
            reason: reason.map(|text| text.text().trim().to_owned()).unwrap_or_default(),
            detail: fault.child(SOAP, "Detail").cloned(),
        }
    }

    /// Why a custom action was refused ([MS-ADCAP] 2.2.4.6); `None` for a fault of something else.
    ///
    /// [MS-ADCAP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-adcap/
    pub fn action_error(&self) -> Option<ActionError> {
        crate::actions::action_error(self.detail.as_ref()?)
    }

    /// `namespace` is that of the subcode.
    pub fn to_element(&self, namespace: &str) -> Element {
        let value = |text: String| soap("Value").with_text(text);
        let mut fault = soap("Fault")
            .with_child(soap("Code").with_child(value(format!("s:{}", self.code))).with_child(
                soap("Subcode").with_child(value(format!("e:{}", self.subcode)).with_declaration("e", namespace)),
            ))
            .with_child(
                soap("Reason").with_child(
                    soap("Text")
                        .with_attribute("xml", "http://www.w3.org/XML/1998/namespace", "lang", "en-US")
                        .with_text(self.reason.as_str()),
                ),
            );
        if let Some(detail) = &self.detail {
            fault = fault.with_child(detail.clone());
        }
        fault
    }

    /// The error of the directory, when it is one ([MS-ADDM] 2.6, [MS-ADCAP] 2.2.4.7).
    ///
    /// [MS-ADDM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-addm/
    /// [MS-ADCAP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-adcap/
    pub fn directory_error(&self) -> Option<DirectoryError> {
        let detail = self.detail.as_ref()?;
        let Some(error) = detail
            .child(AD, "FaultDetail")
            .and_then(|fault| fault.child(AD, "DirectoryError"))
        else {
            return match self.action_error()? {
                ActionError::Directory(error) => Some(error),
                _ => None,
            };
        };
        let text = |name| error.child(AD, name).map(|value| value.text().trim().to_owned());
        Some(DirectoryError {
            result_code: text("ErrorCode").and_then(|code| code.parse().ok()),
            win32_error: text("Win32ErrorCode").and_then(|code| code.parse().ok()),
            message: text("Message").unwrap_or_default(),
            diagnostic_message: text("ExtendedErrorMessage").unwrap_or_default(),
            matched_dn: text("MatchedDN").unwrap_or_default(),
            referrals: error
                .elements()
                .filter(|element| element.is(AD, "Referral"))
                .map(|element| element.text().trim().to_owned())
                .collect(),
        })
    }
}

impl DirectoryError {
    /// The detail of a [`Fault`] that has this error.
    pub fn to_detail(&self) -> Element {
        let ad = |name: &'static str| Element::new("ad", XmlStr::from_static(AD), XmlStr::from_static(name));
        let mut error = ad("DirectoryError").with_child(ad("Message").with_text(self.message.as_str()));
        if let Some(code) = self.result_code {
            error = error.with_child(ad("ErrorCode").with_text(code.to_string()));
        }
        error = error
            .with_child(ad("ExtendedErrorMessage").with_text(self.diagnostic_message.as_str()))
            .with_child(ad("MatchedDN").with_text(self.matched_dn.as_str()));
        for referral in &self.referrals {
            error = error.with_child(ad("Referral").with_text(referral.as_str()));
        }
        if let Some(code) = self.win32_error {
            error = error.with_child(ad("Win32ErrorCode").with_text(code.to_string()));
        }
        soap("Detail").with_child(ad("FaultDetail").with_child(error))
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if self.subcode.is_empty() {
            &self.code
        } else {
            &self.subcode
        };
        write!(f, "{name}: {}", self.reason)?;
        if let Some(error) = self.directory_error() {
            write!(f, " ({})", error.message)?;
            if !error.diagnostic_message.is_empty() {
                write!(f, " [{}]", error.diagnostic_message.trim_end_matches('\0'))?;
            }
        } else if let Some(detail) = &self.detail {
            write_texts(detail, f)?;
        }
        Ok(())
    }
}

/// Writes the values in `element`, such as the name of the attribute that is not valid.
fn write_texts(element: &Element, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let text = element.text();
    if !text.trim().is_empty() {
        write!(f, " [{}]", text.trim())?;
    }
    element.elements().try_for_each(|child| write_texts(child, f))
}

/// An error of the directory, with what LDAP says of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryError {
    /// The `resultCode` of LDAP.
    pub result_code: Option<u32>,
    pub win32_error: Option<u32>,
    pub message: String,
    /// The `diagnosticMessage` of LDAP.
    pub diagnostic_message: String,
    pub matched_dn: String,
    pub referrals: Vec<String>,
}
