//! What a request asks for, as a server or a proxy sees it.

use crate::der::{self, Pkcs10Fields, Reader, SignedDataFields, oid};

pub(crate) const TEMPLATE: &str = "CertificateTemplate";
pub(crate) const REQUESTER_NAME: &str = "requestername";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequestFormat {
    Pkcs10,
    /// A PKCS #10 in a CMS, signed by a certificate that the signer has already: a renewal, or a request on behalf of
    /// someone.
    Cms,
}

/// What a request asks for.
///
/// For the policy of a proxy: [`read`](Self::read) fails for the formats that this crate does not know (CMC and KEYGEN),
/// and for a request that is not in good order, so that a proxy can refuse what it cannot judge. No signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestSummary {
    pub format: RequestFormat,
    /// Every template that the request names, by `cn` or by object identifier, in its attributes or its extensions. A CA
    /// takes one of them.
    pub templates: Vec<String>,
    /// The user, `DOMAIN\user`, of a request on behalf of someone.
    pub on_behalf_of: Option<String>,
    /// The names of the attributes next to the request. One of them, `SAN`, asks for alternative names that the request
    /// itself does not have.
    pub attributes: Vec<String>,
}

impl RequestSummary {
    /// Reads a request and the text of its attributes. `None` when it is not one that this crate knows.
    pub fn read(request: &[u8], attributes: &str) -> Option<Self> {
        let mut summary = Self {
            format: RequestFormat::Pkcs10,
            templates: Vec::new(),
            on_behalf_of: None,
            attributes: Vec::new(),
        };
        for line in attributes.split('\n') {
            // A CA ignores the other lines.
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.replace([' ', '-', '\t', '\r'], "");
            if name.eq_ignore_ascii_case(TEMPLATE) {
                summary.templates.push(value.trim().to_owned());
            }
            summary.attributes.push(name);
        }

        let pkcs10 = if let Some(cms) = SignedDataFields::read(request) {
            if cms.content_type != oid::DATA {
                return None;
            }
            summary.format = RequestFormat::Cms;
            let names = requester_names(cms.signers)?;
            // More than one could be read differently by the CA.
            if names.len() > 1 {
                return None;
            }
            summary.on_behalf_of = names.into_iter().next();
            Pkcs10Fields::read(cms.content?)?
        } else {
            Pkcs10Fields::read(request)?
        };
        extension_templates(pkcs10.attributes, &mut summary.templates)?;
        Some(summary)
    }
}

/// The requesters that the signers name.
fn requester_names(mut signers: Reader<'_>) -> Option<Vec<String>> {
    let mut names = Vec::new();
    while !signers.is_empty() {
        let mut signer = signers.enter(der::SEQUENCE)?;
        let _version = signer.expect(der::INTEGER)?;
        let _id = signer.any()?;
        let _digest = signer.expect(der::SEQUENCE)?;
        let Some(attributes) = signer.optional(der::context(0)) else {
            continue;
        };
        let mut attributes = Reader::new(attributes.content);
        while !attributes.is_empty() {
            let mut attribute = attributes.enter(der::SEQUENCE)?;
            let id = attribute.expect(der::OID)?.content;
            let mut values = attribute.enter(der::SET)?;
            while id == oid::NAME_VALUE_PAIR && !values.is_empty() {
                let mut pair = values.enter(der::SEQUENCE)?;
                let name = der::bmp_text(pair.expect(der::BMP_STRING)?.content)?;
                let value = der::bmp_text(pair.expect(der::BMP_STRING)?.content)?;
                if name.eq_ignore_ascii_case(REQUESTER_NAME) {
                    names.push(value);
                }
            }
        }
    }
    Some(names)
}

/// The templates that the extensions of a PKCS #10 name.
fn extension_templates(mut attributes: Reader<'_>, templates: &mut Vec<String>) -> Option<()> {
    while !attributes.is_empty() {
        let mut attribute = attributes.enter(der::SEQUENCE)?;
        let id = attribute.expect(der::OID)?.content;
        let mut values = attribute.enter(der::SET)?;
        // The same attribute under the number that Windows used first, 1.3.6.1.4.1.311.2.1.14.
        const OLD_EXTENSION_REQUEST: &[u8] = &[0x2B, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 14];
        if id != oid::EXTENSION_REQUEST && id != OLD_EXTENSION_REQUEST {
            continue;
        }
        while !values.is_empty() {
            let mut extensions = values.enter(der::SEQUENCE)?;
            while !extensions.is_empty() {
                let mut extension = extensions.enter(der::SEQUENCE)?;
                let id = extension.expect(der::OID)?.content;
                let _critical = extension.optional(der::BOOLEAN);
                let value = extension.expect(der::OCTET_STRING)?.content;
                match id {
                    oid::TEMPLATE_NAME => {
                        let name = Reader::new(value).any()?;
                        templates.push(match name.tag {
                            der::BMP_STRING => der::bmp_text(name.content)?,
                            _ => String::from_utf8(name.content.to_vec()).ok()?,
                        });
                    }
                    oid::TEMPLATE_ID => {
                        let id = Reader::new(value).enter(der::SEQUENCE)?.expect(der::OID)?;
                        templates.push(der::oid_text(id.content)?);
                    }
                    _ => {}
                }
            }
        }
    }
    Some(())
}
