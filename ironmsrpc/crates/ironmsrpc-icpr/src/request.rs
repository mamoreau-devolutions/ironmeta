//! Certificate requests: a PKCS #10, and the CMS around it for one on behalf of someone.

use core::fmt;

use picky::hash::HashAlgorithm;
use picky::key::{KeyKind, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::csr::{Attribute, Csr};
use picky::x509::name::DirectoryName;
use picky_asn1_der::Asn1RawDer;
use picky_asn1_x509::{AlgorithmIdentifier, AttributeValues, oids};

use crate::constants::request_flags;
use crate::der::{self, CertificateFields, Pkcs10Fields, element, oid, set_of};
use crate::summary::{REQUESTER_NAME, RequestFormat, TEMPLATE};

/// Why a request could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// A name or value that would be taken for something else by the CA, such as one with a line break. The text says
    /// which, and not its value.
    Invalid(&'static str),
    /// The key does not sign, or not with an algorithm of a CA.
    Key(String),
    /// Bytes that are not the PKCS #10 or the certificate that they should be.
    Malformed(&'static str),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Key(reason) => write!(f, "the key does not sign the request: {reason}"),
            Self::Malformed(what) => write!(f, "malformed {what}"),
        }
    }
}

impl core::error::Error for RequestError {}

/// What to ask a CA for. The private key signs in [`sign`](Self::sign), and is kept nowhere.
#[derive(Clone)]
pub struct RequestBuilder {
    subject: DirectoryName,
    names: Vec<Vec<u8>>,
    extensions: Vec<Vec<u8>>,
    attributes: Vec<(String, String)>,
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("attributes", &AttributeNames(&self.attributes))
            .finish_non_exhaustive()
    }
}

/// Shows the names only: `challenge` has a password.
struct AttributeNames<'a>(&'a [(String, String)]);

impl fmt::Debug for AttributeNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter().map(|(name, _)| name)).finish()
    }
}

/// A CA reads the attributes as lines of `name:value`, and removes blanks around both, and blanks and minus signs in the
/// name.
fn check_attribute(name: &str, value: &str) -> Result<(), RequestError> {
    let plain = |text: &str| !text.trim().is_empty() && !text.contains(|c: char| c.is_control());
    if !plain(name) || name.contains([':', ' ', '-']) {
        return Err(RequestError::Invalid("name of an attribute"));
    }
    if !plain(value) || value.trim() != value {
        return Err(RequestError::Invalid("value of an attribute"));
    }
    Ok(())
}

impl RequestBuilder {
    /// A request for a certificate of `template`: the `cn` of the template, such as `WebServer`, not its display name.
    ///
    /// Without a subject or other names, as for the templates whose names the CA takes from the directory.
    pub fn new(template: &str) -> Result<Self, RequestError> {
        Self::without_template().attribute(TEMPLATE, template)
    }

    /// A request to a stand-alone CA, which has no templates.
    pub fn without_template() -> Self {
        Self {
            subject: DirectoryName::new(),
            names: Vec::new(),
            extensions: Vec::new(),
            attributes: Vec::new(),
        }
    }

    /// The subject. A CA uses it, and the alternative names, only if the template lets the request choose them:
    /// [`CertificateTemplate::subject_in_request`](crate::CertificateTemplate::subject_in_request).
    #[must_use]
    pub fn subject(mut self, subject: DirectoryName) -> Self {
        self.subject = subject;
        self
    }

    /// Adds a DNS name.
    pub fn dns_name(mut self, name: &str) -> Result<Self, RequestError> {
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(RequestError::Invalid("DNS name"));
        }
        self.names.push(element(0x82, &[name.as_bytes()]));
        Ok(self)
    }

    /// Adds an IP address.
    #[must_use]
    pub fn ip_address(mut self, address: core::net::IpAddr) -> Self {
        self.names.push(match address {
            core::net::IpAddr::V4(address) => element(0x87, &[&address.octets()]),
            core::net::IpAddr::V6(address) => element(0x87, &[&address.octets()]),
        });
        self
    }

    /// Adds the name of a user, `user@domain`.
    pub fn user_principal_name(mut self, name: &str) -> Result<Self, RequestError> {
        if name.is_empty() || name.contains(char::is_control) {
            return Err(RequestError::Invalid("user principal name"));
        }
        let value = element(der::context(0), &[&element(der::UTF8_STRING, &[name.as_bytes()])]);
        self.names.push(element(
            der::context(0),
            &[&element(der::OID, &[oid::PRINCIPAL_NAME]), &value],
        ));
        Ok(self)
    }

    /// Adds an extension, the DER of a whole `Extension`. That of the alternative names comes from the methods above.
    pub fn extension(mut self, extension: Vec<u8>) -> Result<Self, RequestError> {
        let mut reader = der::Reader::new(&extension);
        let read = reader.enter(der::SEQUENCE).and_then(|mut fields| {
            let id = fields.expect(der::OID)?.content;
            let _critical = fields.optional(der::BOOLEAN);
            let _value = fields.expect(der::OCTET_STRING)?;
            (fields.is_empty() && reader.is_empty()).then_some(id)
        });
        match read {
            None => Err(RequestError::Malformed("extension")),
            Some(oid::SUBJECT_ALT_NAME) => Err(RequestError::Invalid("extension: alternative names have methods")),
            Some(_) => {
                self.extensions.push(extension);
                Ok(self)
            }
        }
    }

    /// Adds an attribute that goes next to the request ([MS-WCCE] 2.2.2.7.10), such as `rmd` with the name of the
    /// computer.
    pub fn attribute(mut self, name: &str, value: &str) -> Result<Self, RequestError> {
        check_attribute(name, value)?;
        if self
            .attributes
            .iter()
            .any(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            return Err(RequestError::Invalid("attribute: it is there twice"));
        }
        if name.eq_ignore_ascii_case(REQUESTER_NAME) {
            return Err(RequestError::Invalid("attribute: a requester is set by on_behalf_of"));
        }
        self.attributes.push((name.to_owned(), value.to_owned()));
        Ok(self)
    }

    /// Makes the PKCS #10 for the public key of `key`, signed by `key`.
    pub fn sign(self, key: &PrivateKey) -> Result<CertificateRequest, RequestError> {
        let (algorithm, _) = signature_algorithm(key)?;
        let mut extensions = self.extensions;
        if !self.names.is_empty() {
            let names = self.names.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let value = element(der::OCTET_STRING, &[&element(der::SEQUENCE, &names)]);
            let id = element(der::OID, &[oid::SUBJECT_ALT_NAME]);
            extensions.push(element(der::SEQUENCE, &[&id, &value]));
        }
        let mut attributes = Vec::new();
        if !extensions.is_empty() {
            let extensions = extensions.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let set = element(der::SET, &[&element(der::SEQUENCE, &extensions)]);
            attributes.push(Attribute {
                ty: oids::extension_request().into(),
                value: AttributeValues::Custom(Asn1RawDer(set)),
            });
        }
        let request = Csr::generate_with_attributes(self.subject, key, algorithm, attributes)
            .and_then(|request| request.to_der())
            .map_err(|error| RequestError::Key(error.to_string()))?;
        Ok(CertificateRequest {
            attributes: self.attributes,
            ..CertificateRequest::from_pkcs10(request)?
        })
    }
}

/// The signature that goes with a key, and its digest.
fn signature_algorithm(key: &PrivateKey) -> Result<(SignatureAlgorithm, HashAlgorithm), RequestError> {
    match key.kind() {
        KeyKind::Rsa => {
            let hash = HashAlgorithm::SHA2_256;
            return Ok((SignatureAlgorithm::RsaPkcs1v15(hash), hash));
        }
        KeyKind::Ec => {
            let hash = match public_key(key)?.curve.as_deref() {
                Some(oid::P256) => Some(HashAlgorithm::SHA2_256),
                Some(oid::P384) => Some(HashAlgorithm::SHA2_384),
                Some(oid::P521) => Some(HashAlgorithm::SHA2_512),
                _ => None,
            };
            if let Some(hash) = hash {
                return Ok((SignatureAlgorithm::Ecdsa(hash), hash));
            }
        }
        _ => {}
    }
    Err(RequestError::Key(String::from(
        "requests are signed with RSA, P-256, P-384 and P-521 keys",
    )))
}

struct PublicKey {
    /// The bits of the key.
    key: Vec<u8>,
    /// The object identifier of the curve, for a key that has one.
    curve: Option<Vec<u8>>,
}

fn public_key(key: &PrivateKey) -> Result<PublicKey, RequestError> {
    let public = key
        .to_public_key()
        .and_then(|key| key.to_der())
        .map_err(|error| RequestError::Key(error.to_string()))?;
    let read = || {
        let mut info = der::Reader::new(&public).enter(der::SEQUENCE)?;
        let mut algorithm = info.enter(der::SEQUENCE)?;
        let _id = algorithm.expect(der::OID)?;
        Some(PublicKey {
            curve: algorithm.optional(der::OID).map(|curve| curve.content.to_vec()),
            key: info.expect(der::BIT_STRING)?.content.to_vec(),
        })
    };
    read().ok_or(RequestError::Malformed("public key"))
}

/// A request ready to be sent to a CA. It has no private key, and its `Debug` leaves out what it has.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    format: RequestFormat,
    der: Vec<u8>,
    /// The bits of the public key.
    key: Vec<u8>,
    attributes: Vec<(String, String)>,
}

impl fmt::Debug for CertificateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateRequest")
            .field("format", &self.format)
            .field("len", &self.der.len())
            .field("attributes", &AttributeNames(&self.attributes))
            .finish()
    }
}

impl CertificateRequest {
    /// A PKCS #10 made elsewhere, in DER, such as one whose key does not leave its device. It has no attributes yet.
    pub fn from_pkcs10(der: Vec<u8>) -> Result<Self, RequestError> {
        let fields = Pkcs10Fields::read(&der).ok_or(RequestError::Malformed("PKCS #10"))?;
        Ok(Self {
            format: RequestFormat::Pkcs10,
            key: fields.key.to_vec(),
            der,
            attributes: Vec::new(),
        })
    }

    /// The template of a request [made elsewhere](Self::from_pkcs10), if the request does not name it.
    pub fn with_template(mut self, template: &str) -> Result<Self, RequestError> {
        check_attribute(TEMPLATE, template)?;
        self.attributes.retain(|(name, _)| !name.eq_ignore_ascii_case(TEMPLATE));
        self.attributes.push((TEMPLATE.to_owned(), template.to_owned()));
        Ok(self)
    }

    /// Turns the request into one **for another user**, `DOMAIN\user`: the certificate that the CA issues lets its owner
    /// act as that user. The caller must have a certificate for the key `agent_key` that makes it an enrollment agent
    /// (usage 1.3.6.1.4.1.311.20.2.1), and the template must allow it.
    ///
    /// `agent_certificate` is in DER.
    pub fn on_behalf_of(
        self,
        user: &str,
        agent_certificate: &[u8],
        agent_key: &PrivateKey,
    ) -> Result<Self, RequestError> {
        if self.format != RequestFormat::Pkcs10 {
            return Err(RequestError::Invalid("request: it is on behalf of someone already"));
        }
        check_attribute(REQUESTER_NAME, user)?;
        if user.split('\\').filter(|part| !part.is_empty()).count() != 2 || user.matches('\\').count() != 1 {
            return Err(RequestError::Invalid(r"user: it is DOMAIN\user"));
        }
        let der = sign_for(&self.der, user, agent_certificate, agent_key)?;
        Ok(Self {
            format: RequestFormat::Cms,
            der,
            ..self
        })
    }

    pub const fn format(&self) -> RequestFormat {
        self.format
    }

    /// The bytes for the CA.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The attributes next to the request, one on each line.
    pub fn attributes_text(&self) -> String {
        let lines = self.attributes.iter().map(|(name, value)| format!("{name}:{value}"));
        lines.collect::<Vec<_>>().join("\n")
    }

    /// `dwFlags` for this request.
    pub const fn flags(&self) -> u32 {
        match self.format {
            RequestFormat::Cms => request_flags::CMS,
            _ => request_flags::PKCS10,
        }
    }

    /// Whether `certificate`, in DER, is for the key of this request.
    pub fn is_answered_by(&self, certificate: &[u8]) -> bool {
        CertificateFields::read(certificate).is_some_and(|fields| fields.key == self.key)
    }
}

/// The CMS of [MS-WCCE] 3.1.1.4.3.3.2.
fn sign_for(request: &[u8], user: &str, certificate: &[u8], key: &PrivateKey) -> Result<Vec<u8>, RequestError> {
    let failed = |error: String| RequestError::Key(error);
    let signer = CertificateFields::read(certificate).ok_or(RequestError::Malformed("certificate"))?;
    let (algorithm, hash) = signature_algorithm(key)?;
    if public_key(key)?.key != signer.key {
        return Err(failed(String::from("it is not the key of the certificate")));
    }

    let digest = element(
        der::SEQUENCE,
        &[
            &element(
                der::OID,
                &[match hash {
                    HashAlgorithm::SHA2_384 => oid::SHA384,
                    HashAlgorithm::SHA2_512 => oid::SHA512,
                    _ => oid::SHA256,
                }],
            ),
            &element(der::NULL, &[]),
        ],
    );
    let signature_id = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => element(
            der::SEQUENCE,
            &[&element(der::OID, &[oid::RSA_ENCRYPTION]), &element(der::NULL, &[])],
        ),
        algorithm => {
            let id = AlgorithmIdentifier::try_from(algorithm).map_err(|e| failed(e.to_string()))?;
            picky_asn1_der::to_vec(&id).map_err(|e| failed(e.to_string()))?
        }
    };

    let attribute = |id: &[u8], value: &[u8]| {
        element(
            der::SEQUENCE,
            &[&element(der::OID, &[id]), &element(der::SET, &[value])],
        )
    };
    let bmp = |text: &str| {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        element(der::BMP_STRING, &[&units])
    };
    let pair = element(der::SEQUENCE, &[&bmp(REQUESTER_NAME), &bmp(user)]);
    let attributes = vec![
        attribute(oid::NAME_VALUE_PAIR, &pair),
        attribute(oid::CONTENT_TYPE, &element(der::OID, &[oid::DATA])),
        attribute(
            oid::MESSAGE_DIGEST,
            &element(der::OCTET_STRING, &[&hash.digest(request)]),
        ),
    ];
    // What is signed has the tag of a set, and what is sent that of the field.
    let signature = algorithm
        .sign(&set_of(der::SET, attributes.clone()), key)
        .map_err(|e| failed(e.to_string()))?;

    let one = element(der::INTEGER, &[&[1]]);
    let signer = element(
        der::SEQUENCE,
        &[
            &one,
            &element(der::SEQUENCE, &[signer.issuer, signer.serial]),
            &digest,
            &set_of(der::context(0), attributes),
            &signature_id,
            &element(der::OCTET_STRING, &[&signature]),
        ],
    );
    let content = element(der::context(0), &[&element(der::OCTET_STRING, &[request])]);
    let data = element(
        der::SEQUENCE,
        &[
            &one,
            &element(der::SET, &[&digest]),
            &element(der::SEQUENCE, &[&element(der::OID, &[oid::DATA]), &content]),
            &element(der::context(0), &[certificate]),
            &element(der::SET, &[&signer]),
        ],
    );
    Ok(element(
        der::SEQUENCE,
        &[
            &element(der::OID, &[oid::SIGNED_DATA]),
            &element(der::context(0), &[&data]),
        ],
    ))
}
