//! A CA in memory, for tests: `ICertPassage` and `ICertRequestD2` over the same requests.
//!
//! It issues real certificates from a key made at the start. It checks what a proxy or a client can get wrong (the level of
//! the connection, the name of the CA, the template, the signature of a request on behalf of someone), and has no
//! directory: whoever authenticates may enrol, and the subject of a certificate is that of the request, or the user.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status as rpc_status};
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer};
use ironmsrpc_server::{CallInfo, Service};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::{Cert, CertificateBuilder};
use picky::x509::csr::Csr;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;

use crate::constants::{
    CLSID_CERT_REQUEST, ICERT_PASSAGE, IID_CERT_REQUEST, IID_CERT_REQUEST2, OPNUM_CERT_SERVER_REQUEST, ca_cert,
    disposition, opnum, property, status,
};
use crate::der::{self, CertificateFields, SignedDataFields, element, oid};
use crate::stubs::{CertTransBlob, RequestAnswer, RequestCall};
use crate::summary::{RequestFormat, RequestSummary};

/// What the CA does with the requests for a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Issue,
    /// Until [`CertificationAuthority::approve`] or [`CertificationAuthority::deny`].
    Wait,
    /// With this error.
    Deny(u32),
}

/// A request that the CA got, for a test to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedRequest {
    pub id: u32,
    /// The account of the connection.
    pub caller: String,
    pub summary: RequestSummary,
}

/// A request, with what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestRecord {
    pub received: ReceivedRequest,
    /// The PKCS #10.
    pub request: Vec<u8>,
    /// [`disposition`], or an error.
    pub disposition: u32,
    /// In DER.
    pub certificate: Option<Vec<u8>>,
    /// Of the certificate, in hexadecimal digits.
    pub serial_number: Option<String>,
}

struct Template {
    name: String,
    oid: String,
    decision: Decision,
}

struct Record {
    received: ReceivedRequest,
    /// The PKCS #10.
    request: Vec<u8>,
    disposition: u32,
    certificate: Option<Vec<u8>>,
}

impl Record {
    fn serial_number(&self) -> Option<String> {
        let certificate = CertificateFields::read(self.certificate.as_deref()?)?;
        let serial = der::Reader::new(certificate.serial).any()?;
        Some(serial.content.iter().map(|byte| format!("{byte:02x}")).collect())
    }
}

#[derive(Default)]
struct State {
    templates: Vec<Template>,
    agents: Vec<Vec<u8>>,
    records: BTreeMap<u32, Record>,
}

/// A CA.
pub struct CertificationAuthority {
    name: String,
    key: PrivateKey,
    certificate: Vec<u8>,
    state: Mutex<State>,
}

impl fmt::Debug for CertificationAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificationAuthority")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

const SIGNATURE: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
/// `E_FAIL`.
const FAILED: u32 = 0x8000_4005;

fn validity() -> Option<(UtcDate, UtcDate)> {
    Some((UtcDate::ymd(2020, 1, 1)?, UtcDate::ymd(2049, 1, 1)?))
}

impl CertificationAuthority {
    /// A CA with a new key and a certificate that it signs itself. `None` when the system gives no key.
    pub fn new(name: &str) -> Option<Arc<Self>> {
        let key = PrivateKey::generate_ec(EcCurve::NistP256).ok()?;
        let (from, to) = validity()?;
        let certificate = CertificateBuilder::new()
            .validity(from, to)
            .self_signed(DirectoryName::new_common_name(name), &key)
            .signature_hash_type(SIGNATURE)
            .ca(true)
            .build()
            .ok()?;
        Some(Arc::new(Self {
            name: name.to_owned(),
            certificate: certificate.to_der().ok()?,
            key,
            state: Mutex::default(),
        }))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Its own certificate, in DER.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// Has the CA issue a template, or changes what it does with it.
    pub fn set_template(&self, name: &str, oid: &str, decision: Decision) {
        let mut state = self.state();
        state.templates.retain(|template| template.name != name);
        state.templates.push(Template {
            name: name.to_owned(),
            oid: oid.to_owned(),
            decision,
        });
    }

    /// Lets the owner of this certificate, in DER, sign requests on behalf of others.
    pub fn add_enrollment_agent(&self, certificate: &[u8]) {
        self.state().agents.push(certificate.to_vec());
    }

    /// The requests so far.
    pub fn requests(&self) -> Vec<ReceivedRequest> {
        let state = self.state();
        state.records.values().map(|record| record.received.clone()).collect()
    }

    /// The requests so far, with what became of them.
    pub fn records(&self) -> Vec<RequestRecord> {
        let state = self.state();
        let records = state.records.values().map(|record| RequestRecord {
            received: record.received.clone(),
            request: record.request.clone(),
            disposition: record.disposition,
            certificate: record.certificate.clone(),
            serial_number: record.serial_number(),
        });
        records.collect()
    }

    /// Has the CA issue these templates only. `false`, and no change, when it does not know one of them.
    pub fn keep_templates(&self, names: &[&str]) -> bool {
        let mut state = self.state();
        let has = |name: &&str| state.templates.iter().any(|template| template.name == **name);
        if !names.iter().all(has) {
            return false;
        }
        state
            .templates
            .retain(|template| names.contains(&template.name.as_str()));
        true
    }

    /// Issues the certificate of a request that waits. `false` if there is none.
    pub fn approve(&self, request_id: u32) -> bool {
        self.decide(request_id, |record| {
            record.certificate = Some(self.issue(record)?);
            record.disposition = disposition::ISSUED;
            Some(())
        })
    }

    /// Refuses a request that waits. `false` if there is none.
    pub fn deny(&self, request_id: u32) -> bool {
        self.decide(request_id, |record| {
            record.disposition = disposition::DENIED;
            Some(())
        })
    }

    /// Revokes the certificate of a request. `false` if there is none.
    pub fn revoke(&self, request_id: u32) -> bool {
        let mut state = self.state();
        let record = state.records.get_mut(&request_id);
        let record = record.filter(|record| record.disposition == disposition::ISSUED);
        record.is_some_and(|record| {
            record.disposition = disposition::REVOKED;
            true
        })
    }

    /// Takes a revocation back. `false` if there is none.
    pub fn restore(&self, request_id: u32) -> bool {
        let mut state = self.state();
        let record = state.records.get_mut(&request_id);
        let record = record.filter(|record| record.disposition == disposition::REVOKED);
        record.is_some_and(|record| {
            record.disposition = disposition::ISSUED;
            true
        })
    }

    fn decide(&self, request_id: u32, change: impl FnOnce(&mut Record) -> Option<()>) -> bool {
        let mut state = self.state();
        let record = state.records.get_mut(&request_id);
        let record = record.filter(|record| record.disposition == disposition::UNDER_SUBMISSION);
        record.and_then(change).is_some()
    }

    fn issue(&self, record: &Record) -> Option<Vec<u8>> {
        let request = Csr::from_der(&record.request).ok()?;
        let (subject, key) = request.into_subject_infos();
        let account = record.received.summary.on_behalf_of.as_ref();
        let subject = match account {
            Some(user) => DirectoryName::new_common_name(user.as_str()),
            None if subject == DirectoryName::new() => DirectoryName::new_common_name(record.received.caller.as_str()),
            None => subject,
        };
        let (from, to) = validity()?;
        let own = Cert::from_der(&self.certificate).ok()?;
        let mut serial = vec![0x61];
        serial.extend(record.received.id.to_be_bytes());
        let certificate = CertificateBuilder::new()
            .validity(from, to)
            .subject(subject, key)
            .issuer_cert(&own, &self.key)
            .signature_hash_type(SIGNATURE)
            .serial_number(serial)
            .build()
            .ok()?;
        certificate.to_der().ok()
    }

    /// `ICertPassage`.
    pub fn passage(self: &Arc<Self>) -> Arc<dyn Service> {
        Arc::new(Passage(Arc::clone(self)))
    }

    /// The class of [MS-WCCE], for a DCOM server that has others too.
    pub fn com_class(self: &Arc<Self>) -> ComClass {
        let ca = Arc::clone(self);
        ComClass::new(
            CLSID_CERT_REQUEST,
            vec![IID_CERT_REQUEST, IID_CERT_REQUEST2],
            move || Arc::new(Requests(Arc::clone(&ca))),
        )
    }

    /// A DCOM server with the class of [MS-WCCE].
    pub fn dcom(self: &Arc<Self>) -> Arc<DcomServer> {
        DcomServer::new(vec![self.com_class()])
    }

    fn check_name(&self, authority: Option<&str>) -> Result<(), u32> {
        (authority == Some(self.name.as_str()))
            .then_some(())
            .ok_or(status::E_INVALIDARG)
    }

    fn request(&self, caller: &str, call: &RequestCall) -> RequestAnswer {
        let answer = self
            .check_name(call.authority.as_deref())
            .and_then(|()| match &call.request.0 {
                Some(request) => self.submit(caller, request, call.attributes.as_deref().unwrap_or_default()),
                None => self.find(call),
            });
        answer.unwrap_or_else(|status| RequestAnswer {
            request_id: call.request_id,
            status,
            ..RequestAnswer::default()
        })
    }

    fn submit(&self, caller: &str, request: &[u8], attributes: &str) -> Result<RequestAnswer, u32> {
        let summary = RequestSummary::read(request, attributes).ok_or(status::E_INVALIDARG)?;
        let mut state = self.state();
        let id = u32::try_from(state.records.len() + 1).map_err(|_| FAILED)?;
        let mut refusal = None;
        let mut pkcs10 = request.to_vec();
        if summary.format == RequestFormat::Cms {
            match check_agent(request, &state.agents) {
                Some(inner) => pkcs10 = inner.to_vec(),
                None => refusal = Some(status::SIGNATURE_REJECTED),
            }
        }
        if refusal.is_none() && !is_signed(&pkcs10) {
            return Err(status::E_INVALIDARG);
        }
        // A CA takes the first template that it finds.
        let template = summary.templates.first().and_then(|asked| {
            let mut templates = state.templates.iter();
            templates.find(|template| template.name.eq_ignore_ascii_case(asked) || template.oid == *asked)
        });
        let decision = match (refusal, template) {
            (Some(refusal), _) => Decision::Deny(refusal),
            (None, Some(template)) => template.decision,
            (None, None) => Decision::Deny(status::UNSUPPORTED_CERT_TYPE),
        };
        let mut record = Record {
            received: ReceivedRequest {
                id,
                caller: caller.to_owned(),
                summary,
            },
            request: pkcs10,
            disposition: match decision {
                Decision::Issue => disposition::ISSUED,
                Decision::Wait => disposition::UNDER_SUBMISSION,
                Decision::Deny(status) => status,
            },
            certificate: None,
        };
        if decision == Decision::Issue {
            record.certificate = Some(self.issue(&record).ok_or(FAILED)?);
        }
        let answer = self.answer(&record);
        state.records.insert(id, record);
        Ok(answer)
    }

    fn find(&self, call: &RequestCall) -> Result<RequestAnswer, u32> {
        let state = self.state();
        let record = match (&call.serial_number, call.request_id) {
            (None, 0) | (Some(_), 1..) => return Err(status::E_INVALIDARG),
            (None, id) => state.records.get(&id),
            (Some(serial), 0) => state.records.values().find(|record| {
                let own = record.serial_number();
                own.is_some_and(|own| own.eq_ignore_ascii_case(serial))
            }),
        };
        let Some(record) = record else {
            // As Windows does.
            return Ok(RequestAnswer {
                request_id: call.request_id,
                disposition: status::PROPERTY_EMPTY,
                message: CertTransBlob::from_text("The requested property value is empty."),
                ..RequestAnswer::default()
            });
        };
        let mut answer = self.answer(record);
        if answer.disposition == disposition::DENIED {
            answer.status = status::ADMIN_DENIED_REQUEST;
        }
        Ok(answer)
    }

    fn answer(&self, record: &Record) -> RequestAnswer {
        let certificate = record
            .certificate
            .clone()
            .filter(|_| record.disposition == disposition::ISSUED);
        let message = match record.disposition {
            disposition::ISSUED => "Issued",
            disposition::UNDER_SUBMISSION => "Taken Under Submission",
            disposition::REVOKED => "Revoked",
            _ => "Denied",
        };
        RequestAnswer {
            request_id: record.received.id,
            disposition: record.disposition,
            chain: CertTransBlob(certificate.as_ref().map(|certificate| {
                // The issuer first: the certificates come in any order.
                chain(&[&self.certificate, certificate])
            })),
            certificate: CertTransBlob(certificate),
            message: CertTransBlob::from_text(&format!("{message}\r\n")),
            status: 0,
        }
    }

    /// A [`property`], or a status.
    pub fn property(&self, id: i32, index: i32) -> Result<CertTransBlob, u32> {
        let text = |text: &str| Ok(CertTransBlob::from_text(text));
        match (id, index) {
            (property::CA_NAME | property::SANITIZED_CA_NAME, 0) => text(&self.name),
            (property::PRODUCT_VERSION, 0) => text("10.0"),
            (property::DNS_NAME, 0) => text("ca.example.com"),
            // As Windows does.
            (property::CA_TYPE | property::SIGNING_CERTIFICATE_COUNT | property::MAX_PROPERTY_ID, 0) => {
                self.ca_cert(ca_cert::CA_INFO)
            }
            (property::SIGNING_CERTIFICATE, 0 | property::LATEST) => Ok(self.certificate.clone().into()),
            (property::SIGNING_CERTIFICATE_CHAIN, 0 | property::LATEST) => Ok(chain(&[&self.certificate]).into()),
            (property::TEMPLATES, 0) => {
                let state = self.state();
                let templates = state.templates.iter();
                let lines = templates.map(|template| format!("{}\n{}\n", template.name, template.oid));
                text(&lines.collect::<String>())
            }
            _ => Err(status::E_INVALIDARG),
        }
    }

    fn ca_cert(&self, what: u32) -> Result<CertTransBlob, u32> {
        match what {
            ca_cert::SIGNING_CERTIFICATE => Ok(self.certificate.clone().into()),
            ca_cert::CA_NAME | ca_cert::SANITIZED_CA_NAME => Ok(CertTransBlob::from_text(&self.name)),
            ca_cert::CA_INFO => {
                let fields = [40, 0, 1, 1, 0, property::LOCALE_NAME, 0, 0, 0, 1];
                Ok(fields.into_iter().flat_map(i32::to_le_bytes).collect::<Vec<_>>().into())
            }
            _ => Err(status::E_INVALIDARG),
        }
    }
}

/// `CATRANSPROP` for some of the properties: the count, and the table with the names after it.
pub fn property_infos() -> (u32, Vec<u8>) {
    const PROPERTIES: [(i32, u8, u8, &str); 3] = [
        (property::CA_NAME, 4, 0, "CA name"),
        (property::SIGNING_CERTIFICATE, 3, 1, "CA cert"),
        (property::TEMPLATES, 4, 0, "Templates"),
    ];
    let mut table = Vec::new();
    let mut names = Vec::new();
    for (id, kind, flags, name) in PROPERTIES {
        let offset = u32::try_from(PROPERTIES.len() * 12 + names.len()).unwrap_or_default();
        table.extend(id.to_le_bytes());
        table.extend([kind, 0, flags, 0]);
        table.extend(offset.to_le_bytes());
        names.extend(CertTransBlob::from_text(name).0.unwrap_or_default());
        names.resize(names.len().next_multiple_of(4), 0);
    }
    table.extend(names);
    (3, table)
}

/// A CMS with certificates only ([MS-WCCE] 3.2.1.4.2.1.4.8.1).
fn chain(certificates: &[&[u8]]) -> Vec<u8> {
    let data = element(
        der::SEQUENCE,
        &[
            &element(der::INTEGER, &[&[1]]),
            &element(der::SET, &[]),
            &element(der::SEQUENCE, &[&element(der::OID, &[oid::DATA])]),
            &element(der::context(0), certificates),
            &element(der::SET, &[]),
        ],
    );
    element(
        der::SEQUENCE,
        &[
            &element(der::OID, &[oid::SIGNED_DATA]),
            &element(der::context(0), &[&data]),
        ],
    )
}

/// Whether the key of a PKCS #10 signed it. `picky` does not take ECDSA with SHA-512 here.
pub(crate) fn is_signed(request: &[u8]) -> bool {
    let Ok(parsed) = Csr::from_der(request) else {
        return false;
    };
    let read = || {
        let mut fields = der::Reader::new(request).enter(der::SEQUENCE)?;
        let signed = fields.expect(der::SEQUENCE)?.whole;
        let is_p521 = fields.enter(der::SEQUENCE)?.expect(der::OID)?.content == oid::ECDSA_SHA512;
        // A string of bits starts with how many of them the last byte leaves unused.
        let signature = fields.expect(der::BIT_STRING)?.content.strip_prefix(&[0])?;
        let algorithm = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_512);
        is_p521.then(|| algorithm.verify(parsed.public_key(), signed, signature).is_ok())
    };
    read().unwrap_or_else(|| parsed.verify().is_ok())
}

/// The request in a CMS, if an agent signed it.
fn check_agent<'a>(cms: &'a [u8], agents: &[Vec<u8>]) -> Option<&'a [u8]> {
    let mut data = SignedDataFields::read(cms)?;
    let content = data.content?;
    let certificate = *data.certificates.first()?;
    if !agents.iter().any(|agent| agent == certificate) {
        return None;
    }
    let mut signer = data.signers.enter(der::SEQUENCE)?;
    let _version = signer.expect(der::INTEGER)?;
    let _id = signer.expect(der::SEQUENCE)?;
    let digest = signer.enter(der::SEQUENCE)?.expect(der::OID)?.content;
    let hash = match digest {
        oid::SHA384 => HashAlgorithm::SHA2_384,
        oid::SHA512 => HashAlgorithm::SHA2_512,
        _ => HashAlgorithm::SHA2_256,
    };
    let attributes = signer.expect(der::context(0))?.content;
    let is_rsa = signer.enter(der::SEQUENCE)?.expect(der::OID)?.content == oid::RSA_ENCRYPTION;
    let signature = signer.expect(der::OCTET_STRING)?.content;

    let digest = element(der::OCTET_STRING, &[&hash.digest(content)]);
    let mut left = der::Reader::new(attributes);
    let mut matches = false;
    while !left.is_empty() {
        let mut attribute = left.enter(der::SEQUENCE)?;
        if attribute.expect(der::OID)?.content == oid::MESSAGE_DIGEST {
            matches = attribute.expect(der::SET)?.content == digest;
        }
    }
    let algorithm = if is_rsa {
        SignatureAlgorithm::RsaPkcs1v15(hash)
    } else {
        SignatureAlgorithm::Ecdsa(hash)
    };
    let agent = Cert::from_der(certificate).ok()?;
    let signed = element(der::SET, &[attributes]);
    let verified = algorithm.verify(agent.public_key(), &signed, signature).is_ok();
    (matches && verified).then_some(content)
}

fn bad<E>(_: E) -> u32 {
    rpc_status::RPC_X_BAD_STUB_DATA
}

/// The caller of a call that a CA takes: one that authenticated, and whose connection is encrypted.
fn caller<'a>(call: &CallInfo<'a>) -> Result<&'a str, u32> {
    let encrypted = call.auth_level >= AuthLevel::PKT_PRIVACY;
    call.client.filter(|_| encrypted).ok_or(status::E_ACCESSDENIED)
}

struct Passage(Arc<CertificationAuthority>);

impl Service for Passage {
    fn interface(&self) -> SyntaxId {
        ICERT_PASSAGE
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if opnum != OPNUM_CERT_SERVER_REQUEST {
            return Err(rpc_status::NCA_S_OP_RNG_ERROR);
        }
        let request = RequestCall::decode(call.syntax, stub).map_err(bad)?;
        let answer = match caller(call) {
            Ok(caller) => self.0.request(caller, &request),
            Err(status) => RequestAnswer {
                status,
                ..RequestAnswer::default()
            },
        };
        answer.encode(call.syntax).map_err(bad)
    }
}

struct Requests(Arc<CertificationAuthority>);

impl ComObject for Requests {
    fn call(
        &self,
        call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        let ca = &self.0;
        let authority = |params: &mut NdrDecoder<'_>| {
            let name = params.read_value::<Option<WideString>>().map_err(bad)?;
            Ok::<_, u32>(name.map(|name| name.0))
        };
        if iid != IID_CERT_REQUEST2 && opnum > opnum::PING {
            return Err(rpc_status::NCA_S_OP_RNG_ERROR);
        }
        let caller = caller(call);
        match opnum {
            opnum::REQUEST | opnum::REQUEST2 => {
                let request = if opnum == opnum::REQUEST {
                    RequestCall::read_request(params)
                } else {
                    RequestCall::read_request2(params)
                };
                let request = request.map_err(bad)?;
                let answer = match caller {
                    Ok(caller) => ca.request(caller, &request),
                    Err(status) => RequestAnswer {
                        status,
                        ..RequestAnswer::default()
                    },
                };
                answer.write(results).map_err(bad)
            }
            opnum::PING | opnum::PING2 => {
                let name = authority(params)?;
                let result = caller.and_then(|_| ca.check_name(name.as_deref()));
                results.write_value(&result.err().unwrap_or(0)).map_err(bad)
            }
            opnum::GET_CA_CERT => {
                let what = params.read_value().map_err(bad)?;
                let name = authority(params)?;
                let blob = caller.and_then(|_| {
                    // The names are for a client that does not know them yet.
                    if !matches!(what, ca_cert::CA_NAME | ca_cert::SANITIZED_CA_NAME) {
                        ca.check_name(name.as_deref())?;
                    }
                    ca.ca_cert(what)
                });
                write_blob(results, blob)
            }
            opnum::GET_CA_PROPERTY => {
                let name = authority(params)?;
                let id = params.read_value().map_err(bad)?;
                let index = params.read_value().map_err(bad)?;
                let _kind: i32 = params.read_value().map_err(bad)?;
                let blob = caller.and_then(|_| {
                    ca.check_name(name.as_deref())?;
                    ca.property(id, index)
                });
                write_blob(results, blob)
            }
            opnum::GET_CA_PROPERTY_INFO => {
                let name = authority(params)?;
                let result = caller.and_then(|_| ca.check_name(name.as_deref()));
                let (count, table) = result.map(|()| property_infos()).unwrap_or_default();
                results.write_value(&count).map_err(bad)?;
                write_blob(results, result.map(|()| table.into()))
            }
            _ => Err(rpc_status::NCA_S_OP_RNG_ERROR),
        }
    }
}

fn write_blob(results: &mut NdrEncoder, blob: Result<CertTransBlob, u32>) -> Result<(), u32> {
    let (blob, status) = match blob {
        Ok(blob) => (blob, 0),
        Err(status) => (CertTransBlob::default(), status),
    };
    blob.write(results).map_err(bad)?;
    results.write_value(&status).map_err(bad)
}
