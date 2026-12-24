//! The clients against the CA of the crate, in memory with NTLM, directly and through a proxy.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    unused_crate_dependencies
)]

use std::fmt::Debug;
use std::sync::Arc;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_icpr::picky::hash::HashAlgorithm;
use ironmsrpc_icpr::picky::key::{EcCurve, KeyKind, PrivateKey};
use ironmsrpc_icpr::picky::signature::SignatureAlgorithm;
use ironmsrpc_icpr::picky::x509::certificate::{Cert, CertificateBuilder};
use ironmsrpc_icpr::picky::x509::date::UtcDate;
use ironmsrpc_icpr::picky::x509::name::DirectoryName;
use ironmsrpc_icpr::server::{CertificationAuthority, Decision};
use ironmsrpc_icpr::{
    CERT_REQUEST2_READS, CLSID_CERT_REQUEST, CaType, CertPassageClient, CertRequestClient, CertificateRequest,
    ICERT_PASSAGE, IID_CERT_REQUEST2, IssuedCertificate, OPNUM_CERT_SERVER_REQUEST, Outcome, PropertyType,
    RequestAnswer, RequestBuilder, RequestCall, RequestFormat, RequestSummary, property, status,
};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status as rpc_status};
use ironmsrpc_proxy::{BindInfo, Filter, Policy, RequestInfo, Verdict, reoriginate_to};
use ironmsrpc_server::dcom::DcomServer;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{ByteStream, Connecting, Connector, Error, RpcClient, StreamTransport, Transport, sspi_binder};

const CA: &str = "Example CA";
const ALICE: &str = r"EXAMPLE\alice";
/// `CERTSRV_E_KEY_LENGTH`.
const KEY_LENGTH: u32 = 0x8009_4811;

fn authority() -> Arc<CertificationAuthority> {
    let ca = CertificationAuthority::new(CA).unwrap();
    ca.set_template("User", "1.2.3.1", Decision::Issue);
    ca.set_template("Reviewed", "1.2.3.2", Decision::Wait);
    ca.set_template("Strict", "1.2.3.3", Decision::Deny(KEY_LENGTH));
    ca
}

fn inbound() -> ConnectionConfig {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", users)))
}

fn credentials() -> Credentials {
    let mut credentials = Credentials::new(ALICE, "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    credentials
}

fn binder(interfaces: Vec<SyntaxId>, ndr64: bool, level: AuthLevel) -> Binder {
    let config = BindConfig::new(interfaces).with_ndr64(ndr64).with_auth_level(level);
    sspi_binder(config, &credentials(), "host/testserver").unwrap()
}

fn passage_server(service: Arc<dyn Service>) -> Server {
    Server::new(Services::new(vec![service]), inbound())
}

async fn passage(
    service: Arc<dyn Service>,
    ndr64: bool,
    level: AuthLevel,
) -> Result<CertPassageClient<impl Transport>, Error> {
    let binder = binder(vec![ICERT_PASSAGE], ndr64, level);
    let rpc = RpcClient::bind(passage_server(service).connect_in_memory(), binder).await?;
    CertPassageClient::new(rpc)
}

fn key() -> PrivateKey {
    PrivateKey::generate_ec(EcCurve::NistP256).unwrap()
}

fn request(template: &str) -> CertificateRequest {
    RequestBuilder::new(template).unwrap().sign(&key()).unwrap()
}

fn issued(outcome: Outcome) -> IssuedCertificate {
    match outcome {
        Outcome::Issued(issued) => issued,
        other => panic!("not issued: {other:?}"),
    }
}

fn denied(outcome: Outcome) -> Option<u32> {
    match outcome {
        Outcome::Denied { status, .. } => status,
        other => panic!("not denied: {other:?}"),
    }
}

fn error<T: Debug>(result: Result<T, Error>) -> u32 {
    match result {
        Err(Error::Status { status, .. } | Error::Fault { status, .. }) => status,
        other => panic!("not a status: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_over_rpc() {
    for ndr64 in [false, true] {
        let ca = authority();
        let client = passage(ca.passage(), ndr64, AuthLevel::PKT_PRIVACY).await.unwrap();

        let request_1 = request("User");
        let certificate = issued(client.submit(CA, &request_1).await.unwrap());
        assert_eq!((certificate.request_id, certificate.message.as_str()), (1, "Issued"));
        assert!(request_1.is_answered_by(&certificate.certificate));
        assert_eq!(certificate.chain, [ca.certificate()]);
        let leaf = Cert::from_der(&certificate.certificate).unwrap();
        Cert::from_der(&certificate.chain[0])
            .unwrap()
            .is_parent_of(&leaf)
            .unwrap();
        assert_eq!(leaf.subject_name(), DirectoryName::new_common_name(ALICE));

        // Waits for an administrator, who issues one and refuses the other.
        for (id, approves) in [(2, true), (3, false)] {
            let request = request("Reviewed");
            let outcome = client.submit(CA, &request).await.unwrap();
            assert!(
                matches!(outcome, Outcome::Pending { request_id, .. } if request_id == id),
                "{outcome:?}"
            );
            assert_eq!(client.retrieve(CA, id).await.unwrap(), outcome);
            if approves {
                assert!(ca.approve(id));
                let certificate = issued(client.retrieve(CA, id).await.unwrap());
                assert!(request.is_answered_by(&certificate.certificate));
                assert!(ca.revoke(id));
                assert!(matches!(
                    client.retrieve(CA, id).await.unwrap(),
                    Outcome::Revoked { .. }
                ));
            } else {
                assert!(ca.deny(id));
                assert_eq!(
                    denied(client.retrieve(CA, id).await.unwrap()),
                    Some(status::ADMIN_DENIED_REQUEST)
                );
            }
        }

        // Refused, with the reason.
        for (template, reason) in [("Strict", KEY_LENGTH), ("Missing", status::UNSUPPORTED_CERT_TYPE)] {
            assert_eq!(
                denied(client.submit(CA, &request(template)).await.unwrap()),
                Some(reason)
            );
        }

        // Another CA, a request that is not there, and none.
        assert_eq!(
            error(client.submit("Other CA", &request("User")).await),
            status::E_INVALIDARG
        );
        assert_eq!(error(client.retrieve(CA, 99).await), status::PROPERTY_EMPTY);
        assert!(matches!(client.retrieve(CA, 0).await, Err(Error::Protocol(_))));
        assert!(ca.requests().iter().all(|request| request.caller == ALICE));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn needs_encryption() {
    let ca = authority();
    for level in [AuthLevel::CONNECT, AuthLevel::PKT_INTEGRITY] {
        let result = passage(ca.passage(), true, level).await.map(|_| ());
        assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");

        // A client that sends its request all the same.
        let server = passage_server(ca.passage());
        let binder = binder(vec![ICERT_PASSAGE], false, level);
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        let call = RequestCall::default();
        let syntax = rpc.context(&ICERT_PASSAGE).unwrap().syntax;
        let stub = call.encode(syntax).unwrap();
        let stub = rpc.call(&ICERT_PASSAGE, 0, None, &stub).await.unwrap();
        let answer = RequestAnswer::decode(syntax, &stub).unwrap();
        assert_eq!(answer.status, status::E_ACCESSDENIED);
    }
    assert!(ca.requests().is_empty());
}

/// An enrollment agent: a key and its certificate.
fn agent(key: &PrivateKey) -> Vec<u8> {
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2049, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("Agent"), key)
        .signature_hash_type(match key.kind() {
            KeyKind::Rsa => SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256),
            _ => SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256),
        })
        .build()
        .unwrap();
    certificate.to_der().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn on_behalf_of_someone() {
    let ca = authority();
    let client = passage(ca.passage(), true, AuthLevel::PKT_PRIVACY).await.unwrap();
    for agent_key in [key(), PrivateKey::generate_rsa(2048).unwrap()] {
        let certificate = agent(&agent_key);
        let for_bob = || request("User").on_behalf_of(r"EXAMPLE\bob", &certificate, &agent_key);
        let request_1 = for_bob().unwrap();
        assert_eq!(request_1.format(), RequestFormat::Cms);
        // The CA does not know the agent yet.
        let refused = denied(client.submit(CA, &request_1).await.unwrap());
        assert_eq!(refused, Some(status::SIGNATURE_REJECTED));

        ca.add_enrollment_agent(&certificate);
        let issued = issued(client.submit(CA, &request_1).await.unwrap());
        let leaf = Cert::from_der(&issued.certificate).unwrap();
        assert_eq!(leaf.subject_name(), DirectoryName::new_common_name(r"EXAMPLE\bob"));
        let received = ca.requests().pop().unwrap();
        assert_eq!(received.caller, ALICE);
        assert_eq!(received.summary.on_behalf_of.as_deref(), Some(r"EXAMPLE\bob"));

        // The key of another certificate, a name that is not one, and twice.
        assert!(
            request("User")
                .on_behalf_of(r"EXAMPLE\bob", &certificate, &key())
                .is_err()
        );
        for user in ["bob", r"EXAMPLE\", r"\bob", r"EXAMPLE\bob\x", "EXAMPLE\\bob\nx"] {
            assert!(request("User").on_behalf_of(user, &certificate, &agent_key).is_err());
        }
        let twice = for_bob().unwrap().on_behalf_of(ALICE, &certificate, &agent_key);
        assert!(twice.is_err());
    }
}

/// A server that answers with whatever it has.
struct Fixed(RequestAnswer);

impl Service for Fixed {
    fn interface(&self) -> SyntaxId {
        ICERT_PASSAGE
    }

    fn call(&self, call: &CallInfo<'_>, _: u16, _: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(self.0.encode(call.syntax).unwrap())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_for_another_key() {
    let ca = authority();
    let answer = RequestAnswer {
        request_id: 1,
        disposition: ironmsrpc_icpr::disposition::ISSUED,
        certificate: ca.certificate().to_vec().into(),
        ..RequestAnswer::default()
    };
    let client = passage(Arc::new(Fixed(answer)), true, AuthLevel::PKT_PRIVACY)
        .await
        .unwrap();
    let result = client.submit(CA, &request("User")).await;
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
    // When only its number is known, the caller compares.
    let found = issued(client.retrieve(CA, 1).await.unwrap());
    assert!(!request("User").is_answered_by(&found.certificate));
}

/// The DCOM server in memory, behind a proxy with this policy if there is one.
struct InMemory {
    server: Server,
    policy: Option<Policy>,
    _dcom: Arc<DcomServer>,
}

impl Connector for InMemory {
    fn connect<'a>(&'a self, _host: &'a str, _port: u16) -> Connecting<'a> {
        let (client, stream) = tokio::io::duplex(0x1_0000);
        let server = self.server.clone();
        if let Some(mut policy) = self.policy.clone() {
            tokio::spawn(async move {
                let connect = move |_, interfaces| async move {
                    let binder = binder(interfaces, false, AuthLevel::PKT_PRIVACY);
                    RpcClient::bind(server.connect_in_memory(), binder).await
                };
                reoriginate_to(StreamTransport::new(stream), connect, inbound(), &mut policy).await
            });
        } else {
            tokio::spawn(async move { server.serve_stream(stream).await });
        }
        Box::pin(async move { Ok(Box::new(client) as Box<dyn ByteStream>) })
    }
}

fn dcom_client(ca: &Arc<CertificationAuthority>, policy: Option<Policy>) -> DcomClient {
    let dcom = ca.dcom();
    dcom.set_endpoint("testserver", 49_152);
    let server = Server::new(Services::new(dcom.services()), inbound());
    DcomClient::new("testserver.invalid", credentials()).with_connector(Arc::new(InMemory {
        server,
        policy,
        _dcom: dcom,
    }))
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_and_properties_over_dcom() {
    let ca = authority();
    // The client encrypts even so.
    let dcom = dcom_client(&ca, None).with_auth_level(AuthLevel::CONNECT);
    let client = CertRequestClient::connect_by_server(&dcom).await.unwrap();
    assert_eq!(client.authority(), CA);
    client.ping().await.unwrap();
    let info = client.info().await.unwrap();
    assert_eq!((info.ca_type, info.signing_certificates), (CaType::EnterpriseRoot, 1));
    assert_eq!(client.certificate().await.unwrap(), ca.certificate());
    let templates = client.templates().await.unwrap();
    assert_eq!(templates[0], (String::from("User"), Some(String::from("1.2.3.1"))));
    assert_eq!(templates.len(), 3);
    let infos = client.property_infos().await.unwrap();
    assert_eq!(
        (infos.len(), infos[1].display_name.as_str(), infos[1].indexed),
        (3, "CA cert", true)
    );
    assert_eq!(
        client
            .number_property(property::SIGNING_CERTIFICATE_COUNT, 0)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        client.text_property(property::DNS_NAME, 0).await.unwrap(),
        "ca.example.com"
    );
    let missing = client.property(0x7F, 0, PropertyType::Long).await;
    assert_eq!(error(missing), status::E_INVALIDARG);

    let request_1 = request("User");
    let certificate = issued(client.submit(&request_1).await.unwrap());
    assert_eq!(certificate.chain, [ca.certificate()]);
    let same = client.retrieve_by_serial_number("6100000001").await.unwrap();
    assert_eq!(issued(same), certificate);
    assert_eq!(
        error(client.retrieve_by_serial_number("123").await),
        status::PROPERTY_EMPTY
    );
    assert!(client.retrieve_by_serial_number("xy").await.is_err());
    let pending = client.submit(&request("Reviewed")).await.unwrap();
    assert!(matches!(pending, Outcome::Pending { request_id: 2, .. }));
    assert!(ca.approve(2));
    issued(client.retrieve(2).await.unwrap());
    assert_eq!(
        denied(client.submit(&request("Strict")).await.unwrap()),
        Some(KEY_LENGTH)
    );

    // More than the interface has room for.
    let long = RequestBuilder::new(&"x".repeat(1600)).unwrap().sign(&key()).unwrap();
    assert!(matches!(client.submit(&long).await, Err(Error::Encode(_))));
    let other = CertRequestClient::connect(&dcom, "Other CA").await.unwrap();
    assert_eq!(error(other.ping().await), status::E_INVALIDARG);
}

/// The policy of a gateway for a console that shows the CA and cannot ask for a certificate.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_that_lets_a_client_read() {
    let ca = authority();
    let policy = Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_dcom_runtime()
        .allow_activation(CLSID_CERT_REQUEST)
        .allow_operations(
            SyntaxId::new(IID_CERT_REQUEST2, 0, 0),
            CERT_REQUEST2_READS.iter().copied(),
        );
    let dcom = dcom_client(&ca, Some(policy));
    let client = CertRequestClient::connect(&dcom, CA).await.unwrap();
    assert_eq!(client.templates().await.unwrap().len(), 3);
    let refused = client.submit(&request("User")).await;
    assert_eq!(error(refused), rpc_status::ERROR_ACCESS_DENIED);
    assert!(ca.requests().is_empty());
    client.ping().await.unwrap();
}

/// The policy of a gateway that lets a client ask for its own certificates, of some templates only.
struct OwnCertificates {
    templates: &'static [&'static str],
}

impl Filter for OwnCertificates {
    fn on_bind(&mut self, bind: &BindInfo) -> bool {
        bind.interfaces == [ICERT_PASSAGE]
    }

    fn wants_stub(&mut self, _: &RequestInfo) -> bool {
        true
    }

    fn on_request(&mut self, request: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        let allowed = || {
            if request.interface != Some(ICERT_PASSAGE) || request.opnum != OPNUM_CERT_SERVER_REQUEST {
                return None;
            }
            let call = RequestCall::decode(request.syntax?, stub?).ok()?;
            let Some(request) = &call.request.0 else {
                // What became of a request.
                return Some(());
            };
            let summary = RequestSummary::read(request, call.attributes.as_deref().unwrap_or_default())?;
            let known = |asked: &String| self.templates.iter().any(|known| known.eq_ignore_ascii_case(asked));
            let fine = !summary.templates.is_empty()
                && summary.templates.iter().all(known)
                && summary.format == RequestFormat::Pkcs10
                && !summary.attributes.iter().any(|name| name.eq_ignore_ascii_case("SAN"));
            fine.then_some(())
        };
        allowed().map_or(Verdict::deny(), |()| Verdict::Allow)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_that_knows_the_templates() {
    let ca = authority();
    let agent_key = key();
    let certificate = agent(&agent_key);
    ca.add_enrollment_agent(&certificate);
    let (near, far) = tokio::io::duplex(0x1_0000);
    let server = passage_server(ca.passage());
    tokio::spawn(async move {
        let connect = move |_, interfaces| async move {
            let binder = binder(interfaces, false, AuthLevel::PKT_PRIVACY);
            RpcClient::bind(server.connect_in_memory(), binder).await
        };
        let mut filter = OwnCertificates {
            templates: &["User", "Reviewed"],
        };
        reoriginate_to(StreamTransport::new(far), connect, inbound(), &mut filter).await
    });
    let binder = binder(vec![ICERT_PASSAGE], false, AuthLevel::PKT_PRIVACY);
    let rpc = RpcClient::bind(StreamTransport::new(near), binder).await.unwrap();
    let client = CertPassageClient::new(rpc).unwrap();

    issued(client.submit(CA, &request("User")).await.unwrap());
    let for_bob = request("User")
        .on_behalf_of(r"EXAMPLE\bob", &certificate, &agent_key)
        .unwrap();
    let with_names = RequestBuilder::new("User")
        .unwrap()
        .attribute("SAN", "upn=bob@example.com")
        .unwrap();
    for refused in [request("Strict"), for_bob, with_names.sign(&key()).unwrap()] {
        assert_eq!(
            error(client.submit(CA, &refused).await),
            rpc_status::ERROR_ACCESS_DENIED
        );
    }
    issued(client.retrieve(CA, 1).await.unwrap());
    assert_eq!(ca.requests().len(), 1);
}
