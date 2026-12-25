//! The client against the administration of the CA of `ironmsrpc-icpr`, in memory with NTLM, directly and through a proxy.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    unused_crate_dependencies
)]

use std::fmt::Debug;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_csra::icpr::picky::key::{EcCurve, PrivateKey};
use ironmsrpc_csra::icpr::server::{CertificationAuthority, Decision};
use ironmsrpc_csra::icpr::{CertRequestClient, Outcome, RequestBuilder, status as ca_status};
use ironmsrpc_csra::server::{CaAdministration, Publication};
use ironmsrpc_csra::{
    CERT_ADMIN2_READS, CLSID_CERT_ADMIN, CaAce, CaAdminClient, CaPermissions, CaRights, CertificateState, CrlKind,
    DefaultColumns, FileTime, IID_CERT_ADMIN2, OfficerRights, Resubmission, RevocationReason, RowPage, SeekOperator,
    SortOrder, Table, Value, column, crl_flags, status,
};
use ironmsrpc_ndr::RpcSid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status as rpc_status};
use ironmsrpc_proxy::{Policy, reoriginate_to};
use ironmsrpc_server::dcom::DcomServer;
use ironmsrpc_server::{ConnectionConfig, Server, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{ByteStream, Connecting, Connector, Error, RpcClient, StreamTransport, sspi_binder};

const CA: &str = "Example CA";
const ALICE: &str = r"EXAMPLE\alice";

struct Lab {
    ca: Arc<CertificationAuthority>,
    administration: Arc<CaAdministration>,
}

fn lab(rights: CaRights) -> Lab {
    let ca = CertificationAuthority::new(CA).unwrap();
    ca.set_template("User", "1.2.3.1", Decision::Issue);
    ca.set_template("Reviewed", "1.2.3.2", Decision::Wait);
    let administration = CaAdministration::new(&ca);
    administration.set_rights(ALICE, rights);
    Lab { ca, administration }
}

const ALL: CaRights = CaRights(0x103);

fn inbound() -> ConnectionConfig {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", users)))
}

fn credentials() -> Credentials {
    let mut credentials = Credentials::new(ALICE, "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    credentials
}

struct InMemory {
    server: Server,
    policy: Option<Policy>,
    _dcom: Arc<DcomServer>,
}

impl Connector for InMemory {
    fn connect(&self, _host: &str, _port: u16) -> Connecting<'_> {
        let (client, stream) = tokio::io::duplex(0x1_0000);
        let server = self.server.clone();
        if let Some(mut policy) = self.policy.clone() {
            tokio::spawn(async move {
                let connect = move |_, interfaces| async move {
                    let config = BindConfig::new(interfaces)
                        .with_ndr64(false)
                        .with_auth_level(AuthLevel::PKT_PRIVACY);
                    let binder = sspi_binder(config, &credentials(), "host/testserver").unwrap();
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

impl Lab {
    fn dcom(&self, policy: Option<Policy>) -> DcomClient {
        let dcom = self.administration.dcom();
        dcom.set_endpoint("testserver", 49_152);
        let server = Server::new(Services::new(dcom.services()), inbound());
        // The client encrypts even so.
        DcomClient::new("testserver.invalid", credentials())
            .with_auth_level(AuthLevel::CONNECT)
            .with_connector(Arc::new(InMemory {
                server,
                policy,
                _dcom: dcom,
            }))
    }

    /// Asks for certificates, as a user does.
    async fn request(&self, templates: &[&str]) {
        let client = CertRequestClient::connect(&self.dcom(None), CA).await.unwrap();
        for template in templates {
            let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
            let request = RequestBuilder::new(template).unwrap().sign(&key).unwrap();
            client.submit(&request).await.unwrap();
        }
    }

    async fn retrieve(&self, request_id: u32) -> Outcome {
        let client = CertRequestClient::connect(&self.dcom(None), CA).await.unwrap();
        client.retrieve(request_id).await.unwrap()
    }
}

fn error<T: Debug>(result: Result<T, Error>) -> u32 {
    match result {
        Err(Error::Status { status, .. } | Error::Fault { status, .. }) => status,
        other => panic!("not a status: {other:?}"),
    }
}

fn ids(page: &RowPage) -> Vec<u32> {
    page.rows.iter().map(|row| row.id).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn views() {
    let lab = lab(ALL);
    lab.request(&["User", "Reviewed", "User", "Unknown", "User", "Reviewed"])
        .await;
    let client = CaAdminClient::connect_by_server(&lab.dcom(None)).await.unwrap();
    assert_eq!(client.authority(), CA);
    client.ping().await.unwrap();
    assert!(client.may_read().await.unwrap());
    let schema = client.columns(Table::Requests).await.unwrap();
    assert!(schema.column(column::RAW_CERTIFICATE).is_some());
    assert_eq!(
        client.default_columns(DefaultColumns::Waiting).await.unwrap(),
        [0x1000, 0x1002, 0x1008]
    );

    // All of them, page by page, with a second view open next to it.
    let names = [column::REQUEST_ID, column::SERIAL_NUMBER, column::REQUESTER_NAME];
    let mut all = client.view(schema.query(names).unwrap()).await.unwrap();
    let first = all.next_page(4).await.unwrap();
    assert_eq!((ids(&first), first.total), (vec![1, 2, 3, 4], None));
    assert_eq!(first.rows[0].cells[0].value, Some(Value::Integer(1)));
    assert!(first.rows[0].cells[1].value.is_some());
    assert_eq!(first.rows[1].cells[1].value, None);
    assert_eq!(first.rows[1].cells[2].value, Some(Value::from(ALICE)));
    let mut waiting = client.view(schema.waiting(names).unwrap()).await.unwrap();
    assert_eq!(ids(&waiting.next_page(100).await.unwrap()), [2, 6]);
    waiting.close().await.unwrap();
    let last = all.next_page(4).await.unwrap();
    assert_eq!((ids(&last), last.total), (vec![5, 6], Some(6)));
    assert!(all.next_page(4).await.unwrap().rows.is_empty());
    all.skip_to(2);
    assert_eq!(ids(&all.next_page(1).await.unwrap()), [3]);
    all.close().await.unwrap();

    let query = schema.query([column::RAW_CERTIFICATE]).unwrap();
    let query = schema.with_disposition(query, 20).unwrap();
    let query = schema
        .restrict_sorted(query, column::REQUEST_ID, SeekOperator::Less, 5, SortOrder::Descending)
        .unwrap();
    let page = client.view(query).await.unwrap().next_page(10).await.unwrap();
    assert_eq!(ids(&page), [3, 1]);
    let certificate = Value::Binary(lab.ca.records()[2].certificate.clone().unwrap());
    assert_eq!(page.rows[0].cells[0].value, Some(certificate));
    let failed = schema.failed([column::STATUS_CODE]).unwrap();
    let page = client.view(failed).await.unwrap().next_page(10).await.unwrap();
    assert_eq!(ids(&page), [4]);
    assert_eq!(
        page.rows[0].cells[0].value,
        Some(Value::Integer(ca_status::UNSUPPORTED_CERT_TYPE))
    );

    let attributes = client.attributes(1).await.unwrap();
    assert_eq!(attributes[0].value, "User");
    assert!(client.extensions(1).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn decisions() {
    let lab = lab(ALL);
    lab.request(&["Reviewed", "Reviewed", "User"]).await;
    let client = CaAdminClient::connect(&lab.dcom(None), CA).await.unwrap();
    assert_eq!(client.approve(1).await.unwrap(), Resubmission::Issued);
    assert!(matches!(lab.retrieve(1).await, Outcome::Issued(_)));
    client.deny(2).await.unwrap();
    assert!(matches!(lab.retrieve(2).await, Outcome::Denied { .. }));
    assert_eq!(error(client.approve(3).await), status::BAD_REQUEST_STATUS);
    assert_eq!(error(client.deny(3).await), status::BAD_REQUEST_STATUS);
    assert_eq!(error(client.approve(9).await), status::PROPERTY_EMPTY);

    // In capitals, with a zero in front: the CA wants neither.
    let serial = lab.ca.records()[2].serial_number.clone().unwrap();
    let written = format!("0{}", serial.to_uppercase());
    let now = SystemTime::now() - Duration::from_secs(60);
    assert_eq!(
        client.certificate_state(&written).await.unwrap(),
        CertificateState::Valid
    );
    let hold = RevocationReason::CertificateHold;
    client.revoke(&written, hold, now).await.unwrap();
    assert_eq!(
        client.certificate_state(&serial).await.unwrap(),
        CertificateState::Revoked(hold)
    );
    client.release_from_hold(&serial).await.unwrap();
    assert_eq!(
        client.certificate_state(&serial).await.unwrap(),
        CertificateState::Valid
    );
    assert_eq!(error(client.release_from_hold(&serial).await), status::INVALID_DATA);
    let reason = RevocationReason::KeyCompromise;
    client.revoke(&serial, reason, now).await.unwrap();
    assert_eq!(error(client.release_from_hold(&serial).await), status::INVALID_DATA);
    let schema = client.columns(Table::Requests).await.unwrap();
    let query = schema
        .revoked([column::REVOKED_REASON, column::REVOKED_EFFECTIVE_WHEN])
        .unwrap();
    let page = client.view(query).await.unwrap().next_page(10).await.unwrap();
    assert_eq!(page.rows[0].cells[0].value, Some(Value::Integer(1)));
    assert_eq!(page.rows[0].cells[1].value, Some(Value::from(now)));
    assert_eq!(
        client.certificate_state("1234").await.unwrap(),
        CertificateState::NeverIssued
    );
    assert!(matches!(client.certificate_state("xyz").await, Err(Error::Protocol(_))));
    let other = client.revoke(&serial, RevocationReason::Other(7), now).await;
    assert!(matches!(other, Err(Error::Protocol(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn settings() {
    let lab = lab(ALL);
    let client = CaAdminClient::connect(&lab.dcom(None), CA).await.unwrap();
    let until = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    client.publish_crl(CrlKind::BaseAndDelta, Some(until)).await.unwrap();
    client.republish_crls().await.unwrap();
    let publication = |flags, next_update| Publication { flags, next_update };
    assert_eq!(
        lab.administration.publications(),
        [
            publication(3, FileTime::from_system_time(until)),
            publication(3 | crl_flags::REPUBLISH, FileTime(0))
        ]
    );
    lab.administration.set_crl(&[0x30, 0]);
    assert_eq!(client.crl().await.unwrap(), [0x30, 0]);

    let mut templates = client.templates().await.unwrap();
    assert_eq!(templates.len(), 2);
    templates.retain(|(name, _)| name != "Reviewed");
    client.set_templates(&templates).await.unwrap();
    assert_eq!(client.templates().await.unwrap(), templates);
    let two_in_one = [("User\n1\nOther".to_owned(), None)];
    for refused in [&two_in_one[..], &[]] {
        assert!(matches!(client.set_templates(refused).await, Err(Error::Protocol(_))));
    }
    assert!(!client.property_infos().await.unwrap().is_empty());

    let permissions = CaPermissions {
        entries: Some(vec![CaAce {
            sid: RpcSid::new(5, vec![32, 544]),
            allowed: true,
            rights: ALL,
        }]),
        is_uncertain: false,
    };
    lab.administration.show_permissions(&permissions);
    assert_eq!(client.permissions().await.unwrap(), permissions);
    assert_eq!(client.my_rights().await.unwrap(), ALL);
    assert_eq!(client.officer_rights().await.unwrap(), OfficerRights::default());
    assert_eq!(client.audit_filter().await.unwrap(), 0x7F);
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_who_only_reads() {
    let lab = lab(CaRights::READ);
    lab.request(&["Reviewed"]).await;
    let client = CaAdminClient::connect(&lab.dcom(None), CA).await.unwrap();
    client.columns(Table::Requests).await.unwrap();
    assert_eq!(error(client.approve(1).await), ca_status::E_ACCESSDENIED);
    assert_eq!(
        error(client.publish_crl(CrlKind::Base, None).await),
        ca_status::E_ACCESSDENIED
    );
    let other = CaAdminClient::connect(&lab.dcom(None), "Other CA").await.unwrap();
    assert_eq!(error(other.ping().await), ca_status::E_INVALIDARG);
}

/// The policy of a gateway for someone who looks at a CA with the account of an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_that_lets_a_client_read() {
    let lab = lab(ALL);
    lab.request(&["Reviewed", "User"]).await;
    let policy = Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_dcom_runtime()
        .allow_activation(CLSID_CERT_ADMIN)
        .allow_operations(interface(IID_CERT_ADMIN2), CERT_ADMIN2_READS.iter().copied());
    let client = CaAdminClient::connect(&lab.dcom(Some(policy)), CA).await.unwrap();
    let schema = client.columns(Table::Requests).await.unwrap();
    let mut waiting = client
        .view(schema.waiting([column::REQUEST_ID]).unwrap())
        .await
        .unwrap();
    assert_eq!(ids(&waiting.next_page(10).await.unwrap()), [1]);
    let serial = lab.ca.records()[1].serial_number.clone().unwrap();
    let hold = RevocationReason::CertificateHold;
    for refused in [
        client.approve(1).await.map(|_| ()),
        client.deny(1).await,
        client.revoke(&serial, hold, SystemTime::now()).await,
        client.publish_crl(CrlKind::Base, None).await,
        client.set_templates(&[("User".to_owned(), None)]).await,
    ] {
        assert_eq!(error(refused), rpc_status::ERROR_ACCESS_DENIED);
    }
    assert_eq!(
        client.certificate_state(&serial).await.unwrap(),
        CertificateState::Valid
    );
    assert!(lab.administration.publications().is_empty());
}

const fn interface(iid: Uuid) -> SyntaxId {
    SyntaxId::new(iid, 0, 0)
}
