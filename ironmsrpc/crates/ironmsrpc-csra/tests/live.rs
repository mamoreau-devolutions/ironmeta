//! Reads the administration of a Windows CA. Does nothing unless `IRONMSRPC_TEST_CA_SERVER`, `IRONMSRPC_TEST_USER`
//! (`DOMAIN\user`, who may read the database) and `IRONMSRPC_TEST_PASSWORD` are set. It prints numbers and names of
//! columns, no value. With `IRONMSRPC_TEST_CA_TEMPLATE`, such as `User`, it also has the CA **issue two certificates** of
//! that template, over RPC and over DCOM, puts each on hold, lifts the hold and revokes it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    unused_crate_dependencies
)]

use std::time::{Duration, SystemTime};

use ironmsrpc_connector::Credentials;
use ironmsrpc_csra::icpr::picky::key::PrivateKey;
use ironmsrpc_csra::icpr::{CertPassageClient, CertRequestClient, IssuedCertificate, Outcome, RequestBuilder};
use ironmsrpc_csra::{
    CaAdminClient, CertificateState, DefaultColumns, ResultRow, RevocationReason, SeekOperator, SortOrder, Table,
    Value, ViewQuery, column, request_disposition,
};
use ironmsrpc_tokio::dcom::DcomClient;

/// The first rows of a query. The CA has few sessions: this one ends at once.
async fn rows(client: &CaAdminClient, query: ViewQuery, count: u32) -> Vec<ResultRow> {
    let mut view = client.view(query).await.expect("a view");
    let page = view.next_page(count).await.expect("rows");
    view.close().await.expect("CloseView");
    page.rows
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn lab() -> Option<DcomClient> {
    let credentials = Credentials::new(env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?);
    Some(DcomClient::new(env("IRONMSRPC_TEST_CA_SERVER")?, credentials))
}

const NAMES: [&str; 19] = [
    column::REQUEST_ID,
    column::RAW_REQUEST,
    column::DISPOSITION,
    column::DISPOSITION_MESSAGE,
    column::STATUS_CODE,
    column::SUBMITTED_WHEN,
    column::RESOLVED_WHEN,
    column::REVOKED_WHEN,
    column::REVOKED_EFFECTIVE_WHEN,
    column::REVOKED_REASON,
    column::REQUESTER_NAME,
    column::CALLER_NAME,
    column::RAW_CERTIFICATE,
    column::CERTIFICATE_TEMPLATE,
    column::SERIAL_NUMBER,
    column::NOT_BEFORE,
    column::NOT_AFTER,
    column::COMMON_NAME,
    column::DISTINGUISHED_NAME,
];

#[tokio::test(flavor = "multi_thread")]
async fn read_a_ca() {
    let Some(dcom) = lab() else {
        return;
    };
    let client = CaAdminClient::connect_by_server(&dcom).await.expect("the class");
    client.ping().await.expect("Ping2");
    assert!(client.may_read().await.expect("GetServerState"));
    println!("my rights: {:#x}", client.my_rights().await.expect("GetMyRoles").0);
    let permissions = client.permissions().await.expect("GetCASecurity");
    println!("{} entries", permissions.entries.expect("a DACL").len());
    let officers = client.officer_rights().await.expect("GetOfficerRights");
    println!("officers limited: {}", officers.officers.is_some());
    println!(
        "audit filter: {:#x}",
        client.audit_filter().await.expect("GetAuditFilter")
    );
    assert!(!client.templates().await.expect("the templates").is_empty());
    assert!(!client.property_infos().await.expect("GetCAPropertyInfo").is_empty());
    assert_eq!(client.crl().await.expect("GetCRL").first(), Some(&0x30));

    for table in [Table::Requests, Table::Extensions, Table::Attributes, Table::Crls] {
        let schema = client.columns(table).await.expect("the columns");
        for column in &schema.columns {
            println!("{table:?} {:#x} {:?} {}", column.index, column.value_type, column.name);
        }
    }
    for set in [DefaultColumns::Waiting, DefaultColumns::Issued, DefaultColumns::Revoked] {
        assert!(
            !client
                .default_columns(set)
                .await
                .expect("the default columns")
                .is_empty()
        );
    }

    let schema = client.columns(Table::Requests).await.unwrap();
    let query = schema.query(NAMES).expect("the names of the columns");
    let mut view = client.view(query).await.expect("a view");
    let (mut all, mut total) = (Vec::new(), None);
    for _ in 0..20 {
        let page = view.next_page(7).await.expect("a page");
        total = page.total;
        let is_last = page.rows.len() < 7;
        all.extend(page.rows);
        if is_last {
            break;
        }
    }
    view.close().await.expect("CloseView");
    println!("{} rows, total {total:?}", all.len());
    let first = all.first().expect("a request");
    assert_eq!(first.cells[0].value, Some(Value::Integer(first.id)));
    let mut dispositions: Vec<_> = all.iter().map(|row| format!("{:?}", row.cells[2].value)).collect();
    dispositions.sort();
    dispositions.dedup();
    println!("{dispositions:?}");
    for row in all.iter().take(3) {
        client.attributes(row.id).await.expect("the attributes");
        client.extensions(row.id).await.expect("the extensions");
    }

    let issued = schema.issued([column::REQUEST_ID, column::SERIAL_NUMBER]).unwrap();
    let issued = schema
        .restrict_sorted(
            issued,
            column::REQUEST_ID,
            SeekOperator::Greater,
            0,
            SortOrder::Descending,
        )
        .unwrap();
    let page = rows(&client, issued, 5).await;
    assert!(page.is_sorted_by(|a, b| a.id > b.id));
    if let Some(Value::Text(serial)) = page.first().and_then(|row| row.cells[1].value.clone()) {
        assert_eq!(
            client.certificate_state(&serial).await.unwrap(),
            CertificateState::Valid
        );
    }
    for query in [
        schema.waiting([column::REQUEST_ID]),
        schema.revoked([column::REQUEST_ID]),
        schema.failed([column::REQUEST_ID]),
    ] {
        println!("{} rows", rows(&client, query.unwrap(), 100).await.len());
    }
    let crls = client.columns(Table::Crls).await.unwrap();
    let names: Vec<_> = crls.columns.iter().map(|column| column.name.as_str()).collect();
    let query = crls.query(names).unwrap();
    println!("{} CRLs", rows(&client, query, 3).await.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn enroll_and_revoke() {
    let (Some(dcom), Some(template)) = (lab(), env("IRONMSRPC_TEST_CA_TEMPLATE")) else {
        return;
    };
    let requests = CertRequestClient::connect_by_server(&dcom).await.expect("the class");
    let server = env("IRONMSRPC_TEST_CA_SERVER").unwrap();
    let credentials = Credentials::new(
        env("IRONMSRPC_TEST_USER").unwrap(),
        env("IRONMSRPC_TEST_PASSWORD").unwrap(),
    );
    let passage = CertPassageClient::connect(&server, &credentials).await.expect("TCP");
    let client = CaAdminClient::connect(&dcom, requests.authority()).await.unwrap();
    for over_dcom in [false, true] {
        let key = PrivateKey::generate_rsa(2048).unwrap();
        let request = RequestBuilder::new(&template).unwrap().sign(&key).unwrap();
        let outcome = if over_dcom {
            requests.submit(&request).await
        } else {
            passage.submit(requests.authority(), &request).await
        };
        let Outcome::Issued(issued) = outcome.expect("an answer") else {
            panic!("not issued");
        };
        println!("request {} issued", issued.request_id);
        let again = requests.retrieve(issued.request_id).await;
        // Whatever the checks say, it is revoked first.
        revoke(&client, &issued).await;
        assert!(!issued.chain.is_empty());
        assert!(matches!(again, Ok(Outcome::Issued(again)) if again.certificate == issued.certificate));
    }
}

/// Finds a certificate in the database, puts it on hold, lifts the hold, then revokes it.
async fn revoke(client: &CaAdminClient, issued: &IssuedCertificate) {
    let schema = client.columns(Table::Requests).await.unwrap();
    let query = schema.issued([column::SERIAL_NUMBER, column::RAW_CERTIFICATE]).unwrap();
    let query = schema
        .restrict(query, column::REQUEST_ID, SeekOperator::Equal, issued.request_id)
        .unwrap();
    let page = rows(client, query, 2).await;
    let [row] = page.as_slice() else {
        panic!("not one row");
    };
    assert_eq!(row.cells[1].value, Some(Value::Binary(issued.certificate.clone())));
    let Some(Value::Text(serial)) = &row.cells[0].value else {
        panic!("no serial number");
    };
    let hold = RevocationReason::CertificateHold;
    client.revoke(serial, hold, SystemTime::now()).await.expect("a hold");
    println!("{:?}", client.certificate_state(serial).await.unwrap());
    client.release_from_hold(serial).await.expect("without the hold");
    assert_eq!(client.certificate_state(serial).await.unwrap(), CertificateState::Valid);
    let reason = RevocationReason::CessationOfOperation;
    client.revoke(serial, reason, SystemTime::now()).await.expect("revoked");
    let query = schema.revoked([column::REVOKED_REASON, column::DISPOSITION]).unwrap();
    let query = schema
        .restrict(query, column::REQUEST_ID, SeekOperator::Equal, issued.request_id)
        .unwrap();
    let page = rows(client, query, 2).await;
    let cells = &page.first().expect("the revoked certificate").cells;
    assert_eq!(cells[0].value, Some(Value::Integer(reason.value())));
    assert_eq!(cells[1].value, Some(Value::Integer(request_disposition::REVOKED)));
    println!("request {} revoked", issued.request_id);
    // Until the clock of the CA has passed the date of the revocation, the certificate is good.
    let mut state = CertificateState::Valid;
    for _ in 0..50 {
        state = client.certificate_state(serial).await.unwrap();
        if state != CertificateState::Valid {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state, CertificateState::Revoked(reason));
}
