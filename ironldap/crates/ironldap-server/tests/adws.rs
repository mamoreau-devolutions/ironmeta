//! The client of Active Directory Web Services against the server, over TCP: objects, searches, errors.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_pdu::{Filter, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::adws::{AdwsClient, AdwsConfig, AdwsError, Object};
use ironldap_tokio::connector::ResultLimits;
use ironldap_tokio::{Connector, Error};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const BASE: &str = "DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const GUID: &str = "03020100-0504-0706-0809-0a0b0c0d0e0f";

fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(
            BASE,
            [
                ("objectClass", vec![b"top".to_vec(), b"domainDNS".to_vec()]),
                ("objectGUID", vec![(0..16).collect()]),
            ],
        )
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    for i in 0..7 {
        directory = directory.with_entry(
            format!("CN=Group{i},{BASE}"),
            [
                ("objectClass", vec!["top".to_owned(), "group".to_owned()]),
                ("cn", vec![format!("Group{i}")]),
                ("member", (0..i).map(|n| format!("CN=User{n},{BASE}")).collect()),
            ],
        );
    }
    directory
}

/// A client whose connections go to the server in memory.
fn client(password: &str) -> AdwsClient {
    AdwsClient::new(config(password)).unwrap()
}

fn config(password: &str) -> AdwsConfig {
    let server = Server::new(
        directory(),
        ServerConfig {
            max_value_range: 5,
            ..ServerConfig::default()
        },
    );
    let credentials = Credentials::new("EXAMPLE\\admin", password).with_package(SspiPackage::Ntlm);
    let mut config = AdwsConfig::new("dc.example.com", credentials);
    config.connector = Some(Connector::new(move |_, _| {
        let (near, far) = tokio::io::duplex(1000);
        let server = server.clone();
        tokio::spawn(async move { server.serve_adws(far).await });
        async { Ok(near) }
    }));
    config
}

fn groups() -> SearchRequest {
    SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=group)").unwrap(),
    )
}

fn values(object: &Object, name: &str) -> Vec<String> {
    let attribute = object.entry.attribute(name).unwrap();
    attribute
        .values
        .iter()
        .map(|value| String::from_utf8(value.clone()).unwrap())
        .collect()
}

#[tokio::test]
async fn reads_objects() {
    let mut client = client(PASSWORD);
    let root = client.get("", &[], &[]).await.unwrap();
    assert_eq!(values(&root, "defaultNamingContext"), [BASE]);
    let domain = client.get(BASE, &[], &[]).await.unwrap();
    assert_eq!(
        (domain.class.as_str(), domain.guid.as_deref()),
        ("domainDNS", Some(GUID))
    );
    assert_eq!(domain.entry.object_name, BASE);
    assert_eq!(
        domain.entry.attribute("objectGUID").unwrap().values,
        [(0..16).collect::<Vec<u8>>()]
    );

    let group = client.get(&format!("CN=Group6,{BASE}"), &[], &[]).await.unwrap();
    assert_eq!(group.parent.as_deref(), Some(GUID));
    assert_eq!(group.rdn.as_deref(), Some("CN=Group6"));
    // More values than the server gives at once.
    assert_eq!(values(&group, "member;range=0-4").len(), 5);
    let names = ["member;range=5-*".to_owned(), "description".to_owned()];
    let rest = client.get(&group.entry.object_name, &names, &[]).await.unwrap();
    assert_eq!(values(&rest, "member;range=5-*"), [format!("CN=User5,{BASE}")]);
    assert_eq!(rest.entry.attributes.len(), 1, "{rest:?}");
    let by_guid = client.get(GUID, &["objectClass".to_owned()], &[]).await.unwrap();
    assert_eq!(by_guid.entry.object_name, BASE);
}

#[tokio::test]
async fn searches() {
    let mut client = client(PASSWORD);
    let mut request = groups();
    request.attributes = vec!["cn".to_owned()];
    let mut search = client
        .search(&request, Some(("cn", false)), Vec::new())
        .await
        .unwrap()
        .with_page_size(3);
    let mut found = Vec::new();
    let mut sizes = Vec::new();
    while let Some(page) = search.next_page().await.unwrap() {
        sizes.push(page.objects.len());
        found.extend(page.objects);
    }
    assert_eq!(sizes, [3, 3, 1]);
    assert_eq!(search.next_page().await.unwrap(), None);
    let names: Vec<_> = found.iter().flat_map(|object| values(object, "cn")).collect();
    assert_eq!(
        names,
        ["Group6", "Group5", "Group4", "Group3", "Group2", "Group1", "Group0"]
    );
    assert!(
        found
            .iter()
            .all(|object| object.class == "group" && object.entry.attributes.len() == 1)
    );

    // Searches that are given back do not count.
    for _ in 0..10 {
        let mut search = client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .with_page_size(1);
        search.next_page().await.unwrap();
        search.close().await.unwrap();
    }
    assert_eq!(
        client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .len(),
        7
    );
    for _ in 0..5 {
        client.search(&groups(), None, Vec::new()).await.unwrap();
    }
    let error = client.search(&groups(), None, Vec::new()).await.unwrap_err();
    assert!(
        error.to_string().starts_with("EnumerationContextLimitExceeded"),
        "{error}"
    );
}

#[tokio::test]
async fn stops_at_the_limits_of_the_client() {
    let mut config = config(PASSWORD);
    config.result_limits = ResultLimits {
        max_results: Some(4),
        max_bytes: None,
    };
    let mut client = AdwsClient::new(config).unwrap();
    for _ in 0..6 {
        let search = client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .with_page_size(3);
        let error = search.collect().await.unwrap_err();
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    }
}

#[tokio::test]
async fn refuses() {
    let error = client("wrong").get("", &[], &[]).await.unwrap_err();
    assert!(
        matches!(error, Error::Adws(AdwsError::Refused(0x8009_030C))),
        "{error:?}"
    );

    let mut client = client(PASSWORD);
    let error = client.get(&format!("CN=Nobody,{BASE}"), &[], &[]).await.unwrap_err();
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(fault.subcode, "DestinationUnreachable");
    let directory = fault.directory_error().unwrap();
    assert_eq!((directory.result_code, directory.matched_dn.as_str()), (Some(32), BASE));
    client.get(BASE, &[], &[]).await.unwrap();

    let mut other = config(PASSWORD);
    other.directory_port = 3268;
    let error = AdwsClient::new(other).unwrap().get("", &[], &[]).await.unwrap_err();
    assert!(error.to_string().starts_with("InvalidInstance"), "{error}");
}

#[tokio::test]
async fn a_request_that_was_given_up_leaves_no_answer() {
    let mut client = client(PASSWORD);
    client.get("", &[], &[]).await.unwrap();
    tokio::select! {
        biased;
        answer = client.get(BASE, &[], &[]) => panic!("{answer:?}"),
        // The request was sent, and is not answered yet.
        () = std::future::ready(()) => {}
    }
    let root = client.get("", &[], &[]).await.unwrap();
    assert_eq!(root.entry.object_name, "");
}

/// A domain controller may close the connection before its refusal arrives.
#[tokio::test]
async fn a_connection_closed_during_the_authentication_is_a_refusal() {
    let mut config = config(PASSWORD);
    config.connector = Some(Connector::new(|_, _| {
        let (near, mut far) = tokio::io::duplex(1000);
        tokio::spawn(async move {
            // The answer to the preamble, then the first token.
            let mut bytes = [0; 1000];
            assert_ne!(far.read(&mut bytes).await.unwrap(), 0);
            far.write_all(&[0x0A]).await.unwrap();
            assert_ne!(far.read(&mut bytes).await.unwrap(), 0);
        });
        async { Ok(near) }
    }));
    let error = AdwsClient::new(config).unwrap().get("", &[], &[]).await.unwrap_err();
    assert!(matches!(error, Error::Adws(AdwsError::Refused(0))), "{error:?}");
}
