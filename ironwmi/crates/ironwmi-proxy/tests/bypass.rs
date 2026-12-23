//! Requests written so that a policy could read another one than the server.

#![allow(clippy::unwrap_used, clippy::panic)]

use ironwmi_proxy::{DeniedClasses, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{AssociationFilter, AssociationKind, Instance, Reference, Settings, Value, request};
use ironwmi_tokio::{Credentials, WinRmClient, WinRmConnector};

const NAMESPACE: &str = "root\\cimv2";

/// The server reads it as `SELECT Name, x FROM Win32_Process`, with a condition that every process meets. The policy
/// took `'x'FROM` for one word, and saw the class `Other` only.
const HIDDEN_FROM: &str = "SELECT Name,'x'FROM Win32_Process WHERE NOT x ISA 'Other'";

async fn clients() -> (WinRmServer, WinRmProxy, WinRmClient, WinRmClient) {
    let mut repository = Repository::new();
    for handle in ["4", "100"] {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text("a".into()))
                .with("Handle", Value::Text(handle.into())),
        );
    }
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Service", "").with("Name", Value::Text("s".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let upstream = WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
    );
    let direct = upstream.clone().connect(NAMESPACE).await.unwrap();
    let proxy = WinRmProxy::start(
        ServerConfig::with_user("alice", "proxy secret"),
        upstream,
        DeniedClasses::new(["Win32_Process"]),
    )
    .await
    .unwrap();
    let client = WinRmClient::connect_ntlm(
        &proxy.address().to_string(),
        Credentials::new("alice".to_owned(), "proxy secret".to_owned()),
        NAMESPACE,
    )
    .await
    .unwrap();
    (server, proxy, direct, client)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_query_that_hides_its_class() {
    let (_server, _proxy, mut direct, mut client) = clients().await;
    assert_eq!(direct.query(HIDDEN_FROM).await.unwrap().len(), 2);
    let denied = client.query(HIDDEN_FROM).await;
    assert!(format!("{denied:?}").contains("AccessDenied"), "{denied:?}");
    assert_eq!(client.query("SELECT * FROM Win32_Service").await.unwrap().len(), 1);
}

/// The object of an association filter may have a resource URI that is only the name of a class.
#[tokio::test(flavor = "multi_thread")]
async fn an_association_filter_with_a_bare_class() {
    let (_server, _proxy, _direct, mut client) = clients().await;
    let mut object = Reference::new(NAMESPACE, "Win32_Process", &[("Handle", "4")]);
    object.resource_uri = "Win32_Process".to_owned();
    let filter = AssociationFilter {
        result_class: Some("Win32_Service".into()),
        ..AssociationFilter::default()
    };
    let envelope = request::enumerate_associated(NAMESPACE, &object, AssociationKind::Associators, &filter, 10)
        .envelope(&Settings::new("http://proxy:5985/wsman"), "uuid:1");
    let response = client.forward(&envelope).await.unwrap();
    assert!(response.contains("w:AccessDenied"), "{response}");
}

/// The policy judged the first element of a name, whatever its namespace; the server may read the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_decoy_filter_is_not_forwarded() {
    let (_server, _proxy, _direct, mut client) = clients().await;
    let envelope = request::enumerate_wql(NAMESPACE, "SELECT * FROM Win32_Process", 10)
        .envelope(&Settings::new("http://proxy:5985/wsman"), "uuid:1");
    let decoy = r#"<x:Filter xmlns:x="urn:x">SELECT * FROM Win32_Service</x:Filter><w:Filter "#;
    let hidden = envelope.replacen("<w:Filter ", decoy, 1);
    assert_ne!(hidden, envelope);
    let response = client.forward(&hidden).await.unwrap();
    assert!(response.contains("w:SchemaValidationError"), "{response}");
}
