//! Live tests against a Windows server. They do nothing unless `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER`
//! (`DOMAIN\user`, an administrator) and `IRONWMI_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{Credentials, WmiClient};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn target() -> Option<(String, Credentials)> {
    let server = env("IRONWMI_TEST_SERVER")?;
    let credentials = Credentials::new(env("IRONWMI_TEST_USER")?, env("IRONWMI_TEST_PASSWORD")?);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    Some((server, credentials))
}

#[tokio::test(flavor = "multi_thread")]
async fn operating_system_query() {
    let Some((server, credentials)) = target() else { return };
    let client = WmiClient::connect(&server, credentials, "root\\cimv2")
        .await
        .expect("connect");

    let instances = client
        .query_instances("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(instances.len(), 1);
    let os = &instances[0];
    assert_eq!(os.instance.class_name, "Win32_OperatingSystem");
    let caption = os.get("Caption").and_then(CimValue::as_str).expect("Caption");
    assert!(caption.contains("Windows"), "{caption}");
    assert!(matches!(os.get("Version"), Some(CimValue::String(_))));
    assert!(matches!(os.get("LastBootUpTime"), Some(CimValue::DateTime(_))));

    // Paging: more services than one page holds.
    let mut results = client
        .exec_query(
            &ironwmi_tokio::connector::Query::new("SELECT Name, State FROM Win32_Service"),
            7,
        )
        .await
        .expect("query services");
    let mut services = 0;
    let mut pages = 0;
    while let Some(page) = results.next_page().await.expect("page") {
        pages += 1;
        for service in page.instances() {
            assert!(service.get("Name").and_then(CimValue::as_str).is_some());
            services += 1;
        }
    }
    assert!(services > 7 && pages > 1, "{services} services in {pages} pages");

    let error = client
        .query("SELECT * FROM NoSuchClass_Ironwmi")
        .await
        .expect_err("invalid class");
    assert!(error.status().is_some(), "{error}");

    client.close().await.expect("close");
}
