//! Live WinRM tests: run only with the `winrm` feature and when `IRONWMI_WINRM_SERVER` (`server` or
//! `server:port`), `IRONWMI_TEST_USER` (`DOMAIN\user`, an administrator) and `IRONWMI_TEST_PASSWORD` are set.
#![cfg(feature = "winrm")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_tokio::wmio::{CimBaseType, CimValue};
use ironwmi_tokio::wsman::Value;
use ironwmi_tokio::{AuthPackage, Credentials, WinRmClient};

async fn connect() -> Option<WinRmClient> {
    let server = std::env::var("IRONWMI_WINRM_SERVER").ok()?;
    let user = std::env::var("IRONWMI_TEST_USER").ok()?;
    let password = std::env::var("IRONWMI_TEST_PASSWORD").ok()?;
    Some(
        WinRmClient::connect(&server, Credentials::new(user, password), "root\\cimv2")
            .await
            .expect("connect"),
    )
}

/// The same `Win32_OperatingSystem` query as over DCOM, then a `Get` and a method call.
#[tokio::test(flavor = "multi_thread")]
async fn operating_system_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    let os = &os[0];
    assert_eq!(os.class_name.as_deref(), Some("Win32_OperatingSystem"));
    assert!(os.text("Caption").expect("Caption").contains("Windows"));
    assert!(matches!(
        os.get("LastBootUpTime").and_then(Value::to_cim_untyped),
        Some(CimValue::DateTime(_))
    ));
    assert!(
        os.get("NumberOfProcesses")
            .and_then(|v| v.to_cim(CimBaseType::Uint32.into()))
            .is_some()
    );

    client.set_batch_size(20);
    let services = client
        .query("SELECT Name, State FROM Win32_Service")
        .await
        .expect("multi-page query");
    assert!(services.len() > 10);
    assert!(services.iter().any(|s| s.text("Name") == Some("WinRM")));

    let winmgmt = client.get("Win32_Service", &[("Name", "Winmgmt")]).await.expect("Get");
    assert_eq!(winmgmt.text("State"), Some("Running"));

    let output = client
        .invoke("Win32_Service", &[("Name", "Winmgmt")], "InterrogateService", &[])
        .await
        .expect("Invoke");
    assert!(output.text("ReturnValue").is_some());

    let fault = client.get("Win32_Service", &[("Name", "NoSuchService")]).await;
    assert!(
        matches!(
            fault,
            Err(ironwmi_tokio::Error::WsMan(ironwmi_tokio::wsman::Error::Fault(_)))
        ),
        "{fault:?}"
    );
    client.close().await.expect("close");
}

/// Kerberos, and SPNEGO with Kerberos, when `IRONWMI_TEST_KDC` (`tcp://kdc.example.com:88`) is set;
/// `IRONWMI_WINRM_SERVER` must then be the server's FQDN (SPN `HTTP/fqdn`).
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_over_winrm() {
    let (Ok(server), Ok(user), Ok(password), Ok(kdc)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
        std::env::var("IRONWMI_TEST_KDC"),
    ) else {
        return;
    };
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let mut credentials = Credentials::new(user.clone(), password.clone()).with_package(package);
        credentials.kdc_url = Some(kdc.clone());
        let mut client = WinRmClient::connect(&server, credentials, "root\\cimv2")
            .await
            .unwrap_or_else(|e| panic!("connect with {package:?}: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .unwrap_or_else(|e| panic!("query with {package:?}: {e}"));
        assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
        client.close().await.expect("close");
    }
}
