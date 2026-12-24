//! Logging in as a group managed service account: its password from the test server, and a Kerberos login with it, with a
//! KDC in this process.

#![expect(clippy::expect_used, reason = "test code")]

mod kdc;

use core::cell::RefCell;
use core::time::Duration;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironldap_connector::{ConnectorError, Credentials, SspiPackage};
use ironldap_pdu::ad::{AccountPassword, ManagedPassword};
use ironldap_pdu::{Change, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode};
use ironldap_server::{Directory, KerberosService, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, Error, LogOnError, ManagedAccount, Result};
use kdc::{ClientName, PASSWORD, SERVICE, TestKdc, USER};

const BASE: &str = "DC=example,DC=com";
const ACCOUNT: &str = "CN=alice,DC=example,DC=com";
const READER: &str = "CN=reader,DC=example,DC=com";
const REALM: &str = "EXAMPLE.COM";
const DAY: Duration = Duration::from_secs(86_400);
const MINUTE: Duration = Duration::from_secs(60);

/// A password with lone surrogates, like a real one, that ends with `last`.
fn units(last: u16) -> Vec<u8> {
    let units = [0xDC00, 0x41, 0xD800, 0xD83D, 0xDE00, 1, last];
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}

/// `MSDS-MANAGEDPASSWORD_BLOB` ([MS-ADTS] 2.2.19).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn blob(current: &[u8], previous: Option<&[u8]>, query: Duration, unchanged: Duration) -> Vec<u8> {
    let mut blob = vec![0; 16];
    let mut put = |header: usize, value: &[u8]| {
        let offset = u16::try_from(blob.len()).expect("offset");
        blob[header..header + 2].copy_from_slice(&offset.to_le_bytes());
        blob.extend_from_slice(value);
    };
    put(8, &[current, &[0, 0]].concat());
    if let Some(previous) = previous {
        put(10, &[previous, &[0, 0]].concat());
    }
    for (header, interval) in [(12, query), (14, unchanged)] {
        let units = u64::try_from(interval.as_nanos() / 100).expect("interval");
        put(header, &units.to_le_bytes());
    }
    blob[0] = 1;
    let len = u32::try_from(blob.len()).expect("length");
    blob[4..8].copy_from_slice(&len.to_le_bytes());
    blob
}

fn directory(blob: Vec<u8>) -> Directory {
    Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            READER,
            [("sAMAccountName", vec!["reader"]), ("userPassword", vec![PASSWORD])],
        )
        .with_entry(
            ACCOUNT,
            [
                ("sAMAccountName", vec![USER.as_bytes().to_vec()]),
                (ManagedPassword::ATTRIBUTE, vec![blob]),
            ],
        )
}

async fn connect(server: &Server, auth: Auth) -> Result<Client> {
    let (stream, end) = tokio::io::duplex(64 * 1024);
    let serving = server.clone();
    tokio::spawn(async move { serving.serve(end).await });
    let mut config = ClientConfig::new("server.example.com").with_auth(auth);
    config.allow_cleartext_password = true;
    Client::connect_with_stream(stream, &config).await
}

fn reader() -> Auth {
    Auth::Sasl(Credentials::new("EXAMPLE\\reader", PASSWORD).with_package(SspiPackage::Ntlm))
}

/// Changes the password that the directory gives.
async fn change(server: &Server, blob: Vec<u8>) {
    let client = connect(server, reader()).await.expect("bind");
    let new = PartialAttribute::new(ManagedPassword::ATTRIBUTE, [blob]);
    let request = ModifyRequest {
        object: ACCOUNT.to_owned(),
        changes: vec![Change {
            operation: ModifyOperation::Replace,
            modification: new,
        }],
    };
    client.modify(request, Vec::new()).await.expect("modify");
}

/// The logins to a service of a domain, whose KDC follows the changes of the password.
#[tokio::test]
async fn kerberos_logins_through_changes() {
    let kdc = TestKdc::new(REALM, ClientName(1, &[USER]));
    let service = KerberosService::new(SERVICE, REALM, kdc.service_key());
    let in_use = Arc::clone(&kdc.password);
    let kdc = kdc.start().await;
    let server = Server::new(
        directory(blob(&units(0x61), None, DAY, DAY)),
        ServerConfig {
            kerberos: Some(service),
            ..ServerConfig::default()
        },
    );
    let set = |last: u16| {
        // What a KDC makes the key from.
        let units: Vec<u16> = units(last)
            .as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        *in_use.lock().expect("lock") = String::from_utf16_lossy(&units);
    };
    let reads = AtomicUsize::new(0);
    let account = ManagedAccount::new(ACCOUNT, async || {
        reads.fetch_add(1, Ordering::Relaxed);
        connect(&server, reader()).await
    });
    let attempts = AtomicUsize::new(0);
    let log_on = async || {
        attempts.store(0, Ordering::Relaxed);
        let log_on = async |password: &AccountPassword| {
            attempts.fetch_add(1, Ordering::Relaxed);
            let credentials = Credentials::new(format!("{USER}@{REALM}"), password.to_text().as_str())
                .with_package(SspiPackage::Kerberos)
                .with_kdc_url(&kdc)
                .with_spn(SERVICE);
            connect(&server, Auth::Sasl(credentials)).await?.who_am_i().await
        };
        let is_refused = |error: &Error| matches!(error, Error::Connector(ConnectorError::Sspi(_)));
        account.log_on(log_on, is_refused).await
    };
    let counts = || (reads.load(Ordering::Relaxed), attempts.load(Ordering::Relaxed));
    let me = format!("dn:{ACCOUNT}");

    set(0x61);
    assert_eq!(log_on().await.unwrap(), me);
    assert_eq!(counts(), (1, 1));

    // The password is kept.
    assert_eq!(log_on().await.unwrap(), me);
    assert_eq!(counts(), (1, 1));

    // It changed earlier than announced: the refusal has it read again.
    change(&server, blob(&units(0x62), Some(&units(0x61)), DAY, DAY)).await;
    set(0x62);
    assert_eq!(log_on().await.unwrap(), me);
    assert_eq!(counts(), (2, 2));

    // The KDC does not have the new one yet: the one before still works, after the new one is refused.
    set(0x61);
    assert_eq!(log_on().await.unwrap(), me);
    assert_eq!(counts(), (2, 2));

    // Neither does: each is tried once, and the login's own error comes out.
    set(0x63);
    let error = log_on().await.unwrap_err();
    assert!(
        matches!(error, LogOnError::LogOn(Error::Connector(ConnectorError::Sspi(_)))),
        "{error:?}"
    );
    assert_eq!(counts(), (3, 2));
}

/// When a password is read again, and in what order the two are tried, without a KDC.
#[tokio::test]
async fn reads_and_order() {
    let (old, new) = (units(0x61), units(0x62));

    // The last minutes of a password, and no time to keep it.
    let server = Server::new(
        directory(blob(&new, Some(&old), Duration::ZERO, MINUTE)),
        ServerConfig::default(),
    );
    let reads = AtomicUsize::new(0);
    let account = ManagedAccount::new(ACCOUNT, async || {
        reads.fetch_add(1, Ordering::Relaxed);
        connect(&server, reader()).await
    });
    let tried = RefCell::new(Vec::new());
    let refuse = async |password: &AccountPassword| {
        tried.borrow_mut().push(password.as_bytes().to_vec());
        Err::<(), _>("refused")
    };
    let error = account.log_on(refuse, |_| true).await.unwrap_err();
    assert!(matches!(error, LogOnError::LogOn("refused")), "{error:?}");
    assert_eq!(tried.take(), [old.clone(), new.clone()]);
    assert_eq!(reads.load(Ordering::Relaxed), 1);

    // An error that is not about the password ends the login.
    account.log_on(refuse, |_| false).await.unwrap_err();
    assert_eq!(tried.take(), std::slice::from_ref(&old));
    assert_eq!(reads.load(Ordering::Relaxed), 2);

    // Logins that start together read the password once.
    change(&server, blob(&new, Some(&old), DAY, DAY)).await;
    let (first, second) = tokio::join!(account.password(), account.password());
    assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
    assert_eq!(reads.load(Ordering::Relaxed), 3);

    // After a refusal, when no new password can be read, the refusal is the error.
    let connections = Mutex::new(vec![connect(&server, reader()).await.unwrap()]);
    let account = ManagedAccount::new(ACCOUNT, async || {
        let client = connections.lock().expect("lock").pop();
        client.ok_or_else(|| Error::Config(String::from("no connection")))
    });
    account.password().await.unwrap();
    let error = account.log_on(refuse, |_| true).await.unwrap_err();
    assert!(matches!(error, LogOnError::LogOn("refused")), "{error:?}");
    assert_eq!(tried.take(), [new, old]);
}

#[tokio::test]
async fn unreadable_passwords() {
    let server = Server::new(directory(blob(&units(0x61), None, DAY, DAY)), ServerConfig::default());

    let clear = Auth::Simple {
        name: READER.to_owned(),
        password: PASSWORD.to_owned(),
    };
    let client = connect(&server, clear).await.unwrap();
    let error = client.read_managed_password(ACCOUNT).await.unwrap_err();
    assert!(error.to_string().contains("encrypted connection"), "{error}");

    let client = connect(&server, reader()).await.unwrap();
    let password = client.read_managed_password(ACCOUNT).await.unwrap().unwrap();
    assert_eq!(password.current.as_bytes(), units(0x61));
    assert!(client.read_managed_password(READER).await.unwrap().is_none());
    let error = client.read_managed_password("CN=none,DC=example,DC=com").await;
    assert_eq!(error.unwrap_err().result_code(), Some(ResultCode::NO_SUCH_OBJECT));

    let account = ManagedAccount::new(READER, async || connect(&server, reader()).await);
    let error = account.password().await.unwrap_err();
    assert!(error.to_string().contains("no managed password"), "{error}");
}
