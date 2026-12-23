//! Kerberos logins to the test server, with the tickets of a KDC in the process.

use std::sync::Arc;

use ironsmb_server::{KerberosService, User};
use ironsmb_tokio::connector::SspiPackage;
use ironsmb_tokio::{Client, ClientConfig, Credentials, Error, Session};

use crate::common::{Fixture, SHARE, patient};
use crate::kdc::{self, TestKdc};

const REALM: &str = "EXAMPLE.COM";

/// Logs in with a ticket of `EXAMPLE.COM` to a server of `realm` with one user.
async fn log_in(
    package: SspiPackage,
    realm: &str,
    user: User,
    config: ClientConfig,
) -> (Fixture, Result<Session, Error>) {
    let kdc = TestKdc::new(REALM);
    let spn = format!("cifs/{}", kdc::SERVICE_HOST);
    let service = KerberosService::with_key(&spn, realm, kdc.service_key()).with_netbios_domain("CORP");
    let fixture = Fixture::with_config(|mut config| {
        config.users = vec![user];
        // Whoever is no user is not let in as a guest instead.
        config.unknown_users_are_guests = true;
        config.with_kerberos(service)
    })
    .await;
    let client = Client::connect_stream(fixture.connect(), "localhost", patient(config))
        .await
        .expect("connect")
        .with_network_client(Arc::new(kdc));
    let credentials = Credentials {
        domain: Some(REALM.to_owned()),
        kdc_url: Some(kdc::URL.to_owned()),
        spn: Some(spn),
        ..Credentials::new(kdc::USER, kdc::PASSWORD).with_package(package)
    };
    let session = client.authenticate(&credentials).await;
    (fixture, session)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_logs_in_on_every_dialect() {
    for dialect in ironsmb_tokio::pdu::Dialect::ALL {
        for package in [SspiPackage::Kerberos, SspiPackage::Negotiate] {
            // The password of the user does not count.
            let config = ClientConfig {
                require_signing: true,
                ..ClientConfig::default().with_dialect_range(dialect, dialect)
            };
            let (fixture, session) = log_in(package, REALM, User::new(kdc::USER, "unrelated"), config).await;
            let session = session.expect("log in");
            let tree = session.tree_connect(SHARE).await.expect("tree connect");
            tree.write_file("a.txt", b"kerberos").await.expect("write");
            assert_eq!(std::fs::read(fixture.path("a.txt")).expect("read"), b"kerberos");
            session.reauthenticate().await.expect("reauthenticate");
            assert_eq!(tree.read_file("a.txt").await.expect("read"), b"kerberos");
        }
    }
}

/// The same name in a realm that the server's trusts is someone else.
#[tokio::test(flavor = "multi_thread")]
async fn the_realm_of_the_client_counts() {
    let user = || User::new(kdc::USER, kdc::PASSWORD);
    for (realm, user, accepted) in [
        (REALM, user(), true),
        (REALM, user().with_domain("corp"), true),
        (REALM, user().with_domain("OTHER.COM"), false),
        (REALM, User::new("bob", kdc::PASSWORD), false),
        ("OTHER.COM", user(), false),
        ("OTHER.COM", user().with_domain("corp"), false),
        ("OTHER.COM", user().with_domain("example.com"), true),
    ] {
        let case = format!("{user:?} of a server of {realm}");
        let (_fixture, session) = log_in(SspiPackage::Kerberos, realm, user, ClientConfig::default()).await;
        match session {
            Ok(_) => assert!(accepted, "{case}"),
            Err(error) => assert!(
                !accepted && error.to_string().contains("LOGON_FAILURE"),
                "{case}: {error}"
            ),
        }
    }
}

/// A server with a service key still takes NTLM.
#[tokio::test]
async fn ntlm_goes_on_beside_kerberos() {
    let fixture = Fixture::with_config(|config| {
        config.with_kerberos(KerberosService::with_password("cifs/server", REALM, "svc", "secret").expect("key"))
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("a.txt", b"ntlm").await.expect("write");
}
