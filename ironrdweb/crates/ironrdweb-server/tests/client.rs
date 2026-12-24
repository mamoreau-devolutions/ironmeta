//! The client with the Tokio driver, against the test server.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(unused_crate_dependencies, reason = "tests")]

use std::sync::Arc;
use std::time::Duration;

use ironrdweb_core::*;
use ironrdweb_server::{LOGIN_PATH, Login, ServerConfig, TestServer, User};
use ironrdweb_tokio::{AuthPackage, Credentials, HttpConfig, HttpError, TokioHttp};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

const RDP_PATH: &str = "/RDWeb/Pages/rdp/notes.rdp";
const ICON_PATH: &str = "/RDWeb/img/notes.png";

fn resource(id: &str, title: &str) -> Resource {
    Resource {
        id: id.into(),
        title: title.into(),
        icons: vec![Icon::new(IconSize::Pixels(32), "Png", "../img/notes.png?hash=1")],
        folders: vec!["/Office".into()],
        hosts: vec![Host {
            terminal_server: "farm".into(),
            file: Some(ResourceFile::rdp(RDP_PATH)),
        }],
        ..Resource::default()
    }
}

fn config() -> ServerConfig {
    let publisher = Publisher {
        id: "rds.example.com".into(),
        name: "Example".into(),
        resources: vec![resource("1", "Notes"), resource("2", "Secret notes")],
        ..Publisher::default()
    };
    let mut file = RdpFile::new();
    file.set("full address", "rds.example.com").unwrap();
    let mut bob = User::new("bob", "EXAMPLE", "bob's password");
    bob.hidden.push("2".into());
    let users = vec![User::new("alice", "EXAMPLE", "alice's password"), bob];
    let mut config = ServerConfig::new(Feed::new(SchemaVersion::V2_1, vec![publisher]), users);
    config.files.insert(ICON_PATH.into(), b"icon".to_vec());
    config.with_rdp_file(RDP_PATH, &file)
}

fn credentials(user: &str, package: AuthPackage) -> Credentials {
    let mut credentials = Credentials::new(user, format!("{user}'s password"));
    credentials.domain = Some("EXAMPLE".into());
    credentials.package = package;
    credentials
}

fn options() -> Options {
    Options {
        allow_http: true,
        ..Options::default()
    }
}

fn client(server: &TestServer, user: &str) -> Client<TokioHttp> {
    let http = TokioHttp::new(HttpConfig::new(credentials(user, AuthPackage::Negotiate))).unwrap();
    Client::new(http, server.feed_url(), options()).unwrap()
}

fn titles(workspace: &Workspace) -> Vec<&str> {
    workspace.feed.resources().map(Resource::name).collect()
}

/// The CA, and a server with a certificate from it for `localhost`.
fn tls() -> (Vec<u8>, Arc<rustls::ServerConfig>, Vec<u8>) {
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let (from, to) = (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(from.clone(), to.clone())
        .self_signed(DirectoryName::new_common_name("IronRDWeb test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let leaf = leaf.to_der().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.clone().into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_pkcs8().unwrap().into()),
        )
        .unwrap();
    (ca.to_der().unwrap(), Arc::new(config), leaf)
}

#[tokio::test]
async fn a_feed_with_its_files() {
    let server = TestServer::http(config()).await.unwrap();
    let client = client(&server, "alice");
    let workspace = client.feed().await.unwrap();
    assert_eq!(titles(&workspace), ["Notes", "Secret notes"]);
    assert_eq!(
        (workspace.feed.version, &workspace.url),
        (SchemaVersion::V2_1, &server.feed_url())
    );
    let targets: Vec<_> = server.asked().into_iter().map(|a| (a.status, a.target)).collect();
    let login = format!("{LOGIN_PATH}?ReturnUrl={FEED_PATH}");
    let expected = [
        (302, FEED_PATH),
        (401, &login),
        (401, &login),
        (200, &login),
        (200, FEED_PATH),
    ];
    assert_eq!(targets, expected.map(|(status, target)| (status, target.to_owned())));

    // The files come with the cookie, over the connection that is there.
    let notes = &workspace.feed.publishers[0].resources[0];
    let file = client.rdp_file(&workspace, notes.rdp_file().unwrap()).await.unwrap();
    assert_eq!(file.settings().host.as_deref(), Some("rds.example.com"));
    assert_eq!(client.icon(&workspace, notes.icon(32).unwrap()).await.unwrap(), b"icon");
    let asked = server.asked();
    assert_eq!(asked[1].target, "/RDWeb/img/notes.png?hash=1");
    assert!(
        asked
            .iter()
            .all(|a| a.connection == 0 && a.header("authorization").is_none()),
        "{asked:?}"
    );

    // The next login, when the cookie is too old or the connection gone.
    server.forget_cookies();
    client.feed().await.unwrap();
    server.change(|config| config.close = true);
    client.feed().await.unwrap();
    client.feed().await.unwrap();

    // Another user has another feed; one with the cookie of a login needs no password.
    server.change(|config| config.close = false);
    let bob = self::client(&server, "bob");
    assert_eq!(titles(&bob.feed().await.unwrap()), ["Notes"]);
    let mut session = Session::new(server.feed_url(), options()).unwrap();
    session.set_cookie(".ASPXAUTH", bob.login_cookie().unwrap()).unwrap();
    let kept = Client::with_session(TokioHttp::new(HttpConfig::default()).unwrap(), session);
    assert_eq!(titles(&kept.feed().await.unwrap()), ["Notes"]);
}

#[tokio::test]
async fn logins() {
    let server = TestServer::http(config()).await.unwrap();
    for login in [Login::Windows, Login::Cookie] {
        for schemes in [vec!["Negotiate", "NTLM"], vec!["Negotiate"], vec!["NTLM"]] {
            server.change(|config| {
                config.login = login;
                config.schemes.clone_from(&schemes);
            });
            for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
                let http = TokioHttp::new(HttpConfig::new(credentials("alice", package))).unwrap();
                let client = Client::new(http, server.feed_url(), options()).unwrap();
                let feed = client.feed().await;
                assert!(feed.is_ok(), "{login:?} {schemes:?} {package:?} {feed:?}");
            }
        }
    }
    let end = |credentials: Option<Credentials>| async {
        let http = HttpConfig {
            credentials,
            ..HttpConfig::default()
        };
        let client = Client::new(TokioHttp::new(http).unwrap(), server.feed_url(), options()).unwrap();
        client.feed().await.unwrap_err()
    };
    let mut wrong = credentials("alice", AuthPackage::Ntlm);
    wrong.password = "wrong".into();
    assert!(matches!(end(Some(wrong)).await, ClientError::Feed(Error::Unauthorized)));
    assert!(matches!(end(None).await, ClientError::Feed(Error::Unauthorized)));
    server.change(|config| config.schemes = vec!["Basic"]);
    let refused = end(Some(credentials("alice", AuthPackage::Ntlm))).await;
    assert!(matches!(refused, ClientError::Feed(Error::Unauthorized)));

    // Version 1.1 for clients that want it.
    server.change(|config| config.login = Login::None);
    let options = Options {
        version: SchemaVersion::V1_1,
        ..options()
    };
    let http = TokioHttp::new(HttpConfig::default()).unwrap();
    let workspace = Client::new(http, server.feed_url(), options)
        .unwrap()
        .feed()
        .await
        .unwrap();
    assert_eq!(workspace.feed.version, SchemaVersion::V1_1);
}

/// The login is bound to the TLS connection, and the certificate is checked.
#[tokio::test]
async fn over_tls() {
    let (ca, tls, certificate) = tls();
    let mut config = config();
    config.require_channel_binding = true;
    let server = TestServer::https(config, tls, certificate).await.unwrap();
    for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
        let mut http = HttpConfig::new(credentials("alice", package));
        http.tls.ca_certificate = Some(ca.clone());
        http.tls.exclude_system_roots = true;
        let client = Client::new(TokioHttp::new(http).unwrap(), server.feed_url(), Options::default()).unwrap();
        assert_eq!(client.feed().await.unwrap().feed.resources().count(), 2);
    }
    let mut http = HttpConfig::new(credentials("alice", AuthPackage::Ntlm));
    server.asked();
    let untrusted = Client::new(
        TokioHttp::new(http.clone()).unwrap(),
        server.feed_url(),
        Options::default(),
    )
    .unwrap();
    assert!(matches!(
        untrusted.feed().await,
        Err(ClientError::Http(HttpError::Io(_)))
    ));
    assert!(server.asked().is_empty());
    http.tls.trust_server_certificate = true;
    let any = Client::new(TokioHttp::new(http).unwrap(), server.feed_url(), Options::default()).unwrap();
    any.feed().await.unwrap();
}

fn page(status: u16, name: &str, value: &str) -> Response {
    Response {
        status,
        headers: vec![(name.into(), value.into())],
        body: Vec::new(),
    }
}

/// Another host asks for the credentials, and gets none.
#[tokio::test]
async fn other_hosts_get_no_credentials() {
    let server = TestServer::http(config()).await.unwrap();
    let mut other = config();
    other.login = Login::Windows;
    let other = TestServer::http(other).await.unwrap();
    let elsewhere = other.url(RDP_PATH);
    server.change(|config| {
        config
            .pages
            .insert("/away".into(), page(302, "Location", elsewhere.as_str()));
    });
    for (link, count) in [(elsewhere.as_str(), 0), ("/away", 0)] {
        let client = client(&server, "alice");
        let workspace = client.feed().await.unwrap();
        let end = client.rdp_file(&workspace, &ResourceFile::rdp(link)).await;
        assert!(
            matches!(&end, Err(ClientError::Feed(Error::OtherHost { url })) if *url == elsewhere),
            "{end:?}"
        );
        assert_eq!(other.asked().len(), count);
    }
    let options = Options {
        other_hosts: OtherHosts::WithoutCredentials,
        ..options()
    };
    let http = TokioHttp::new(HttpConfig::new(credentials("alice", AuthPackage::Ntlm))).unwrap();
    let client = Client::new(http, server.feed_url(), options).unwrap();
    let workspace = client.feed().await.unwrap();
    for link in [elsewhere.as_str(), "/away"] {
        let end = client.rdp_file(&workspace, &ResourceFile::rdp(link)).await;
        assert!(matches!(end, Err(ClientError::Feed(Error::Unauthorized))));
        let asked = other.asked();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].header("authorization").is_none() && asked[0].header("cookie").is_none());
    }
    other.change(|config| config.login = Login::None);
    client.rdp_file(&workspace, &ResourceFile::rdp("/away")).await.unwrap();
    assert!(matches!(
        client
            .rdp_file(
                &workspace,
                &ResourceFile {
                    extension: ".exe".into(),
                    url: RDP_PATH.into()
                }
            )
            .await,
        Err(ClientError::Feed(Error::UnsafeFile { .. }))
    ));
}

#[tokio::test]
async fn servers_that_do_not_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // One that says nothing, and one that says too much.
        let (_silent, _) = listener.accept().await.unwrap();
        let (mut endless, _) = listener.accept().await.unwrap();
        endless.read_exact(&mut [0; 16]).await.unwrap();
        endless.write_all(b"HTTP/1.1 200 -\r\n\r\n").await.unwrap();
        while endless.write_all(&[b' '; 65_536]).await.is_ok() {}
    });
    let config = HttpConfig {
        timeout: Duration::from_millis(300),
        ..HttpConfig::default()
    };
    let silent = Client::new(TokioHttp::new(config).unwrap(), feed.clone(), options()).unwrap();
    assert!(matches!(
        silent.feed().await,
        Err(ClientError::Http(HttpError::TimedOut))
    ));
    let endless = Client::new(TokioHttp::new(HttpConfig::default()).unwrap(), feed.clone(), options()).unwrap();
    let workspace = Workspace {
        feed: Feed::new(SchemaVersion::V2_0, Vec::new()),
        url: feed,
    };
    let end = endless.rdp_file(&workspace, &ResourceFile::rdp("/")).await;
    assert!(
        matches!(end, Err(ClientError::Http(HttpError::TooLarge { max: MAX_RDP_LEN }))),
        "{end:?}"
    );
    server.await.unwrap();
}
