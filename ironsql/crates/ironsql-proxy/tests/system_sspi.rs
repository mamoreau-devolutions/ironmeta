//! Windows' own SSPI against `ironsql-server`: with an account, and as the current user.
//!
//! The server has to know the current user. So [`as_the_current_user`] runs this program again as `runas /netonly` would:
//! the user of this computer, who is `EXAMPLE\alice` for the network. Windows checks no password for that. The tests named
//! `current_user_*` do nothing elsewhere.

#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(unsafe_code, reason = "acts as other users")]

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::{Arc, Barrier, Mutex, OnceLock};

use ironsql_proxy::{ForwardAll, LoginAuthenticator, LoginDecision, TerminateConfig};
use ironsql_server::{
    Authenticator, ClientIdentity, Handler, LoginRequest, Query, Reply, ServerConfig, ServerTlsConfig, Session,
};
use ironsql_tokio::connector::{ConnectorError, WindowsUser};
use ironsql_tokio::{
    Client, Config, Credentials, EncryptionMode, Error, Pool, PoolOptions, SspiBackend, SspiCredentials, SspiPackage,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use windows_sys::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW, RevertToSelf,
};

#[path = "common/net.rs"]
mod net;
#[path = "common/net_only.rs"]
mod net_only;

use net::{MemoryListener, MemoryServer};

/// Set for the process of the current user.
const AS_CURRENT_USER: &str = "IRONSQL_TEST_AS_CURRENT_USER";
const DOMAIN: &str = "EXAMPLE";
const ALICE: (&str, &str) = ("alice", "Alice-Passw0rd");
const BOB: (&str, &str) = ("bob", "Bob-Passw0rd");
const PACKAGES: [SspiPackage; 2] = [SspiPackage::Ntlm, SspiPackage::Negotiate];
/// TDS 7.4 and TDS 8.0.
const MODES: [EncryptionMode; 2] = [EncryptionMode::On, EncryptionMode::Strict];

/// Takes alice and bob, whose logins are bound to its certificate, and answers every query with the number of the session.
struct Users {
    authenticator: LoginAuthenticator,
    /// The logins, in the order in which the server took them.
    logins: Arc<Mutex<Vec<String>>>,
}

/// Notes who logged in.
struct Noting {
    authenticator: LoginAuthenticator,
    logins: Arc<Mutex<Vec<String>>>,
}

impl Authenticator for Noting {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        let decision = self.authenticator.authenticate(request);
        if matches!(decision, LoginDecision::Accept | LoginDecision::AcceptWithToken(_)) {
            self.logins.lock().unwrap().push(self.identity().unwrap().name);
        }
        decision
    }

    fn identity(&self) -> Option<ClientIdentity> {
        self.authenticator.identity()
    }
}

impl Handler for Users {
    fn login(&self, _request: &LoginRequest) -> LoginDecision {
        unreachable!("there is an authenticator")
    }

    fn authenticator(&self) -> Option<Box<dyn Authenticator + Send>> {
        Some(Box::new(Noting {
            authenticator: self.authenticator.clone(),
            logins: Arc::clone(&self.logins),
        }))
    }

    async fn query(&self, session: &mut Session, _query: Query) -> Vec<Reply> {
        vec![Reply::scalar("spid", i32::from(session.id()))]
    }
}

fn certificate() -> (ServerTlsConfig, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap()
        .to_der()
        .unwrap();
    let tls = ServerTlsConfig::new(vec![certificate.clone()], key.to_pkcs8().unwrap()).unwrap();
    (tls, certificate)
}

/// That of all the servers.
fn tls() -> &'static (ServerTlsConfig, Vec<u8>) {
    static TLS: OnceLock<(ServerTlsConfig, Vec<u8>)> = OnceLock::new();
    TLS.get_or_init(certificate)
}

fn server_bound_to(certificate: &[u8]) -> (MemoryServer, Arc<Mutex<Vec<String>>>) {
    ironsql_tokio::testing::set_connector(|host, port| {
        (host == "127.0.0.1").then(|| net::connect(port).ok()).flatten()
    });
    let logins = Arc::default();
    let users = Users {
        authenticator: LoginAuthenticator::new("SQLTEST")
            .with_windows_user(DOMAIN, ALICE.0, ALICE.1)
            .with_windows_user(DOMAIN, BOB.0, BOB.1)
            .with_channel_binding(certificate, true),
        logins: Arc::clone(&logins),
    };
    let config = ServerConfig {
        tls: Some(tls().0.clone()),
        ..ServerConfig::default()
    };
    (MemoryServer::start(config, users), logins)
}

fn server() -> (MemoryServer, Arc<Mutex<Vec<String>>>) {
    server_bound_to(&tls().1)
}

fn config(port: u16, mode: EncryptionMode, credentials: SspiCredentials) -> Config {
    let mut config = Config::new();
    config.set_server(&format!("127.0.0.1,{port}")).unwrap();
    config.credentials = Credentials::Sspi(credentials);
    config.encryption = mode;
    config.trust_server_certificate = true;
    if mode == EncryptionMode::Strict {
        // It ignores `trust_server_certificate`.
        config.server_certificate_sha256 = Some(ironsql_tokio::connector::certificate::sha256(&tls().1));
    }
    config
}

/// An account, with Windows' library.
fn account(package: SspiPackage, (user, password): (&str, &str)) -> SspiCredentials {
    SspiCredentials {
        package,
        backend: SspiBackend::System,
        username: format!("{DOMAIN}\\{user}"),
        password: password.to_owned(),
        channel_binding: true,
        ..SspiCredentials::default()
    }
}

/// The current user, with the default library.
fn current_user(package: SspiPackage) -> SspiCredentials {
    SspiCredentials {
        package,
        channel_binding: true,
        ..SspiCredentials::default()
    }
}

async fn spid(client: &mut Client) -> i32 {
    let row = client.query("SPID", &[]).await.unwrap().into_row().await.unwrap();
    row.unwrap().get(0).unwrap()
}

/// Logs in with every package over TDS 7.4 and 8.0, each time as `user`.
async fn log_in(credentials: impl Fn(SspiPackage) -> SspiCredentials, user: &str) {
    let (server, logins) = server();
    for mode in MODES {
        for package in PACKAGES {
            let mut client = Client::connect(config(server.address().port(), mode, credentials(package)))
                .await
                .unwrap_or_else(|error| panic!("{mode:?} {package:?}: {error}"));
            spid(&mut client).await;
            assert_eq!(
                logins.lock().unwrap().pop().as_deref(),
                Some(user),
                "{mode:?} {package:?}"
            );
        }
    }
}

#[tokio::test]
async fn an_account() {
    log_in(|package| account(package, BOB), BOB.0).await;
}

/// The server takes neither another password, nor a login that is bound to another certificate or to none.
#[tokio::test]
async fn what_the_server_refuses() {
    let (server, _) = server();
    let (other, _) = server_bound_to(&certificate().1);
    for mode in MODES {
        for package in PACKAGES {
            let mut unbound = account(package, ALICE);
            unbound.channel_binding = false;
            for (case, server, credentials) in [
                ("password", &server, account(package, (ALICE.0, "wrong"))),
                ("binding", &other, account(package, ALICE)),
                ("no binding", &server, unbound),
            ] {
                let error = Client::connect(config(server.address().port(), mode, credentials))
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), Some(18452), "{case} {mode:?} {package:?}: {error}");
            }
        }
    }
}

/// Windows finds the KDC by itself: a KDC URL is not ignored, and does not change the library.
#[tokio::test]
async fn a_kdc_url_is_an_error() {
    let (server, logins) = server();
    for credentials in [
        account(SspiPackage::Kerberos, ALICE),
        account(SspiPackage::Negotiate, ALICE),
        current_user(SspiPackage::Negotiate),
    ] {
        let credentials = SspiCredentials {
            kdc_url: Some(String::from("https://proxy.example.com/KdcProxy")),
            ..credentials
        };
        let error = Client::connect(config(server.address().port(), EncryptionMode::On, credentials))
            .await
            .unwrap_err();
        let Error::Connector(ConnectorError::Config(reason)) = &error else {
            panic!("{error:?}");
        };
        assert!(reason.contains("KDC"), "{reason}");
    }
    assert!(logins.lock().unwrap().is_empty());
}

/// Accounts that log in at the same time, also with a wrong password in between, do not disturb each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accounts_at_the_same_time() {
    let (server, logins) = server();
    let port = server.address().port();
    let mut tasks = tokio::task::JoinSet::new();
    for number in 0..24 {
        let (user, is_right) = match number % 3 {
            0 => (ALICE, true),
            1 => (BOB, true),
            _ => ((ALICE.0, "wrong"), false),
        };
        let config = config(port, EncryptionMode::On, account(PACKAGES[number / 3 % 2], user));
        tasks.spawn(async move {
            let result = Client::connect(config).await.map(drop);
            assert_eq!(result.is_ok(), is_right, "{number}: {result:?}");
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let logins = logins.lock().unwrap();
    for (user, _) in [ALICE, BOB] {
        assert_eq!(logins.iter().filter(|login| *login == user).count(), 8);
    }
}

/// The proxy logs in to the server through Windows, for a client that it knows by a SQL Server login. The thread that starts
/// it runs as `logon`, and those that go on do not.
async fn through_the_proxy(credentials: SspiCredentials, mode: EncryptionMode, logon: Option<&Logon>, user: &str) {
    let (server, logins) = server();
    let upstream = config(server.address().port(), mode, credentials);
    let config_of_proxy = TerminateConfig::new(upstream).with_tls(tls().0.clone());
    let mut listener = MemoryListener::bind();
    let mut client = config(
        listener.address().port(),
        EncryptionMode::On,
        SspiCredentials::default(),
    );
    client.credentials = Credentials::SqlServer {
        username: String::from("carol"),
        password: String::from("Carol-Passw0rd"),
    };
    let connecting = tokio::spawn(Client::connect(client));
    let accepted = listener.accept().await;
    let mut serving = Box::pin(async move {
        let authenticator = LoginAuthenticator::new("PROXY").with_sql_login("carol", "Carol-Passw0rd");
        ironsql_proxy::terminate(accepted, &config_of_proxy, authenticator, ForwardAll).await
    });
    if let Some(logon) = logon {
        logon.run(|| {
            let mut context = core::task::Context::from_waker(core::task::Waker::noop());
            assert!(serving.as_mut().poll(&mut context).is_pending());
        });
    }
    let served = tokio::spawn(serving);
    let mut client = connecting.await.unwrap().unwrap();
    spid(&mut client).await;
    client.close().await.unwrap();
    served.await.unwrap().unwrap();
    assert_eq!(*logins.lock().unwrap(), [user]);
}

#[tokio::test]
async fn the_proxy_with_an_account() {
    for mode in MODES {
        for package in PACKAGES {
            through_the_proxy(account(package, BOB), mode, None, BOB.0).await;
        }
    }
}

/// Whether this is the process that [`as_the_current_user`] started, whose user is alice for the network.
fn is_alice() -> bool {
    std::env::var_os(AS_CURRENT_USER).is_some()
}

#[tokio::test]
async fn current_user_logs_in() {
    if is_alice() {
        log_in(current_user, ALICE.0).await;
    }
}

#[tokio::test]
async fn current_user_of_the_proxy() {
    if is_alice() {
        for mode in MODES {
            let credentials = current_user(SspiPackage::Negotiate);
            through_the_proxy(credentials.clone(), mode, None, ALICE.0).await;
            through_the_proxy(credentials, mode, Some(&Logon::new(BOB)), BOB.0).await;
        }
    }
}

/// The user of this process, who is another one for the network, in a logon session of its own.
struct Logon(OwnedHandle);

impl Logon {
    fn new((user, password): (&str, &str)) -> Self {
        let [user, domain, password] = [user, DOMAIN, password].map(net_only::wide);
        let mut token = ptr::null_mut();
        // SAFETY: NUL-terminated strings, and a place for the handle.
        let logged_on = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NEW_CREDENTIALS,
                LOGON32_PROVIDER_WINNT50,
                &mut token,
            )
        };
        assert_ne!(logged_on, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: the call succeeded: the handle is open, and nobody else has it.
        Self(unsafe { OwnedHandle::from_raw_handle(token) })
    }

    /// Runs `f` as this user.
    fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        // SAFETY: an open token.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) }, 0);
        let result = f();
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }
}

/// Two threads, each of a user of its own, start to log in at the same time, and the runtime goes on elsewhere: each gets
/// their own login, a connection of theirs from the pool, and that of nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_user_is_one_of_two() {
    if !is_alice() {
        return;
    }
    let (server, logins) = server();
    let users = [ALICE, BOB];
    let logons = users.map(Logon::new);
    let known = logons
        .each_ref()
        .map(|logon| logon.run(|| WindowsUser::current().unwrap().unwrap()));
    assert_ne!(known[0], known[1]);
    let runtime = tokio::runtime::Handle::current();
    for (mode, package) in MODES
        .into_iter()
        .flat_map(|mode| PACKAGES.map(|package| (mode, package)))
    {
        let pool = Pool::new(
            config(server.address().port(), mode, current_user(package)),
            PoolOptions::default(),
        );
        // The first poll is in the thread of the user, as that of a caller who impersonates; the others are not.
        let get = || {
            let start = Barrier::new(logons.len());
            std::thread::scope(|scope| {
                let threads = logons.each_ref().map(|logon| {
                    scope.spawn(|| {
                        let _runtime = runtime.enter();
                        logon.run(|| {
                            let pool = pool.clone();
                            let mut getting = Box::pin(async move { pool.get().await });
                            start.wait();
                            let mut context = core::task::Context::from_waker(core::task::Waker::noop());
                            match getting.as_mut().poll(&mut context) {
                                core::task::Poll::Ready(client) => runtime.spawn(core::future::ready(client)),
                                core::task::Poll::Pending => runtime.spawn(getting),
                            }
                        })
                    })
                });
                threads.map(|thread| thread.join().unwrap())
            })
        };
        let mut spids = Vec::new();
        for round in 0..3 {
            let mut now = Vec::new();
            let mut clients = Vec::new();
            for (task, user) in get().into_iter().zip(&known) {
                let mut client = task
                    .await
                    .unwrap()
                    .unwrap_or_else(|error| panic!("{mode:?} {package:?}: {error}"));
                assert_eq!(client.connection_info().windows_user.as_ref(), Some(user));
                now.push(spid(&mut client).await);
                clients.push(client);
            }
            if round == 0 {
                let mut logins = core::mem::take(&mut *logins.lock().unwrap());
                logins.sort();
                assert_eq!(logins, ["alice", "bob"], "{mode:?} {package:?}");
                spids = now;
            } else {
                assert_eq!(now, spids, "{mode:?} {package:?}");
            }
        }
        assert!(logins.lock().unwrap().is_empty());
    }
}

/// Runs the tests of the current user in a process whose user is alice for the network.
#[test]
fn as_the_current_user() {
    if !is_alice() {
        net_only::run_again("current_user_", ALICE.0, DOMAIN, ALICE.1, AS_CURRENT_USER);
    }
}
