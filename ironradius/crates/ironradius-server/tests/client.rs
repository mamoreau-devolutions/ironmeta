//! The client, the listener and the proxy against each other, and a client against servers that misbehave.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(unused_crate_dependencies, reason = "tests")]

use std::net::SocketAddr;
use std::sync::Arc;

use ironradius_core::{
    AccountingStatus, Attribute, AttributeKind, Code, Credential, MessageAuthenticator, Method, Packet, Protected,
    Received, Request, Response, RetryPolicy, Secret, eap_message, split_eap, text, u32_value,
};
use ironradius_server::{TestServer, User};
use ironradius_tokio::{
    Client, ClientCertificate, ClientConfig, Error, Handler, Limits, Listener, Network, Outcome, Peer, PeerConfig,
    Policy, Proxy, Server, Service, TlsOptions, server_tls_config,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{Duration, Instant, sleep, timeout};

const LOCALHOST: &str = "127.0.0.1";
const SECRET: &str = "a shared secret";

fn users() -> TestServer {
    let mut alice = User::new("pässword");
    alice.attributes = vec![Attribute::new(AttributeKind::CLASS, "staff").unwrap()];
    alice.protected = vec![
        Protected::MppeSendKey(Secret::new([1; 32])),
        Protected::MppeRecvKey(Secret::new([2; 32])),
    ];
    let bob = User::new("secret")
        .with_question("Code?", "123456")
        .with_question("And the next?", "654321");
    TestServer::new([("alice".to_owned(), alice), ("bob".to_owned(), bob)])
}

fn peers(secret: &str) -> Vec<PeerConfig> {
    vec![PeerConfig::new("test", LOCALHOST.parse::<Network>().unwrap(), secret)]
}

async fn serve_udp<H: Handler>(listener: &Arc<Listener<H>>) -> u16 {
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(Arc::clone(listener).serve_udp(socket, Service::Both));
    port
}

/// A listener on a UDP port, which it returns.
async fn start<H: Handler>(handler: H, secret: &str) -> (Arc<Listener<H>>, u16) {
    let listener = Listener::new(peers(secret), handler);
    let port = serve_udp(&listener).await;
    (listener, port)
}

fn udp(port: u16) -> Server {
    Server::udp(LOCALHOST, SECRET).with_port(port)
}

/// Quick retransmissions, for servers that lose packets.
fn client(servers: Vec<Server>) -> Client {
    let mut config = ClientConfig::new(servers);
    config.retry = RetryPolicy {
        initial: Duration::from_millis(100),
        max_interval: Duration::from_millis(200),
        max_transmissions: 50,
        max_duration: Duration::from_secs(20),
    };
    Client::new(config).unwrap()
}

fn impatient(servers: Vec<Server>) -> Client {
    let mut config = ClientConfig::new(servers);
    config.retry.initial = Duration::from_millis(100);
    config.retry.max_duration = Duration::from_millis(700);
    Client::new(config).unwrap()
}

/// Every way to log in, right and wrong, and a login with two more questions.
async fn log_ins(client: &Client) {
    for credential in [Credential::Password, Credential::Chap, Credential::MsChap2] {
        let outcome = client
            .authenticate("alice", &credential("pässword".into()), &[])
            .await
            .unwrap();
        let Outcome::Accepted(response) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(response.get(AttributeKind::CLASS), Some(&b"staff"[..]));
        assert_eq!(response.protected[1], Protected::MppeRecvKey(Secret::new([2; 32])));
        for (user, password) in [("alice", "wrong"), ("mallory", "pässword")] {
            let outcome = client
                .authenticate(user, &credential(password.into()), &[])
                .await
                .unwrap();
            assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}");
        }
    }

    let password = |text: &str| Credential::Password(text.into());
    let outcome = client.authenticate("bob", &password("secret"), &[]).await.unwrap();
    let Outcome::Challenged(first) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(first.response().reply_message().unwrap(), "Code?");
    let outcome = client.answer(&first, &password("123456")).await.unwrap();
    let Outcome::Challenged(second) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(second.response().reply_message().unwrap(), "And the next?");
    let outcome = client.answer(&second, &password("654321")).await.unwrap();
    assert!(matches!(outcome, Outcome::Accepted(_)));
    // A State counts once.
    let outcome = client.answer(&first, &password("123456")).await.unwrap();
    assert!(matches!(outcome, Outcome::Rejected(_)));
}

#[tokio::test]
async fn over_udp() {
    let (server, port) = start(users(), SECRET).await;
    let client = client(vec![udp(port)]);
    log_ins(&client).await;
    assert_eq!(client.status(0).await.unwrap().code, Code::ACCESS_ACCEPT);
    assert!(matches!(client.status(1).await, Err(Error::NoServer)));
    let time = Attribute::u32(AttributeKind::ACCT_SESSION_TIME, 60);
    client
        .account(AccountingStatus::Stop, "session 1", &[time])
        .await
        .unwrap();
    let requests = server.handler().requests();
    let last = requests.last().unwrap();
    assert_eq!(u32_value(&last.attributes, AttributeKind::ACCT_STATUS_TYPE), Some(2));
    assert_eq!(
        text(&last.attributes, AttributeKind::ACCT_SESSION_ID).unwrap(),
        "session 1"
    );
    assert_eq!(
        text(&last.attributes, AttributeKind::NAS_IDENTIFIER).unwrap(),
        "ironradius"
    );
}

#[tokio::test]
async fn over_tcp() {
    let listener = Listener::new(peers(SECRET), users());
    let tcp = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let task = tokio::spawn(Arc::clone(&listener).serve_tcp(tcp, Service::Both));
    let client = client(vec![Server::tcp(LOCALHOST, SECRET).with_port(port)]);
    log_ins(&client).await;
    let all = (0..20).map(|_| {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .authenticate("alice", &Credential::Chap("pässword".into()), &[])
                .await
        })
    });
    for one in all.collect::<Vec<_>>() {
        assert!(matches!(one.await.unwrap().unwrap(), Outcome::Accepted(_)));
    }

    // The server starts again: the connections that the client kept are of no use.
    task.abort();
    assert!(task.await.is_err());
    let tcp = TcpListener::bind((LOCALHOST, port)).await.unwrap();
    tokio::spawn(listener.serve_tcp(tcp, Service::Both));
    log_ins(&client).await;
}

/// An issuer (DER), and a chain for `localhost` with its key.
fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let (from, to) = (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(from.clone(), to.clone())
        .self_signed(DirectoryName::new_common_name("IronRADIUS test CA"), &ca_key)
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
    let ca = ca.to_der().unwrap();
    (ca, vec![leaf.to_der().unwrap()], key.to_pkcs8().unwrap())
}

#[tokio::test]
async fn over_tls() {
    let (ca, chain, key) = certificates();
    let config = server_tls_config(&chain, &key, Some(&ca)).unwrap();
    // The secret of the configuration does not count.
    let listener = Listener::new(peers("another secret"), users());
    let tcp = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    tokio::spawn(listener.serve_tls(tcp, config, Service::Both));

    let good = TlsOptions {
        ca_certificate: Some(ca),
        exclude_system_roots: true,
        server_name: Some("localhost".to_owned()),
        client_certificate: Some(ClientCertificate {
            certificates: chain[0].clone(),
            private_key: key,
        }),
        ..TlsOptions::default()
    };
    let server = |options: TlsOptions| Server::tls(LOCALHOST, options).with_port(port);
    let client = client(vec![server(good.clone())]);
    log_ins(&client).await;
    client.account(AccountingStatus::Start, "1", &[]).await.unwrap();
    client.status(0).await.unwrap();

    let other_ca = certificates().0;
    for wrong in [
        TlsOptions {
            client_certificate: None,
            ..good.clone()
        },
        TlsOptions {
            ca_certificate: Some(other_ca),
            ..good.clone()
        },
        TlsOptions {
            server_name: Some("example.com".to_owned()),
            ..good
        },
    ] {
        let error = impatient(vec![server(wrong)]).status(0).await.unwrap_err();
        assert!(matches!(error, Error::NoAnswer { .. }), "{error}");
    }
}

/// A lost request is sent again, and a slow answer is made once.
#[tokio::test]
async fn retransmissions() {
    let (server, port) = start(users(), SECRET).await;
    server.handler().ignore_next(2);
    let client = client(vec![udp(port)]);
    client.status(0).await.unwrap();
    let password = Credential::Password("pässword".into());
    let outcome = client.authenticate("alice", &password, &[]).await.unwrap();
    assert!(matches!(outcome, Outcome::Accepted(_)));
    let requests = server.handler().requests();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|request| *request == requests[0]));

    let (slow, port) = start(users().with_delay(Duration::from_secs(1)), SECRET).await;
    let client = self::client(vec![udp(port)]);
    let outcome = client.authenticate("alice", &password, &[]).await.unwrap();
    assert!(matches!(outcome, Outcome::Accepted(_)));
    assert_eq!(slow.handler().requests().len(), 1);
}

/// The same packet gets the same answer again, for a while.
#[tokio::test]
async fn repeated_packets() {
    let limits = Limits {
        duplicate_time: Duration::from_millis(500),
        ..Limits::default()
    };
    let server = Listener::with_limits(peers(SECRET), users(), limits);
    let port = serve_udp(&server).await;
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    socket.connect((LOCALHOST, port)).await.unwrap();
    let mut request = Request::new(Code::ACCESS_REQUEST);
    request
        .attributes
        .push(Attribute::new(AttributeKind::USER_NAME, "bob").unwrap());
    request.password = Some("secret".into());
    let sealed = request.seal(1, &SECRET.into()).unwrap();
    let mut answers = Vec::new();
    for wait in [0, 0, 1000] {
        sleep(Duration::from_millis(wait)).await;
        socket.send(sealed.bytes()).await.unwrap();
        let mut buffer = vec![0; 4096];
        let len = timeout(Duration::from_secs(20), socket.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        buffer.truncate(len);
        answers.push(buffer);
    }
    assert_eq!(answers[0], answers[1]);
    assert_ne!(answers[0], answers[2]);
    assert_eq!(server.handler().requests().len(), 2);
}

#[tokio::test]
async fn several_servers() {
    // Its port is taken, and nobody answers.
    let silent = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let (_first, first) = start(users(), "another secret").await;
    let (last, port) = start(users(), SECRET).await;
    let client = impatient(vec![udp(silent_port), udp(first), udp(port)]);
    let password = Credential::Password("secret".into());
    let outcome = client.authenticate("bob", &password, &[]).await.unwrap();
    let Outcome::Challenged(challenge) = outcome else {
        panic!("{outcome:?}");
    };
    // The next one goes to the server that answered, without a wait.
    let start = Instant::now();
    let outcome = client
        .answer(&challenge, &Credential::Password("123456".into()))
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Challenged(_)));
    client.account(AccountingStatus::Start, "1", &[]).await.unwrap();
    assert!(start.elapsed() < Duration::from_millis(700));
    assert_eq!(last.handler().requests().len(), 3);

    // Accounting says how late it is.
    let mut config = ClientConfig::new(vec![udp(silent_port), udp(port)]);
    config.retry.max_duration = Duration::from_millis(1100);
    Client::new(config)
        .unwrap()
        .account(AccountingStatus::Stop, "1", &[])
        .await
        .unwrap();
    let requests = last.handler().requests();
    let delay = u32_value(&requests.last().unwrap().attributes, AttributeKind::ACCT_DELAY_TIME);
    assert!(delay.is_some_and(|delay| delay >= 1), "{delay:?}");

    let error = impatient(vec![udp(silent_port), udp(first)])
        .authenticate("bob", &password, &[])
        .await
        .unwrap_err();
    let Error::NoAnswer { attempts } = &error else {
        panic!("{error}");
    };
    assert_eq!(attempts.len(), 2);
    assert!(Client::new(ClientConfig::new(Vec::new())).is_err());
    assert!(Client::new(ClientConfig::new(vec![Server::udp(LOCALHOST, "")])).is_err());
}

/// Answers the first request with what `answers` makes of it, each from this socket or, with `true`, from another.
async fn hostile(answers: impl Fn(&Received) -> Vec<(Vec<u8>, bool)> + Send + 'static) -> u16 {
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let other = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buffer = vec![0; 4096];
        loop {
            // Windows tells of clients that are gone.
            let Ok((len, client)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            let received = Received::open(&buffer[..len], &SECRET.into(), MessageAuthenticator::Required).unwrap();
            for (bytes, from_other) in answers(&received) {
                let from = if from_other { &other } else { &socket };
                from.send_to(&bytes, client).await.unwrap();
            }
        }
    });
    port
}

#[tokio::test]
async fn forged_answers() {
    let secret = Secret::from(SECRET);
    let answer = move |received: &Received, code| received.seal(&Response::new(code), &secret).unwrap();
    let password = Credential::Password("x".into());

    // None of them ends the wait, and the right one at the end counts.
    let make = answer.clone();
    let port = hostile(move |received| {
        let accept = make(received, Code::ACCESS_ACCEPT);
        let forged = received
            .seal(&Response::new(Code::ACCESS_ACCEPT), &"guessed".into())
            .unwrap();
        let mut other_id = accept.clone();
        other_id[1] ^= 1;
        let mut changed = make(received, Code::ACCESS_REJECT);
        changed[0] = 2;
        let bare = received
            .seal_without_message_authenticator(&Response::new(Code::ACCESS_ACCEPT), &SECRET.into())
            .unwrap();
        vec![
            (forged, false),
            (other_id, false),
            (changed, false),
            (bare, false),
            (accept[..25].to_vec(), false),
            (Vec::new(), false),
            (vec![0xff; 5000], false),
            (accept, true),
            (make(received, Code::ACCOUNTING_RESPONSE), false),
            (make(received, Code::ACCESS_REJECT), false),
        ]
    })
    .await;
    let outcome = client(vec![udp(port)]).authenticate("x", &password, &[]).await.unwrap();
    assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}");

    // From another address only: no answer at all.
    let port = hostile(move |received| vec![(answer(received, Code::ACCESS_ACCEPT), true)]).await;
    impatient(vec![udp(port)])
        .authenticate("x", &password, &[])
        .await
        .unwrap_err();

    // An old server, and what the option is for.
    let port = hostile(|received| {
        let accept = Response::new(Code::ACCESS_ACCEPT);
        vec![(
            received
                .seal_without_message_authenticator(&accept, &SECRET.into())
                .unwrap(),
            false,
        )]
    })
    .await;
    let mut server = udp(port);
    let error = impatient(vec![server.clone()])
        .authenticate("x", &password, &[])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no Message-Authenticator"), "{error}");
    server.message_authenticator = MessageAuthenticator::Optional;
    let client = client(vec![server]);
    let outcome = client.authenticate("x", &password, &[]).await.unwrap();
    assert!(matches!(outcome, Outcome::Accepted(_)));
    // It did not prove that it knows the password.
    let error = client
        .authenticate("x", &Credential::MsChap2("x".into()), &[])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Radius(ironradius_core::Error::ServerNotAuthenticated { .. })
    ));
}

/// Forwards EAP, and answers each message with itself and one more byte.
struct Eap;

impl Handler for Eap {
    async fn handle(&self, _: &Peer, request: Request) -> Option<Response> {
        let mut message = eap_message(&request.attributes)?;
        message.push(0);
        let mut response = Response::new(Code::ACCESS_CHALLENGE);
        response.attributes = split_eap(&message).ok()?;
        response
            .attributes
            .push(Attribute::new(AttributeKind::STATE, [1]).ok()?);
        Some(response)
    }
}

#[tokio::test]
async fn proxies() {
    let (server, port) = start(users(), SECRET).await;
    let policy = Policy {
        users: Some(vec!["ALICE".to_owned(), "bob".to_owned(), "mallory".to_owned()]),
        methods: Some(vec![Method::Password, Method::Chap, Method::MsChap]),
        refuse_accounting: false,
        remove_from_requests: vec![AttributeKind::NAS_IDENTIFIER],
        remove_from_responses: vec![AttributeKind::FILTER_ID],
    };
    // A server that is down comes first: the proxy has to find the one that asked.
    let silent = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let upstream = impatient(vec![udp(silent.local_addr().unwrap().port()), udp(port)]);
    let (_proxy, proxy_port) = start(Proxy::new(upstream, policy), "the client's secret").await;
    let mut to_proxy = udp(proxy_port);
    to_proxy.secret = "the client's secret".into();
    let client = client(vec![to_proxy]);
    log_ins(&client).await;
    client.status(0).await.unwrap();
    client.account(AccountingStatus::Start, "1", &[]).await.unwrap();
    let requests = server.handler().requests();
    assert!(
        requests
            .iter()
            .all(|request| request.get(AttributeKind::NAS_IDENTIFIER).is_none())
    );

    let before = requests.len();
    for (user, credential) in [
        ("eve", Credential::Password("x".into())),
        ("alice", Credential::None),
        ("alice", Credential::Eap(vec![1])),
    ] {
        let outcome = client.authenticate(user, &credential, &[]).await.unwrap();
        assert!(matches!(outcome, Outcome::Rejected(_)));
    }
    assert_eq!(server.handler().requests().len(), before);
}

/// A client that sends a Proxy-State gets it back, and the server never sees it. CHAP works when its challenge is only the
/// authenticator of the client's packet, which the proxy replaces.
#[tokio::test]
async fn proxy_state_and_chap_challenge() {
    let (server, port) = start(users(), SECRET).await;
    let (_proxy, proxy_port) = start(Proxy::new(client(vec![udp(port)]), ()), SECRET).await;
    let secret = Secret::from(SECRET);
    let mut request = Request::new(Code::ACCOUNTING_REQUEST);
    request.attributes = vec![
        Attribute::new(AttributeKind::PROXY_STATE, "one").unwrap(),
        Attribute::new(AttributeKind::PROXY_STATE, "two").unwrap(),
    ];
    let sealed = request.seal(7, &secret).unwrap();
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    socket.connect((LOCALHOST, proxy_port)).await.unwrap();
    socket.send(sealed.bytes()).await.unwrap();
    let mut buffer = vec![0; 4096];
    let len = timeout(Duration::from_secs(20), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buffer[20..len], *b"\x21\x05one\x21\x05two");
    assert!(server.handler().requests()[0].attributes.is_empty());

    // The example of RFC 2865, section 7.2, from an old client.
    let flopsy = TestServer::new([("flopsy".to_owned(), User::new("arctangent"))]);
    let (server, port) = start(flopsy, SECRET).await;
    let mut old = peers("xyzzy5461");
    old[0].message_authenticator = MessageAuthenticator::Optional;
    let proxy = Listener::new(old, Proxy::new(client(vec![udp(port)]), ()));
    let proxy_port = serve_udp(&proxy).await;
    let packet = Packet {
        code: Code::ACCESS_REQUEST,
        identifier: 1,
        authenticator: 0x2aee_86f0_8d0d_5596_9ca5_978e_0d33_67a2_u128.to_be_bytes(),
        attributes: vec![
            Attribute::new(AttributeKind::USER_NAME, "flopsy").unwrap(),
            Attribute::new(
                AttributeKind::CHAP_PASSWORD,
                *b"\x16\xe9\x75\x57\xc3\x16\x18\x58\x95\xf2\x93\xff\x63\x44\x07\x72\x75",
            )
            .unwrap(),
        ],
    };
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    socket.connect((LOCALHOST, proxy_port)).await.unwrap();
    socket.send(&packet.encode().unwrap()).await.unwrap();
    timeout(Duration::from_secs(20), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buffer[0], 2);
    assert_eq!(server.handler().requests().len(), 1);
}

#[tokio::test]
async fn eap_passes_through() {
    let (_server, port) = start(Eap, SECRET).await;
    let (_proxy, proxy_port) = start(Proxy::new(client(vec![udp(port)]), ()), SECRET).await;
    let client = client(vec![udp(proxy_port)]);
    let message = vec![7; 600];
    let outcome = client.authenticate("x", &Credential::Eap(message), &[]).await.unwrap();
    let Outcome::Challenged(challenge) = outcome else {
        panic!("{outcome:?}");
    };
    let answer = eap_message(&challenge.response().attributes).unwrap();
    assert_eq!(answer.len(), 601);
    let outcome = client.answer(&challenge, &Credential::Eap(answer)).await.unwrap();
    assert!(matches!(outcome, Outcome::Challenged(_)));
}

/// Wrong secrets, unknown addresses, the wrong port, and garbage: nothing comes back, and the server goes on.
#[tokio::test]
async fn hostile_clients() {
    let far = PeerConfig::new("far", "192.0.2.0/24".parse::<Network>().unwrap(), SECRET);
    let unknown = Listener::new(vec![far], users());
    let port = serve_udp(&unknown).await;
    impatient(vec![udp(port)]).status(0).await.unwrap_err();

    let (server, port) = start(users(), "another secret").await;
    let password = Credential::Password("pässword".into());
    impatient(vec![udp(port)])
        .authenticate("alice", &password, &[])
        .await
        .unwrap_err();
    assert!(server.handler().requests().is_empty());

    let listener = Listener::new(peers(SECRET), users());
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    let address: SocketAddr = socket.local_addr().unwrap();
    tokio::spawn(Arc::clone(&listener).serve_udp(socket, Service::Accounting));
    let attacker = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    for len in [0, 1, 19, 20, 4096, 6000] {
        attacker.send_to(&vec![1; len], address).await.unwrap();
    }
    // Windows reports each packet that is too long, and each answer that reached nobody. That does not end the server.
    for _ in 0..110 {
        attacker.send_to(&[1; 6000], address).await.unwrap();
        sleep(Duration::from_millis(70)).await;
    }
    let gone = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    for number in 0..150 {
        let status = Request::new(Code::STATUS_SERVER).seal(number, &SECRET.into()).unwrap();
        gone.send_to(status.bytes(), address).await.unwrap();
    }
    drop(gone);
    let client = impatient(vec![udp(address.port())]);
    client.account(AccountingStatus::Start, "1", &[]).await.unwrap();
    client.authenticate("alice", &password, &[]).await.unwrap_err();
    assert_eq!(client.status(0).await.unwrap().code, Code::ACCOUNTING_RESPONSE);
    assert_eq!(listener.handler().requests().len(), 1);
}
