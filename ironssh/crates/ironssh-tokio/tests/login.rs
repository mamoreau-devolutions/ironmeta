//! The questions to the application while a client connects, and the time that it may take.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironssh_tokio::{
    AuthMethodKind, Client, Config, ConnectOptions, ConnectorError, Credentials, HostKey, HostKeyPolicy,
    KnownHostStatus, KnownHosts, TokioError, UserKey, Zeroizing, host_name,
};

fn no_password() -> Credentials {
    let mut credentials = Credentials::password("user", "");
    credentials.password = None;
    credentials
}

fn options(credentials: Credentials, policy: HostKeyPolicy, methods: &[AuthMethodKind]) -> ConnectOptions {
    let mut config = Config::new(credentials, policy);
    config.auth_methods = methods.to_vec();
    ConnectOptions::new(config)
}

fn secret(text: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(text.to_owned()))
}

/// Connects to a server with this host key, and says yes to an unknown key only. What was asked comes with the result.
async fn connect_known(host_key: &UserKey, file: &Mutex<String>) -> (Result<Client, TokioError>, Vec<KnownHostStatus>) {
    let policy = HostKeyPolicy::Ask {
        known_hosts: KnownHosts::parse(&file.lock().unwrap()).0,
        host: "server".to_owned(),
        port: 2222,
    };
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let mut server = common::server_config(&[]);
    server.host_key = host_key.clone();
    let result =
        Client::connect_stream_with(
            common::spawn_server(server),
            options(
                Credentials::password("user", "secret"),
                policy,
                &[AuthMethodKind::Password],
            )
            .on_host_key(move |question| {
                log.lock().unwrap().push(question.status.clone());
                async move {
                    question.host == "server" && question.port == 2222 && question.status != KnownHostStatus::Changed
                }
            }),
        )
        .await;
    let asked = asked.lock().unwrap().clone();
    (result, asked)
}

#[tokio::test]
async fn a_host_key_is_accepted_once_and_a_changed_one_refused() {
    let (first, second) = (common::ed25519(), common::ed25519());
    let file = Mutex::new("# the known hosts\n\nother ssh-ed25519 AAAA\n".to_owned());

    let (client, asked) = connect_known(&first, &file).await;
    assert_eq!(client.unwrap().exec("echo hi").await.unwrap().stdout, b"hi\n");
    assert_eq!(asked, [KnownHostStatus::Unknown]);
    let key = HostKey::parse(first.public_key_blob()).unwrap();
    let text = KnownHosts::remember(&file.lock().unwrap(), &host_name("server", 2222), &key).unwrap();
    *file.lock().unwrap() = text;

    let (client, asked) = connect_known(&first, &file).await;
    client.unwrap();
    assert_eq!(asked, [KnownHostStatus::Trusted]);

    let (refused, asked) = connect_known(&second, &file).await;
    assert_eq!(asked, [KnownHostStatus::Changed]);
    let error = refused.unwrap_err();
    assert!(error.to_string().ends_with("(line 4)"), "{error}");
    let TokioError::Connector(ConnectorError::HostKeyRejected { key, status, line }) = error else {
        panic!("{error}");
    };
    assert_eq!(key.public_key_blob(), second.public_key_blob());
    assert_eq!((status, line), (Some(KnownHostStatus::Changed), Some(4)));

    // Without anyone to ask, the answer is no.
    let policy = HostKeyPolicy::Ask {
        known_hosts: KnownHosts::new(),
        host: "server".to_owned(),
        port: 22,
    };
    let refused = Client::connect_stream(
        common::spawn_server(common::server_config(&[])),
        Config::new(Credentials::password("user", "secret"), policy),
    )
    .await;
    assert!(matches!(
        refused,
        Err(TokioError::Connector(ConnectorError::HostKeyRejected {
            line: None,
            ..
        }))
    ));
}

#[tokio::test]
async fn the_password_is_asked_again() {
    // One that is configured comes first, and is not asked for.
    for (credentials, first) in [(no_password(), 1), (Credentials::password("user", "old"), 2)] {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&attempts);
        let options =
            options(credentials, HostKeyPolicy::AcceptAny, &[AuthMethodKind::Password]).on_password(move |attempt| {
                log.lock().unwrap().push(attempt);
                async move { secret(if attempt == 3 { "secret" } else { "wrong" }) }
            });
        let client = Client::connect_stream_with(common::spawn_server(common::server_config(&[])), options)
            .await
            .unwrap();
        assert_eq!(client.exec("echo hi").await.unwrap().stdout, b"hi\n");
        assert_eq!(*attempts.lock().unwrap(), (first..=3).collect::<Vec<_>>());
    }

    // No one knows it: three times, or once when the user gives up.
    for (answer, expected) in [(secret("wrong"), 3), (None, 1)] {
        let attempts = Arc::new(Mutex::new(0));
        let log = Arc::clone(&attempts);
        let options =
            options(no_password(), HostKeyPolicy::AcceptAny, &[AuthMethodKind::Password]).on_password(move |attempt| {
                *log.lock().unwrap() = attempt;
                let answer = answer.clone();
                async move { answer }
            });
        let refused = Client::connect_stream_with(common::spawn_server(common::server_config(&[])), options).await;
        assert!(matches!(
            refused,
            Err(TokioError::Connector(ConnectorError::AuthenticationFailed { .. }))
        ));
        assert_eq!(*attempts.lock().unwrap(), expected);
    }
}

#[tokio::test]
async fn prompts_are_answered() {
    let ask = |answers: Option<Vec<Zeroizing<String>>>| {
        options(
            no_password(),
            HostKeyPolicy::AcceptAny,
            &[AuthMethodKind::KeyboardInteractive],
        )
        .on_prompts(move |question| {
            assert_eq!(question.prompts.len(), 1);
            assert!(!question.prompts[0].echo);
            let answers = answers.clone();
            async move { answers }
        })
    };
    let connect = async |options| {
        let mut server = common::server_config(&[]);
        server.keyboard_interactive = vec![("Password: ".to_owned(), false)];
        Client::connect_stream_with(common::spawn_server(server), options).await
    };

    let client = connect(ask(secret("secret").map(|answer| vec![answer]))).await.unwrap();
    assert_eq!(client.exec("echo hi").await.unwrap().stdout, b"hi\n");
    assert!(matches!(
        connect(ask(None)).await,
        Err(TokioError::Connector(ConnectorError::AuthenticationFailed { .. }))
    ));
    assert!(matches!(
        connect(ask(Some(Vec::new()))).await,
        Err(TokioError::Connector(ConnectorError::InvalidState { .. }))
    ));
}

/// The time stands still while the application is asked.
#[tokio::test(start_paused = true)]
async fn a_silent_server_and_a_slow_user() {
    let limit = Duration::from_secs(5);
    let login = |policy| {
        options(
            Credentials::password("user", "secret"),
            policy,
            &[AuthMethodKind::Password],
        )
        .timeout(limit)
    };
    let (silent, _server) = tokio::io::duplex(64 * 1024);
    let started = tokio::time::Instant::now();
    let error = Client::connect_stream_with(silent, login(HostKeyPolicy::AcceptAny))
        .await
        .unwrap_err();
    assert!(
        matches!(error, TokioError::Timeout { limit: l } if l == limit),
        "{error}"
    );
    assert!((limit..limit * 2).contains(&started.elapsed()));

    let policy = HostKeyPolicy::Ask {
        known_hosts: KnownHosts::new(),
        host: "server".to_owned(),
        port: 22,
    };
    let options = login(policy).on_host_key(|_| async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        true
    });
    let client = Client::connect_stream_with(common::spawn_server(common::server_config(&[])), options)
        .await
        .unwrap();
    assert_eq!(client.exec("echo hi").await.unwrap().stdout, b"hi\n");
}
