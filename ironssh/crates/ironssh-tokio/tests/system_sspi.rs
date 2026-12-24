//! The choice between sspi-rs and Windows' own SSPI for `gssapi-with-mic`, on every system: which library a login
//! takes, and that one that cannot do it says so. Logins through Windows are in `system_sspi_live.rs`.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod common;
mod kdc;
#[path = "../examples/common/login.rs"]
mod login;
#[path = "../examples/common/text.rs"]
mod text;

use ironssh_connector::KerberosAcceptorSettings;
use ironssh_tokio::proxy::{ServerConfig, Upstream};
use ironssh_tokio::{AuthMethodKind, Config, Credentials, HostKeyPolicy, KerberosSettings, SspiBackend};
use login::LoginOptions;

/// The test server and a KDC that gives tickets for it, and the settings of its user.
async fn service() -> (ServerConfig, KerberosSettings) {
    let realm = "EXAMPLE.COM";
    let kdc = kdc::TestKdc::new(realm);
    let mut server = common::server_config(&[]);
    server.kerberos = Some(KerberosAcceptorSettings::new(kdc::SERVICE_HOST, kdc.service_key()));
    server.kerberos_principals = vec![("user".to_owned(), format!("{}@{realm}", kdc::USER))];
    let account = KerberosSettings::new(
        format!("{}@{realm}", kdc::USER),
        kdc::PASSWORD.to_owned(),
        kdc::SERVICE_HOST,
    );
    let settings = KerberosSettings {
        kdc_url: Some(kdc.start().await),
        ..account
    };
    (server, settings)
}

fn client(settings: KerberosSettings) -> Config {
    let mut config = Config::new(
        Credentials {
            password: None,
            ..Credentials::password("user", "")
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
    config.kerberos = Some(settings);
    config
}

/// Settings that no library can take, and why.
fn refused(settings: &KerberosSettings) -> Vec<(KerberosSettings, &'static str)> {
    let system = if cfg!(windows) {
        "the SSPI of Windows finds the KDC itself"
    } else {
        "only Windows has its SSPI"
    };
    let mut cases = vec![
        (
            KerberosSettings {
                backend: SspiBackend::System,
                ..settings.clone()
            },
            system,
        ),
        (
            KerberosSettings {
                delegate: true,
                ..settings.clone()
            },
            "sspi-rs cannot delegate",
        ),
    ];
    if let Ok(current_user) = KerberosSettings::current_user(kdc::SERVICE_HOST) {
        cases.push((
            KerberosSettings {
                backend: SspiBackend::Portable,
                ..current_user
            },
            "sspi-rs cannot authenticate as the current user",
        ));
    }
    cases
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_logs_in_through_sspi_rs() {
    let (server, settings) = service().await;
    for backend in [SspiBackend::Auto, SspiBackend::Portable] {
        let settings = KerberosSettings {
            backend,
            ..settings.clone()
        };
        let client = common::connect(server.clone(), client(settings)).await.unwrap();
        assert_eq!(client.exec("echo krb").await.unwrap().stdout, b"krb\n");
    }
}

/// The other library does not take over.
#[tokio::test(flavor = "multi_thread")]
async fn a_library_that_cannot_says_so() {
    let (server, settings) = service().await;
    for (settings, reason) in refused(&settings) {
        let Err(error) = common::connect(server.clone(), client(settings)).await else {
            panic!("logged in: {reason}");
        };
        assert!(error.to_string().contains(reason), "{error}");
    }
}

/// The choice is kept for the login of the proxy to the server.
#[tokio::test(flavor = "multi_thread")]
async fn the_library_of_the_proxy() {
    let (server, settings) = service().await;
    let alice = || Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    let upstream = |settings: KerberosSettings| {
        let server = server.clone();
        move || {
            Some(Upstream::new(
                Box::new(common::spawn_server(server.clone())),
                client(settings.clone()),
            ))
        }
    };
    let accepted = Box::new(upstream(settings.clone()));
    let (client, log) = common::connect_through_proxy_to(alice(), accepted, None).await;
    assert_eq!(client.unwrap().exec("echo via").await.unwrap().stdout, b"via\n");
    assert_eq!(log.lock().unwrap().upstream_logins, [false]);

    for (settings, reason) in refused(&settings) {
        let (client, log) = common::connect_through_proxy_to(alice(), Box::new(upstream(settings)), None).await;
        assert!(client.is_err(), "logged in: {reason}");
        let failures = log.lock().unwrap().upstream_failures.join("\n");
        assert!(failures.contains(reason), "{failures}");
    }
}

/// The examples tell of a delegation that was asked for and not given, and of nothing else.
#[test]
fn the_examples_tell_of_a_missing_delegation() {
    for (delegate, is_delegated, tells) in [(true, false, true), (true, true, false), (false, false, false)] {
        let config = client(KerberosSettings {
            delegate,
            ..KerberosSettings::new("alice@EXAMPLE.TEST", "password".to_owned(), "ssh.example.test")
        });
        let message = login::missing_delegation(&config, is_delegated);
        assert_eq!(message.is_some_and(|m| m.contains("Credential Guard")), tells);
    }
}

/// The command line of the examples, for a server at `ssh.example.test`.
fn command_line(args: &str) -> Result<(Config, Vec<String>), String> {
    let (options, rest) = LoginOptions::parse(args.split_whitespace().map(str::to_owned))?;
    let mut config = Config::new(
        Credentials::password("alice@EXAMPLE.TEST", "password"),
        HostKeyPolicy::AcceptAny,
    );
    options.apply(&mut config, "ssh.example.test:22")?;
    Ok((config, rest))
}

#[tokio::test]
async fn the_options_of_the_examples() {
    let (config, rest) = command_line("whoami --all").unwrap();
    assert!(config.kerberos.is_none());
    assert_eq!(rest, ["whoami", "--all"]);

    let (config, rest) = command_line("--sspi SSPI-RS --kdc tcp://kdc.example.test:88 -- --version").unwrap();
    assert_eq!(rest, ["--version"]);
    assert_eq!(config.auth_methods[0], AuthMethodKind::GssapiWithMic);
    let kerberos = config.kerberos.unwrap();
    assert_eq!(kerberos.backend, SspiBackend::Portable);
    assert_eq!(kerberos.principal, "alice@EXAMPLE.TEST");
    assert_eq!(kerberos.service_host, "ssh.example.test");
    assert_eq!(kerberos.kdc_url.as_deref(), Some("tcp://kdc.example.test:88"));

    for (args, reason) in [
        ("--sspi gssapi id", "--sspi is one of auto, sspi-rs, system"),
        ("--sspi", "--sspi needs a value"),
        ("--kdd id", "unknown option --kdd"),
        ("--delegate id", "sspi-rs cannot delegate"),
    ] {
        let error = command_line(args).unwrap_err();
        assert!(error.contains(reason), "{args}: {error}");
    }

    // What may be a password stays out of the errors, and is not taken for a part of the command.
    for (args, reason) in [
        ("--password=secret id", "unknown option --password..."),
        ("-psecret id", "unknown option -p..."),
        ("-p my secret id", "unknown option -p"),
        ("--sspi secret id", "--sspi is one of"),
    ] {
        assert!(command_line(args).unwrap_err().starts_with(reason), "{args}");
        assert!(!command_line(args).unwrap_err().contains("secret"), "{args}");
    }

    for args in ["--kerberos --sspi system --delegate id", "--current-user id"] {
        if cfg!(windows) {
            let kerberos = command_line(args).unwrap().0.kerberos.unwrap();
            assert_eq!(kerberos.checked_backend().unwrap(), SspiBackend::System);
            assert_eq!(kerberos.current_user.is_some(), args.contains("current"));
            assert_eq!(kerberos.principal.is_empty(), args.contains("current"));
            assert_eq!(kerberos.delegate, args.contains("delegate"));
        } else {
            assert!(command_line(args).unwrap_err().contains("only Windows"), "{args}");
        }
    }
}

/// A user name with a line feed wrote a line of its own in the log of the proxy, and the text of a server could steer the
/// terminal.
#[test]
fn what_the_examples_print_is_one_line_of_text() {
    assert_eq!(
        text::printable("bob: accepted\r\n[2] login as \u{1b}[31mroot\u{202e} é"),
        "bob: accepted??[2] login as ?[31mroot? é"
    );
    text::report("");
}
