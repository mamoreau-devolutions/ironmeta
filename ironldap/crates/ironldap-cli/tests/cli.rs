//! The `ironldap` binary against the test server.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::process::{Command, Output};

use ironldap_server::{Directory, Server, ServerConfig};

const BASE: &str = "DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

async fn start() -> u16 {
    let members: Vec<String> = (0..5).map(|i| format!("CN=User{i},{BASE}")).collect();
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec![b"domain".to_vec()])])
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [
                ("objectClass", vec![b"user".to_vec()]),
                ("sAMAccountName", vec![b"admin".to_vec()]),
                ("userPassword", vec![PASSWORD.as_bytes().to_vec()]),
                ("objectGUID", vec![vec![0xdd, 0x3e, 0xf5, 0x00]]),
            ],
        )
        .with_entry(
            format!("CN=Group,{BASE}"),
            [
                ("objectClass", vec![b"group".to_vec()]),
                ("member", members.iter().map(|m| m.as_bytes().to_vec()).collect()),
            ],
        );
    for member in &members {
        directory = directory.with_entry(member.as_str(), [("objectClass", vec!["user"])]);
    }
    let config = ServerConfig {
        max_value_range: 2,
        ..ServerConfig::default()
    };
    let server = Server::new(directory, config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { server.listen(listener).await });
    port
}

async fn run(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_ironldap"))
            .args(args)
            .env("IRONLDAP_PASSWORD", PASSWORD)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn stdout(output: &Output) -> String {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn commands() {
    let port = start().await;
    let url = |path: &str| format!("ldap://127.0.0.1:{port}/{path}");

    let out = stdout(&run(args(&["rootdse", &url("")])).await);
    assert!(out.contains(&format!("defaultNamingContext: {BASE}")), "{out}");

    let out = stdout(&run(args(&["whoami", &url("")])).await);
    assert_eq!(out.trim(), "anonymous");
    for auth in ["ntlm", "sicily"] {
        let out = stdout(&run(args(&["whoami", &url(""), "-u", "EXAMPLE\\admin", "--auth", auth])).await);
        assert_eq!(out.trim(), format!("dn:CN=Admin,{BASE}"), "{auth}");
    }

    let out = stdout(
        &run(args(&[
            "search",
            &url(&format!("{BASE}?objectGUID?sub?(sAMAccountName=admin)")),
        ]))
        .await,
    );
    assert_eq!(out, format!("dn: CN=Admin,{BASE}\nobjectGUID:: 3T71AA==\n\n"));

    let output = run(args(&[
        "search",
        &url(&format!("{BASE}??sub?(objectClass=user)")),
        "--page",
        "2",
    ]))
    .await;
    let out = stdout(&output);
    assert_eq!(out.matches("dn: ").count(), 6, "{out}");

    let out = stdout(&run(args(&["values", &url(&format!("CN=Group,{BASE}")), "member"])).await);
    assert_eq!(out.lines().count(), 5, "{out}");

    let output = run(args(&[
        "whoami",
        &url(""),
        "-u",
        "EXAMPLE\\admin",
        "-p",
        "wrong",
        "--auth",
        "ntlm",
    ]))
    .await;
    assert!(!output.status.success());
    let output = run(args(&["frobnicate"])).await;
    assert_eq!(output.status.code(), Some(2));
}
