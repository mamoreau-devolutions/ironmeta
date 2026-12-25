//! The `ironldap` binary against the test server.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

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
    directory = directory.with_entry(
        format!("CN=Broken,{BASE}"),
        [
            ("objectClass", vec![String::from("group")]),
            (
                "member",
                vec![members[0].clone(), String::from("CN=Elsewhere,DC=example,DC=org")],
            ),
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

    // Sorted on the server: the entries without the key are "larger", so reversed they come first.
    let output = run(args(&[
        "search",
        &url(&format!("{BASE}?sAMAccountName?sub?(objectClass=user)")),
        "--sort",
        "-sAMAccountName",
        "--page",
        "4",
    ]))
    .await;
    let out = stdout(&output);
    let dns: Vec<&str> = out.lines().filter(|l| l.starts_with("dn: ")).collect();
    assert_eq!(dns.len(), 6, "{out}");
    assert_eq!(
        dns.last().copied(),
        Some(format!("dn: CN=Admin,{BASE}").as_str()),
        "{out}"
    );

    // A virtual list view of one entry: the first by sAMAccountName (only the admin has one).
    let output = run(args(&[
        "search",
        &url(&format!("{BASE}?sAMAccountName?sub?(objectClass=user)")),
        "--sort",
        "sAMAccountName",
        "--vlv",
        "0,0,1",
    ]))
    .await;
    let out = stdout(&output);
    assert_eq!(
        out,
        format!("dn: CN=Admin,{BASE}\nsAMAccountName: admin\n\n# view: entry 1 of 6\n"),
        "{out}"
    );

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
    // A wrong command line, even one that shows after the connection.
    let root = url("");
    for wrong in [
        &["frobnicate"][..],
        &["frobnicate", &root],
        &["values", &root],
        &["search", &root, "--vlv", "1"],
        &["search", &root, "--notify", "--page", "5"],
    ] {
        let output = run(args(wrong)).await;
        assert_eq!(output.status.code(), Some(2), "{wrong:?}");
    }

    // An attribute scoped query that names an entry the server does not hold, with pages and without.
    let group = url(&format!("CN=Broken,{BASE}"));
    for page in [&[][..], &["--page", "2"]] {
        let out = stdout(&run(args(&[&["search", &group, "--asq", "member"], page].concat())).await);
        assert_eq!(out.lines().last(), Some("# asq: affectsMultipleDSAs (71)"), "{out}");
    }
}

async fn run_with_input(args: Vec<String>, input: String) -> Output {
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ironldap"))
            .args(args)
            .env("IRONLDAP_PASSWORD", PASSWORD)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn modify() {
    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/");
    let ldif = format!(
        "version: 1\n\n\
         dn: OU=Staff,{BASE}\nobjectClass: organizationalUnit\n\n\
         dn: CN=Bob,OU=Staff,{BASE}\nobjectClass: user\ndescription:: aGk=\n\n\
         dn: CN=Bob,OU=Staff,{BASE}\nchangetype: modify\nadd: mail\nmail: bob@example.com\n-\n\n\
         dn: CN=Bob,OU=Staff,{BASE}\nchangetype: modrdn\nnewrdn: CN=Robert\ndeleteoldrdn: 1\n\n\
         dn: CN=Robert,OU=Staff,{BASE}\nchangetype: delete\n\n\
         dn: CN=Nobody,{BASE}\nchangetype: delete\n"
    );
    let bind = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let mut command = args(&["modify", &url, "-"]);
    command.extend(args(&bind));
    let output = run_with_input(command, ldif).await;
    assert!(!output.status.success(), "the last record fails");
    let out = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        out,
        format!(
            "added OU=Staff,{BASE}\nadded CN=Bob,OU=Staff,{BASE}\nmodified CN=Bob,OU=Staff,{BASE}\n\
             renamed CN=Bob,OU=Staff,{BASE}\ndeleted CN=Robert,OU=Staff,{BASE}\n"
        )
    );
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("CN=Nobody"), "{error}");
}

async fn run_with(args: Vec<String>, password: &str, new_password: &str) -> Output {
    let (password, new_password) = (password.to_owned(), new_password.to_owned());
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_ironldap"))
            .args(args)
            .env("IRONLDAP_PASSWORD", password)
            .env("IRONLDAP_NEW_PASSWORD", new_password)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

/// A reader that closes the pipe early, such as `| head -1`: a search stops quietly, and an LDIF file still applies
/// to its end.
#[tokio::test(flavor = "multi_thread")]
async fn closed_output() {
    let port = start().await;
    let run_closed = |args: Vec<String>| {
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new(env!("CARGO_BIN_EXE_ironldap"))
                .args(args)
                .env("IRONLDAP_PASSWORD", PASSWORD)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdout.take());
            let output = child.wait_with_output().unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(output.status.success() && !stderr.contains("panicked"), "{stderr}");
        })
    };
    let admin = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let mut search = args(&["search", &format!("ldap://127.0.0.1:{port}/{BASE}??sub")]);
    search.extend(args(&admin));
    run_closed(search).await.unwrap();

    let file = std::env::temp_dir().join(format!("ironldap-closed-{}-{port}.ldif", std::process::id()));
    std::fs::write(
        &file,
        format!("dn: CN=User0,{BASE}\nchangetype: delete\n\ndn: CN=User1,{BASE}\nchangetype: delete\n"),
    )
    .unwrap();
    let mut modify = args(&["modify", &format!("ldap://127.0.0.1:{port}/"), file.to_str().unwrap()]);
    modify.extend(args(&admin));
    let applied = run_closed(modify).await;
    std::fs::remove_file(&file).unwrap();
    applied.unwrap();
    let mut search = args(&[
        "search",
        &format!("ldap://127.0.0.1:{port}/{BASE}??sub?(objectClass=user)"),
    ]);
    search.extend(args(&admin));
    let left = stdout(&run(search).await);
    assert!(
        !left.contains("CN=User0") && !left.contains("CN=User1") && left.contains("CN=User2"),
        "{left}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn passwd() {
    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/CN=Admin,{BASE}");
    let ntlm = |extra: &[&str]| {
        let mut command = args(&["passwd", &url, "-u", "EXAMPLE\\admin", "--auth", "ntlm"]);
        command.extend(args(extra));
        command
    };
    // Without the sealing layer the password does not leave.
    let output = run_with(ntlm(&["--plain"]), PASSWORD, "N3w-pass!").await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("in clear"), "{stderr}");
    // Nor after a simple bind in clear, which the user asked for.
    let name = format!("CN=Admin,{BASE}");
    let output = run_with(
        args(&["passwd", &url, "-u", &name, "--auth", "simple"]),
        PASSWORD,
        "N3w-pass!",
    )
    .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("new password in clear"), "{stderr}");
    let output = run_with(ntlm(&[]), PASSWORD, "N3w-pass!").await;
    assert_eq!(stdout(&output), format!("changed the password of CN=Admin,{BASE}\n"));
    // The old password no longer binds; the new one resets it back.
    assert!(!run_with(ntlm(&[]), PASSWORD, "x").await.status.success());
    let output = run_with(ntlm(&["--reset"]), "N3w-pass!", PASSWORD).await;
    assert_eq!(stdout(&output), format!("reset the password of CN=Admin,{BASE}\n"));
    let whoami = args(&[
        "whoami",
        &format!("ldap://127.0.0.1:{port}/"),
        "-u",
        "EXAMPLE\\admin",
        "--auth",
        "ntlm",
    ]);
    assert!(run(whoami).await.status.success());
}

#[tokio::test(flavor = "multi_thread")]
async fn dirsync() {
    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/{BASE}??sub?(objectClass=user)");
    let cookie = std::env::temp_dir().join(format!("ironldap-dirsync-{}-{port}.cookie", std::process::id()));
    let _ = std::fs::remove_file(&cookie);
    let cookie_arg = cookie.to_str().unwrap().to_owned();
    let sync = || {
        run(args(&[
            "search",
            &url,
            "--dirsync",
            &cookie_arg,
            "-u",
            "EXAMPLE\\admin",
            "--auth",
            "ntlm",
        ]))
    };
    let output = sync().await;
    assert_eq!(stdout(&output).matches("dn: ").count(), 6);
    assert!(cookie.exists());
    let output = sync().await;
    assert_eq!(stdout(&output), "");

    let change = format!("dn: CN=Admin,{BASE}\nchangetype: modify\nreplace: description\ndescription: changed\n-\n");
    let mut command = args(&["modify", &format!("ldap://127.0.0.1:{port}/"), "-"]);
    command.extend(args(&["-u", "EXAMPLE\\admin", "--auth", "ntlm"]));
    assert!(run_with_input(command, change).await.status.success());
    let output = sync().await;
    assert_eq!(
        stdout(&output),
        format!("dn: CN=Admin,{BASE}\nobjectGUID:: 3T71AA==\ndescription: changed\n\n")
    );
    let _ = std::fs::remove_file(&cookie);
}

#[tokio::test(flavor = "multi_thread")]
async fn follow_referrals() {
    // A second server holds OU=Remote; the first has a referral object for it.
    let remote = format!("OU=Remote,{BASE}");
    let admin = format!("CN=Admin,{BASE}");
    let with_admin = |directory: Directory| {
        directory.with_entry(
            admin.as_str(),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        )
    };
    let remote_port = start_with(with_admin(
        Directory::new()
            .with_naming_context(remote.as_str(), [("objectClass", vec!["organizationalUnit"])])
            .with_entry(format!("CN=Far,{remote}"), [("objectClass", vec!["user"])]),
    ))
    .await;
    let referral = format!("ldap://127.0.0.1:{remote_port}/{remote}");
    let port = start_with(with_admin(
        Directory::new()
            .with_naming_context(BASE, [("objectClass", vec!["domain"])])
            .with_entry(
                remote.as_str(),
                [("objectClass", vec!["referral"]), ("ref", vec![referral.as_str()])],
            ),
    ))
    .await;

    let url = format!("ldap://127.0.0.1:{port}/{BASE}?1.1?sub?(objectClass=user)");
    let user = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let mut command = args(&["search", &url]);
    command.extend(args(&user));
    let output = run(command.clone()).await;
    assert_eq!(
        stdout(&output),
        format!("dn: {admin}\n\n# reference: {referral}??sub\n")
    );
    command.push(String::from("--follow"));
    let output = run(command).await;
    assert_eq!(
        stdout(&output),
        format!("dn: {admin}\n\ndn: CN=Far,{remote}\n\n# followed: {referral}??sub\n")
    );
}

/// What may be a password stays out of the error, which a script may log.
#[tokio::test]
async fn errors_do_not_show_what_may_be_a_password() {
    let server = format!("ldap://127.0.0.1:{}", start().await);
    for (command, message) in [
        (
            &["whoami", "ldap://h", "--password=secret"][..],
            "unknown option --password...",
        ),
        (&["whoami", "ldap://h", "-psecret"], "unknown option -p..."),
        (&["whoami", "ldap://h", "-p=secret"], "unknown option -p..."),
        (&["whoami", "ldap://h", "--verbos"], "unknown option --verbos"),
        // A password with a space, without quotes.
        (
            &["values", "ldap://h", "member", "-p", "my", "secret"],
            "one argument too many",
        ),
        (&["whoami", "-p", "my", "secret", "ldap://h"], "invalid LDAP URL"),
        (&["-p", "my", "secret", &server], "unknown command"),
        (&["whoami", "ldap://me:secret@h"], "invalid LDAP URL"),
    ] {
        let output = run(args(command)).await;
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{error}");
        let shown = error.lines().next().unwrap();
        assert!(shown.contains(message) && !shown.contains("secret"), "{shown}");
    }
}

async fn start_with(directory: Directory) -> u16 {
    let server = Server::new(directory, ServerConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { server.listen(listener).await });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn attribute_scoped_query() {
    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/CN=Group,{BASE}?1.1?base?(objectClass=*)");
    let output = run(args(&[
        "search",
        &url,
        "--asq",
        "member",
        "-u",
        "EXAMPLE\\admin",
        "--auth",
        "ntlm",
    ]))
    .await;
    let expected: String = (0..5).map(|i| format!("dn: CN=User{i},{BASE}\n\n")).collect();
    assert_eq!(stdout(&output), expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn extended_dn() {
    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/CN=Admin,{BASE}?1.1?base?(objectClass=*)");
    let output = run(args(&[
        "search",
        &url,
        "--extended-dn",
        "-u",
        "EXAMPLE\\admin",
        "--auth",
        "ntlm",
    ]))
    .await;
    // objectGUID dd 3e f5 00, too short for a GUID: the DN stays as it is.
    assert_eq!(stdout(&output), format!("dn: CN=Admin,{BASE}\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn tree_delete_show_deleted_permissive() {
    let port = start().await;
    let server = format!("ldap://127.0.0.1:{port}/");
    let user = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let modify = |ldif: String, flags: &[&str]| {
        let mut command = args(&["modify", &server, "-"]);
        command.extend(args(&user));
        command.extend(args(flags));
        run_with_input(command, ldif)
    };
    let unit = format!("OU=Unit,{BASE}");
    let add = format!(
        "dn: {unit}\nchangetype: add\nobjectClass: organizationalUnit\n\ndn: CN=Child,{unit}\nchangetype: add\nobjectClass: user\n"
    );
    assert!(modify(add, &[]).await.status.success());

    // Adding a value the entry has: an error, unless permissive.
    let again = format!("dn: {unit}\nchangetype: modify\nadd: objectClass\nobjectClass: organizationalUnit\n-\n");
    assert!(!modify(again.clone(), &[]).await.status.success());
    assert!(modify(again, &["--permissive"]).await.status.success());

    // A unit with a child: deleted only as a tree.
    let delete = format!("dn: {unit}\nchangetype: delete\n");
    assert!(!modify(delete.clone(), &[]).await.status.success());
    assert!(modify(delete, &["--tree-delete"]).await.status.success());

    // Both deleted objects show up with --show-deleted only.
    let url = format!("ldap://127.0.0.1:{port}/{BASE}?1.1?sub?(|(ou=Unit)(cn=Child))");
    let mut search = args(&["search", &url]);
    search.extend(args(&user));
    assert_eq!(stdout(&run(search.clone()).await), "");
    search.push(String::from("--show-deleted"));
    let output = stdout(&run(search).await);
    let names: Vec<&str> = output.lines().filter(|l| l.starts_with("dn: ")).collect();
    assert_eq!(names.len(), 2, "{output}");
    assert!(
        names
            .iter()
            .all(|n| n.contains("\\0ADEL:") && n.ends_with(&format!(",CN=Deleted Objects,{BASE}")))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn notify() {
    use std::io::BufRead as _;

    let port = start().await;
    let url = format!("ldap://127.0.0.1:{port}/{BASE}?description?one?(objectClass=*)");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ironldap"))
        .args(args(&[
            "search",
            &url,
            "--notify",
            "-u",
            "EXAMPLE\\admin",
            "--auth",
            "ntlm",
        ]))
        .env("IRONLDAP_PASSWORD", PASSWORD)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (lines, received) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    // The CLI registers its search at some point: change the entry until a notification shows up.
    let mut first = None;
    for round in 0..50 {
        let change =
            format!("dn: CN=User1,{BASE}\nchangetype: modify\nreplace: description\ndescription: round {round}\n-\n");
        let mut command = args(&["modify", &format!("ldap://127.0.0.1:{port}/"), "-"]);
        command.extend(args(&["-u", "EXAMPLE\\admin", "--auth", "ntlm"]));
        assert!(run_with_input(command, change).await.status.success());
        if let Ok(line) = received.recv_timeout(std::time::Duration::from_millis(200)) {
            first = Some(line);
            break;
        }
    }
    child.kill().unwrap();
    let _ = child.wait();
    assert_eq!(first.as_deref(), Some(format!("dn: CN=User1,{BASE}").as_str()));
    let description = received.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(description.starts_with("description: round "), "{description}");
}

#[tokio::test(flavor = "multi_thread")]
async fn phantom_root() {
    let port = start().await;
    let search = |flags: &[&str]| {
        let mut command = args(&["search", &format!("ldap://127.0.0.1:{port}/?1.1?sub?(objectClass=*)")]);
        command.extend(args(&["-u", "EXAMPLE\\admin", "--auth", "ntlm"]));
        command.extend(args(flags));
        run(command)
    };
    // The empty base holds nothing below it, unless every naming context is asked for.
    let refused = search(&[]).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("noSuchObject"));
    let found = stdout(&search(&["--phantom-root", "--domain-scope"]).await);
    assert!(found.contains(&format!("dn: CN=User1,{BASE}\n")), "{found}");
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_and_policy_hints() {
    let port = start().await;
    let server = format!("ldap://127.0.0.1:{port}/");
    let user = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let dynamic = format!("CN=Dynamic,{BASE}");
    let add =
        format!("dn: {dynamic}\nchangetype: add\nobjectClass: contact\nobjectClass: dynamicObject\nentryTTL: 1000\n");
    let mut modify = args(&["modify", &server, "-"]);
    modify.extend(args(&user));
    assert!(run_with_input(modify, add).await.status.success());

    let refresh = |ttl: &str| {
        let mut command = args(&["refresh", &format!("ldap://127.0.0.1:{port}/{dynamic}"), ttl]);
        command.extend(args(&user));
        run(command)
    };
    assert_eq!(stdout(&refresh("5000").await), "5000\n");
    assert_eq!(stdout(&refresh("1").await), "900\n");
    let mut static_entry = args(&["refresh", &format!("ldap://127.0.0.1:{port}/CN=Group,{BASE}"), "1000"]);
    static_entry.extend(args(&user));
    let refused = run(static_entry).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("objectClassViolation"));

    // The test server keeps no password history: the hints are taken, and the reset goes through.
    let mut passwd = args(&[
        "passwd",
        &format!("ldap://127.0.0.1:{port}/CN=Admin,{BASE}"),
        "--reset",
        "--policy-hints",
    ]);
    passwd.extend(args(&user));
    let output = run_with(passwd, PASSWORD, PASSWORD).await;
    assert_eq!(stdout(&output), format!("reset the password of CN=Admin,{BASE}\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn sd_flags() {
    let port = start().await;
    let search = |parts: &str| {
        let mut command = args(&[
            "search",
            &format!("ldap://127.0.0.1:{port}/{BASE}?nTSecurityDescriptor?base"),
        ]);
        command.extend(args(&["-u", "EXAMPLE\\admin", "--auth", "ntlm", "--sd-flags", parts]));
        run(command)
    };
    assert!(search("owner,group,dacl").await.status.success());
    let refused = search("owner,bogus").await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unknown part \"bogus\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn check() {
    let port = start().await;
    let check = |password: &'static str| {
        let command = args(&[
            "check",
            &format!("ldap://127.0.0.1:{port}/"),
            "-u",
            &format!("CN=Admin,{BASE}"),
        ]);
        run_with(command, password, "")
    };
    let valid = check(PASSWORD).await;
    assert_eq!(stdout(&valid), "valid\n");
    let invalid = check("wrong").await;
    assert!(!invalid.status.success());
    assert_eq!(String::from_utf8_lossy(&invalid.stdout), "invalid\n");
}

/// A running `ironldap proxy`, stopped when dropped: a failed assertion must not leave it holding the test's
/// output pipes.
struct Proxy(std::process::Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `ironldap proxy` in front of the test server with `extra` options; returns it and its port.
fn start_proxy(port: u16, extra: &[&str]) -> (Proxy, u16) {
    start_command("proxy", port, extra)
}

fn start_command(name: &str, port: u16, extra: &[&str]) -> (Proxy, u16) {
    use std::io::BufRead as _;

    let mut command = args(&[name, &format!("ldap://127.0.0.1:{port}/"), "--listen", "127.0.0.1:0"]);
    command.extend(args(extra));
    let mut child = Command::new(env!("CARGO_BIN_EXE_ironldap"))
        .args(command)
        .env("IRONLDAP_PASSWORD", PASSWORD)
        .env("IRONLDAP_PROXY_TOKEN", "token")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let child = Proxy(child);
    let mut line = String::new();
    std::io::BufReader::new(stdout).read_line(&mut line).unwrap();
    let address = line.trim().strip_prefix("listening on ").unwrap();
    let proxy_port = address.rsplit_once(':').unwrap().1.parse().unwrap();
    (child, proxy_port)
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy() {
    let port = start().await;
    let delete = format!("dn: CN=User2,{BASE}\nchangetype: delete\n");

    // Read-only, passing the client's own bind through.
    let (child, proxy) = start_proxy(port, &["--read-only"]);
    let url = format!("ldap://127.0.0.1:{proxy}/");
    let whoami = run(args(&[
        "whoami",
        &url,
        "-u",
        "EXAMPLE\\admin",
        "--auth",
        "ntlm",
        "--plain",
    ]))
    .await;
    assert_eq!(stdout(&whoami), format!("dn:CN=Admin,{BASE}\n"));
    // A sealing layer would hide the delete from the rules: the proxy closes the connection, and the entry stays.
    let sealed = args(&["modify", &url, "-", "-u", "EXAMPLE\\admin", "--auth", "ntlm"]);
    let refused = run_with_input(sealed, delete.clone()).await;
    assert!(!refused.status.success());
    let direct = format!("ldap://127.0.0.1:{port}/CN=User2,{BASE}?1.1?base?(objectClass=*)");
    let found = run(args(&["search", &direct, "-u", "EXAMPLE\\admin", "--auth", "ntlm"])).await;
    assert_eq!(stdout(&found), format!("dn: CN=User2,{BASE}\n\n"));
    let search = run(args(&[
        "search",
        &format!("ldap://127.0.0.1:{proxy}/{BASE}?cn?one?(objectClass=user)"),
        "-u",
        &format!("CN=Admin,{BASE}"),
        "--auth",
        "simple",
    ]))
    .await;
    assert!(stdout(&search).contains(&format!("dn: CN=User2,{BASE}")));
    let modify = args(&[
        "modify",
        &url,
        "-",
        "-u",
        &format!("CN=Admin,{BASE}"),
        "--auth",
        "simple",
    ]);
    let refused = run_with_input(modify, delete.clone()).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("read-only"));
    drop(child);

    // A subtree and a hidden attribute.
    let group = format!("CN=Group,{BASE}");
    let (child, proxy) = start_proxy(port, &["--subtree", &group, "--hide", "member"]);
    let search = |base: &str| {
        run(args(&[
            "search",
            &format!("ldap://127.0.0.1:{proxy}/{base}?cn,member?base?(objectClass=*)"),
            "-u",
            "EXAMPLE\\admin",
            "--auth",
            "ntlm",
            "--plain",
        ]))
    };
    let allowed = stdout(&search(&group).await);
    assert!(allowed.contains(&format!("dn: {group}")), "{allowed}");
    assert!(!allowed.contains("member:"), "{allowed}");
    let refused = search(BASE).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("part of the directory"));
    // Nor can the hidden attribute be reached by its OID, or through an attribute scoped query.
    let probe = |query: &str, extra: &[&str]| {
        let mut command = args(&[
            "search",
            &format!("ldap://127.0.0.1:{proxy}/{group}?cn?{query}"),
            "-u",
            "EXAMPLE\\admin",
            "--auth",
            "ntlm",
            "--plain",
        ]);
        command.extend(args(extra));
        run(command)
    };
    for (query, extra) in [
        ("base?(2.5.4.31=*)", &[][..]),
        ("base?(objectClass=*)", &["--asq", "member"][..]),
    ] {
        let refused = probe(query, extra).await;
        assert!(!refused.status.success(), "{query} {extra:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains("hides an attribute"));
    }
    // A batch cannot carry a write outside the subtree past the proxy.
    let atomic = args(&[
        "modify",
        &format!("ldap://127.0.0.1:{proxy}/"),
        "-",
        "--atomic",
        "-u",
        "EXAMPLE\\admin",
        "--auth",
        "ntlm",
        "--plain",
    ]);
    let outside = format!("dn: CN=Smuggled,{BASE}\nchangetype: add\nobjectClass: contact\n");
    let refused = run_with_input(atomic, outside).await;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("part of the directory"));
    let direct = format!("ldap://127.0.0.1:{port}/{BASE}?1.1?one?(cn=Smuggled)");
    let found = run(args(&["search", &direct, "-u", "EXAMPLE\\admin", "--auth", "ntlm"])).await;
    assert_eq!(stdout(&found), "");
    drop(child);

    // Credential injection: the client binds with the token, the proxy as the admin with NTLM.
    let (child, proxy) = start_proxy(port, &["--inject", "-u", "EXAMPLE\\admin", "--auth", "ntlm"]);
    let url = format!("ldap://127.0.0.1:{proxy}/");
    let whoami = |password: &'static str| {
        let command = args(&["whoami", &url, "-u", "CN=Gateway", "--auth", "simple"]);
        run_with(command, password, "")
    };
    assert_eq!(stdout(&whoami("token").await), format!("dn:CN=Admin,{BASE}\n"));
    assert!(!whoami("wrong").await.status.success());
    drop(child);
}

/// `adws-proxy`: clients log on with the token, and the proxy as the admin.
#[tokio::test(flavor = "multi_thread")]
async fn adws_proxy() {
    use ironldap::connector::{Credentials, SspiPackage};
    use ironldap::tokio::adws::{AdwsClient, AdwsConfig};

    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["top", "domainDNS"])])
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [("sAMAccountName", vec!["admin"]), ("userPassword", vec![PASSWORD])],
        );
    let server = Server::new(directory, ServerConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { server.listen_adws(listener).await });

    let options = ["-u", "EXAMPLE\\admin", "--auth", "ntlm", "--read-only"];
    let (_child, proxy) = start_command("adws-proxy", port, &options);
    let client = |password: &str| {
        let credentials = Credentials::new("PROXY\\proxy", password).with_package(SspiPackage::Ntlm);
        let mut config = AdwsConfig::new("127.0.0.1", credentials);
        config.port = proxy;
        AdwsClient::new(config).unwrap()
    };
    let mut allowed = client("token");
    let found = allowed.get(BASE, &[], &[]).await.unwrap();
    assert_eq!(found.entry.object_name, BASE);
    let error = allowed.delete(BASE, &[]).await.unwrap_err();
    assert!(error.to_string().contains("read-only"), "{error}");
    client("wrong").get(BASE, &[], &[]).await.unwrap_err();
}

/// `modify --atomic` sends the records as one batch: a failure leaves nothing changed. `search --stats` prints how
/// the server ran the search.
#[tokio::test(flavor = "multi_thread")]
async fn atomic_modify_and_stats() {
    let port = start().await;
    let server = format!("ldap://127.0.0.1:{port}/");
    let user = ["-u", "EXAMPLE\\admin", "--auth", "ntlm"];
    let modify = |ldif: String| {
        let mut command = args(&["modify", &server, "-", "--atomic"]);
        command.extend(args(&user));
        run_with_input(command, ldif)
    };
    let add = |name: &str| format!("dn: CN={name},{BASE}\nchangetype: add\nobjectClass: contact\n\n");

    let output = modify(format!("{}{}", add("First"), add("Second"))).await;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(
        stdout(&output),
        format!("added CN=First,{BASE}\nadded CN=Second,{BASE}\n")
    );

    // The third add works, the fourth fails: the third is undone.
    let output = modify(format!("{}{}", add("Third"), add("First"))).await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains(&format!("CN=First,{BASE}")) && error.contains("nothing was changed"),
        "{error}"
    );
    let rename = format!("dn: CN=First,{BASE}\nchangetype: modrdn\nnewrdn: CN=Other\ndeleteoldrdn: 1\n");
    assert!(!modify(rename).await.status.success());

    let url = format!("ldap://127.0.0.1:{port}/{BASE}?1.1?one?(cn=Third)");
    let mut search = args(&["search", &url, "--stats"]);
    search.extend(args(&user));
    let output = stdout(&run(search).await);
    assert!(output.contains("# stats: Entries Returned: 0\n"), "{output}");
    assert!(output.contains("# stats: Used Filter: (cn=Third)\n"), "{output}");
}
