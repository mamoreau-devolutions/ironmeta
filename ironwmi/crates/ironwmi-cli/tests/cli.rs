//! The `ironwmi` binary over WinRM against ironwmi-server: query, get, call and watch.

#![expect(clippy::unwrap_used, clippy::print_stderr, reason = "test code")]

use ironwmi::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<METHOD NAME="SetPriority" TYPE="uint32">
<PARAMETER NAME="Priority" TYPE="sint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

async fn server() -> WinRmServer {
    WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository())
        .await
        .unwrap()
}

fn repository() -> Repository {
    let mut repository = Repository::new();
    repository.add_class("root\\cimv2", PROCESS_CLASS).unwrap();
    for (name, handle) in [("System", "4"), ("cmd.exe", "100")] {
        repository.add(
            "root\\cimv2",
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text(name.into()))
                .with("Handle", Value::Text(handle.into())),
        );
    }
    let process = |handle: &str| {
        Value::Reference(ironwmi::wsman::Reference::new(
            "root\\cimv2",
            "Win32_Process",
            &[("Handle", handle)],
        ))
    };
    repository.add(
        "root\\cimv2",
        Instance::new("Test_ProcessParent", "")
            .with("Parent", process("4"))
            .with("Child", process("100")),
    );
    repository.on_method(
        "root\\cimv2",
        "Win32_Process",
        "SetPriority",
        Box::new(|target, input| {
            let priority = input.text("Priority").unwrap_or("?");
            let name = target.and_then(|t| t.text("Name")).unwrap_or("?");
            Ok(vec![(
                "ReturnValue".into(),
                Value::Text(
                    if priority == "64" && name == "cmd.exe" {
                        "0"
                    } else {
                        "1"
                    }
                    .into(),
                ),
            )])
        }),
    );
    repository
}

/// Runs `ironwmi` with `args` against `server`; returns the exit status success and the standard output.
async fn ironwmi(server: &WinRmServer, args: &[&str]) -> (bool, String) {
    run(server.address(), &["-t", "winrm"], args).await
}

/// Runs `ironwmi` with `args` and `options` against `address`, as alice.
async fn run(address: std::net::SocketAddr, options: &[&str], args: &[&str]) -> (bool, String) {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ironwmi"));
    // <command> <host> [arguments]
    command
        .args(args.first())
        .arg(address.to_string())
        .args(args.iter().skip(1))
        .args(options)
        .args(["-u", "alice"])
        .env("IRONWMI_PASSWORD", "s3cret!");
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap();
    if !output.status.success() {
        eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    }
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn query_get_call_watch() {
    let server = server().await;
    let (ok, out) = ironwmi(&server, &["query"]).await;
    assert!(!ok, "query needs a WQL argument: {out}");

    let mut args = vec!["query", "SELECT Name FROM Win32_Process WHERE Handle = '100'"];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok);
    // The server gives the object path and the keys of a projection too.
    assert_eq!(out, "Win32_Process.Handle=\"100\"\n  Name = cmd.exe\n  Handle = 100\n");

    args = vec!["get", r#"Win32_Process.Handle="4""#];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok);
    assert!(
        out.starts_with("Win32_Process.Handle=\"4\"\n") && out.contains("  Name = System\n"),
        "{out}"
    );

    args = vec!["call", r#"Win32_Process.Handle="100""#, "SetPriority", "Priority=64"];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok);
    assert_eq!(out, "ReturnValue = 0\n", "typed by the class definition");

    args = vec!["associators", r#"Win32_Process.Handle="100""#, "--role", "Child"];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok);
    assert!(out.starts_with("Win32_Process.Handle=\"4\"\n  Name = System"), "{out}");
    args = vec!["associators", r#"Win32_Process.Handle="100""#, "--role", "Parent"];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok && out.is_empty(), "{out}");
    args = vec!["references", r#"Win32_Process.Handle="4""#];
    let (ok, out) = ironwmi(&server, &args).await;
    assert!(ok);
    assert!(
        out.starts_with("Test_ProcessParent\n") && out.contains(r#"Win32_Process.Handle="100""#),
        "{out}"
    );

    // A subscription gets only the events raised after it is made: raise one until the watch has taken it.
    let repository = server.repository();
    let raising = tokio::spawn(async move {
        loop {
            repository.lock().unwrap().raise_event(
                "root\\cimv2",
                Instance::new("__InstanceDeletionEvent", "").with(
                    "TargetInstance",
                    Value::Instance(Instance::new("Win32_Process", "").with("Name", Value::Text("cmd.exe".into()))),
                ),
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    });
    args = vec![
        "watch",
        "SELECT * FROM __InstanceDeletionEvent WITHIN 1",
        "--count",
        "1",
    ];
    let (ok, out) = ironwmi(&server, &args).await;
    raising.abort();
    assert!(ok);
    assert!(
        out.starts_with("__InstanceDeletionEvent\n  TargetInstance = <instance of Win32_Process>"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn create_set_delete() {
    let server = server().await;
    let (ok, out) = ironwmi(&server, &["create", "Win32_Process", "Handle='7'", "Name=new.exe"]).await;
    assert!(ok);
    assert_eq!(out, "created Win32_Process.Handle=\"7\"\n");
    let (ok, out) = ironwmi(&server, &["set", r#"Win32_Process.Handle="7""#, "Name=renamed.exe"]).await;
    assert!(ok && out == "updated\n", "{out}");
    let (ok, out) = ironwmi(&server, &["get", r#"Win32_Process.Handle="7""#]).await;
    assert!(ok && out.contains("  Name = renamed.exe\n"), "{out}");
    let (ok, _) = ironwmi(&server, &["set", r#"Win32_Process.Handle="7""#, "NoSuchProperty=1"]).await;
    assert!(!ok);
    let (ok, out) = ironwmi(&server, &["delete", r#"Win32_Process.Handle="7""#]).await;
    assert!(ok && out == "deleted\n", "{out}");
    let (ok, _) = ironwmi(&server, &["get", r#"Win32_Process.Handle="7""#]).await;
    assert!(!ok, "deleted");
}

#[tokio::test(flavor = "multi_thread")]
async fn identify() {
    let server = server().await;
    let (ok, out) = ironwmi(&server, &["identify"]).await;
    assert!(ok);
    assert!(
        out.contains("ProductVendor = ironwmi\n") && out.contains("SecurityProfile = "),
        "{out}"
    );
    // Without credentials: unauthenticated, no security profiles.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ironwmi"))
        .args(["identify", &server.address().to_string()])
        .env_remove("IRONWMI_PASSWORD")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        out.contains("ProductVersion = OS: 0.0.0") && !out.contains("SecurityProfile"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_fails() {
    let server = server().await;
    let host = server.address().to_string();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ironwmi"));
    command.args([
        "query",
        &host,
        "SELECT * FROM Win32_Process",
        "-t",
        "winrm",
        "-u",
        "alice",
        "-p",
        "nope",
    ]);
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("401"));
}

/// `class` over WinRM and DCOM, the same for both, inherited members included; `classes` over DCOM
/// (`host:port` is the endpoint mapper's port).
#[tokio::test(flavor = "multi_thread")]
async fn classes() {
    let with_subclass = || {
        let mut repository = repository();
        repository
            .add_class(
                "root\\cimv2",
                r#"<CLASS NAME="Test_Process" SUPERCLASS="Win32_Process"><PROPERTY NAME="Extra" TYPE="uint32"></PROPERTY></CLASS>"#,
            )
            .unwrap();
        repository
    };
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), with_subclass()).await.unwrap();
    let dcom = ironwmi_server::dcom::WmiDcomServer::start(config(), with_subclass())
        .await
        .unwrap();
    let dcom_options = ["-t", "dcom", "--auth", "ntlm"];

    let (ok, out) = ironwmi(&winrm, &["class", "Win32_Process"]).await;
    assert!(ok, "{out}");
    assert!(out.starts_with("class Win32_Process\n"), "{out}");
    assert!(out.contains("  [key] string Handle\n"), "{out}");
    assert!(out.contains("  uint32 SetPriority([in] sint32 Priority)\n"), "{out}");
    let (ok, _) = ironwmi(&winrm, &["classes"]).await;
    assert!(!ok, "WS-Management does not enumerate classes");

    let (ok, out) = run(dcom.address(), &dcom_options, &["classes"]).await;
    assert!(ok, "{out}");
    let names: Vec<&str> = out.lines().collect();
    assert!(
        names.contains(&"Win32_Process") && names.contains(&"Test_Process"),
        "{out}"
    );
    let (ok, out) = run(
        dcom.address(),
        &dcom_options,
        &["classes", "Win32_Process", "--shallow"],
    )
    .await;
    assert!(ok && out == "Test_Process\n", "{out}");

    let (ok, over_dcom) = run(dcom.address(), &dcom_options, &["class", "Test_Process"]).await;
    assert!(ok, "{over_dcom}");
    assert!(
        over_dcom.starts_with("class Test_Process : Win32_Process\n"),
        "{over_dcom}"
    );
    assert!(
        over_dcom.contains("  uint32 Extra\n") && over_dcom.contains("  [key] string Handle\n"),
        "{over_dcom}"
    );
    assert!(
        over_dcom.contains("  uint32 SetPriority([in] sint32 Priority)\n"),
        "{over_dcom}"
    );
    let (ok, over_winrm) = ironwmi(&winrm, &["class", "Test_Process"]).await;
    assert!(ok, "{over_winrm}");
    assert_eq!(over_winrm, over_dcom, "WinRM gives the inherited members too");
}

/// `--arch` and `--context` reach a provider over both transports: an `IWbemContext` over DCOM, `wmi:`
/// options over WinRM.
#[tokio::test(flavor = "multi_thread")]
async fn context() {
    let with_context = || {
        let mut repository = repository();
        repository
            .add_class(
                "root\\cimv2",
                r#"<CLASS NAME="Test_Context"><METHOD NAME="Read" TYPE="uint32">
<QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PARAMETER NAME="Context" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD></CLASS>"#,
            )
            .unwrap();
        repository.on_method_with_context(
            "root\\cimv2",
            "Test_Context",
            "Read",
            Box::new(|_, _, context| {
                let text: Vec<String> = context.iter().map(|(n, v)| format!("{n}:{v}")).collect();
                Ok(vec![
                    ("ReturnValue".into(), Value::Text("0".into())),
                    ("Context".into(), Value::Text(text.join(";"))),
                ])
            }),
        );
        repository
    };
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), with_context()).await.unwrap();
    let dcom = ironwmi_server::dcom::WmiDcomServer::start(config(), with_context())
        .await
        .unwrap();
    let call = ["call", "Test_Context", "Read", "--arch", "32", "--context", "Tag=x"];
    let expected = "Context = __ProviderArchitecture:32;__RequiredArchitecture:true;Tag:x";

    let (ok, over_winrm) = ironwmi(&winrm, &call).await;
    assert!(ok && over_winrm.contains(expected), "{over_winrm}");
    let (ok, over_dcom) = run(dcom.address(), &["-t", "dcom", "--auth", "ntlm"], &call).await;
    assert!(ok && over_dcom.contains(expected), "{over_dcom}");
    let (ok, without) = ironwmi(&winrm, &call[..3]).await;
    assert!(ok && without.contains("Context = \n"), "no context: {without:?}");
}
