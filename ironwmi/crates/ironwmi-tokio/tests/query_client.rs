//! `WmiQueryClient`: the same rows over WinRM and DCOM, from ironwmi-server and from Windows.

use ironwmi_server::wsman::{Instance, Reference, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
use ironwmi_tokio::wmio::{AssociationQuery, CimValue};
use ironwmi_tokio::{
    AuthPackage, CimStatus, Credentials, DcomClient, Error, Row, Timeouts, WinRmConnector, WmiQueryClient,
    WmiTransport, new_context,
};

const NAMESPACE: &str = "root\\cimv2";

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
<METHOD NAME="SetPriority" TYPE="uint32">
<PARAMETER NAME="Priority" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="When" TYPE="datetime"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER.ARRAY NAME="Names" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
<PARAMETER NAME="Result" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="Nothing" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

const LINK_CLASS: &str = r#"<CLASS NAME="Test_Link">
<PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.REFERENCE NAME="Target" REFERENCECLASS="Win32_Process"></PROPERTY.REFERENCE>
<PROPERTY NAME="Snapshot" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Win32_Process</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.ARRAY NAME="Tags" TYPE="string"></PROPERTY.ARRAY>
</CLASS>"#;

const MEMBER_CLASS: &str = r#"<CLASS NAME="Test_Member">
<PROPERTY.REFERENCE NAME="Whole" REFERENCECLASS="Win32_Process"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY.REFERENCE>
<PROPERTY.REFERENCE NAME="Part" REFERENCECLASS="Win32_Process"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY.REFERENCE>
<PROPERTY NAME="Note" TYPE="string"></PROPERTY>
</CLASS>"#;

const ONLY_CLASS: &str = r#"<CLASS NAME="Test_Only">
<QUALIFIER NAME="Singleton" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PROPERTY NAME="Note" TYPE="string"></PROPERTY>
<PROPERTY NAME="Size" TYPE="uint32"></PROPERTY>
</CLASS>"#;

fn process(name: &str, id: u32) -> Instance {
    Instance::new("Win32_Process", "")
        .with("Handle", Value::Text(id.to_string()))
        .with("Name", Value::Text(name.into()))
        .with("ProcessId", Value::Text(id.to_string()))
        .with("CreationDate", Value::DateTime("2026-12-20T08:45:29.5-05:00".into()))
}

fn repository() -> Repository {
    let mut repository = Repository::new();
    for i in 0..150 {
        repository.add(NAMESPACE, process(&format!("p{i}.exe"), 1000 + i));
    }
    for class in [PROCESS_CLASS, LINK_CLASS, MEMBER_CLASS, ONLY_CLASS] {
        repository.add_class(NAMESPACE, class).expect("class definition");
    }
    repository.on_method_with_context(
        NAMESPACE,
        "Win32_Process",
        "SetPriority",
        Box::new(|target, input, context| {
            let names = match input.get("Names") {
                Some(Value::Array(names)) => names.len(),
                value => usize::from(value.is_some_and(|v| *v != Value::Null)),
            };
            let date =
                matches!(input.get("When"), Some(Value::DateTime(date)) if date.starts_with("2026-12-20T08:45:29"));
            let context: Vec<_> = context.iter().map(|(name, value)| format!("{name}={value}")).collect();
            let result = format!(
                "{} {} {date} {names} [{}]",
                target.and_then(|t| t.text("Name")).unwrap_or("?"),
                input.text("Priority").unwrap_or("?"),
                context.join(",")
            );
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                ("Result".into(), Value::Text(result)),
            ])
        }),
    );
    let target = Reference::new(NAMESPACE, "Win32_Process", &[("Handle", "1001")]);
    repository.add(
        NAMESPACE,
        Instance::new("Test_Member", "")
            .with("Whole", Value::Reference(target.clone()))
            .with(
                "Part",
                Value::Reference(Reference::new(NAMESPACE, "Win32_Process", &[("Handle", "1002")])),
            )
            .with("Note", Value::Text("first".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Only", "")
            .with("Note", Value::Text("one".into()))
            .with("Size", Value::Text("3".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "")
            .with("Id", Value::Text("full".into()))
            .with("Target", Value::Reference(target))
            .with("Snapshot", Value::Instance(process("then.exe", 7)))
            .with("Tags", Value::Text("alone".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "").with("Id", Value::Text("empty".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "")
            .with("Id", Value::Text("holes".into()))
            .with(
                "Tags",
                Value::Array(vec![Value::Null, Value::Text("key".into()), Value::Null]),
            ),
    );
    repository
        .add_class(
            "root\\other",
            r#"<CLASS NAME="Other"><PROPERTY NAME="Name" TYPE="string"></PROPERTY></CLASS>"#,
        )
        .expect("class definition");
    repository.add(
        "root\\other",
        Instance::new("Other", "").with("Name", Value::Text("x".into())),
    );
    repository
}

fn credentials(password: &str) -> Credentials {
    Credentials::new("alice", password).with_package(AuthPackage::Ntlm)
}

/// A port where nothing listens.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

#[tokio::test(flavor = "multi_thread")]
async fn both_transports_give_the_same_rows() {
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
    let connect = |port: u16| {
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        async move { WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect") }
    };
    let mut first = connect(winrm.address().port()).await;
    let mut second = connect(closed_port()).await;
    assert_eq!(
        (first.transport(), second.transport()),
        (WmiTransport::WinRm, WmiTransport::Dcom)
    );
    for query in [
        "SELECT * FROM Win32_Process",
        "SELECT Name, ProcessId FROM Win32_Process WHERE Handle = '1003'",
        "SELECT * FROM Test_Link",
        "SELECT Tags,Snapshot FROM Test_Link",
        "REFERENCES OF {Win32_Process.Handle='1001'}",
        "ASSOCIATORS OF {Win32_Process.Handle='1001'} WHERE AssocClass = Test_Member",
        "SELECT Note FROM Test_Member",
        "SELECT Size FROM Test_Only",
    ] {
        let rows = first.query(query).await.expect(query);
        assert!(!rows.is_empty(), "{query}");
        assert_eq!(rows, second.query(query).await.expect(query), "{query}");
    }

    let links = first.query("SELECT * FROM Test_Link").await.expect("links");
    let text = |row: &Row, name: &str| row.get(name).and_then(CimValue::as_str).map(str::to_owned);
    assert_eq!(
        text(&links[0], "Target").as_deref(),
        Some(r#"Win32_Process.Handle="1001""#)
    );
    let snapshot = links[0].object("Snapshot").expect("an embedded object");
    assert_eq!(text(snapshot, "Name").as_deref(), Some("then.exe"));
    let date = snapshot.get("CreationDate").and_then(CimValue::as_date_time);
    assert_eq!(date.and_then(|d| d.timestamp()).map(|t| t.offset_minutes()), Some(-300));
    assert!(links[1].properties().any(|p| p == ("Tags", None)));
    let tags = CimValue::Array(vec![CimValue::Null, CimValue::String("key".into()), CimValue::Null]);
    assert_eq!(links[2].get("Tags"), Some(&tags));

    for client in [&mut first, &mut second] {
        let rows = client
            .query_in("root/other", "SELECT * FROM Other")
            .await
            .expect("other namespace");
        assert_eq!((rows.len(), rows[0].class_name()), (1, "Other"));
        assert_eq!(client.query("SELECT * FROM Test_Link").await.expect("back").len(), 3);
    }
    first.close().await.expect("close");
    second.close().await.expect("close");
}

/// Methods, associations, one object, create, change and delete, with the same results by both transports.
#[tokio::test(flavor = "multi_thread")]
async fn both_transports_do_the_same() {
    let string = |s: &str| CimValue::String(s.into());
    let mut results = Vec::new();
    for is_dcom in [false, true] {
        let config = || ServerConfig::with_user("alice", "s3cret!");
        let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
        let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
        let port = if is_dcom { closed_port() } else { winrm.address().port() };
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        let mut client = WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect");
        assert_eq!(client.transport() == WmiTransport::Dcom, is_dcom);

        let mut rows = Vec::new();
        let process = r#"Win32_Process.Handle="1003""#;
        rows.push(client.get(process).await.expect("get"));
        rows.push(
            client
                .get("Win32_Process='1003'")
                .await
                .expect("a key without its name"),
        );
        assert_eq!(rows[0], rows[1]);
        rows.push(client.get(r"//./root/other:Other=@").await.expect("another namespace"));

        // Any integer for a uint32, a date as text, an array, and nothing.
        let arguments = [
            ("Priority", CimValue::Sint32(64)),
            ("When", string("20261220084529.500000-300")),
            ("Names", CimValue::Array(vec![string("a"), string("b")])),
        ];
        let context = new_context().with("Verbose", true.into());
        let mut scope = client.with_context(Some(context));
        let output = scope.invoke(process, "SetPriority", &arguments).await.expect("invoke");
        drop(scope);
        assert_eq!(output.get("Result"), Some(&string("p3.exe 64 true 2 [Verbose=true]")));
        assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(0)));
        assert!(output.properties().any(|p| p == ("Nothing", None)));
        rows.push(output);
        let arguments = [("Priority", CimValue::Uint8(1)), ("Names", CimValue::Null)];
        let output = client.invoke(process, "SetPriority", &arguments).await.expect("invoke");
        assert_eq!(output.get("Result"), Some(&string("p3.exe 1 false 0 []")));
        rows.push(output);
        for (name, value) in [("Priority", CimValue::Sint32(-1)), ("Nope", string("x"))] {
            let error = client.invoke(process, "SetPriority", &[(name, value)]).await;
            assert!(matches!(error, Err(Error::Property(_))), "{error:?}");
        }
        assert!(client.invoke(process, "Nope", &[]).await.is_err());

        // The text of an object, whose types come from its class.
        let member = client
            .query("SELECT * FROM Test_Member")
            .await
            .expect("query")
            .remove(0);
        let text = client
            .row_cim_xml(&member, &[("note", string("a & b"))])
            .await
            .expect("text");
        let reference = |name: &str, id: &str| {
            format!(
                "<PROPERTY.REFERENCE NAME=\"{name}\"><VALUE.REFERENCE><INSTANCEPATH><NAMESPACEPATH><HOST>.</HOST>\
                 <LOCALNAMESPACEPATH><NAMESPACE NAME=\"root\"></NAMESPACE><NAMESPACE NAME=\"cimv2\"></NAMESPACE>\
                 </LOCALNAMESPACEPATH></NAMESPACEPATH><INSTANCENAME CLASSNAME=\"Win32_Process\"><KEYBINDING NAME=\"Handle\">\
                 <KEYVALUE VALUETYPE=\"string\">{id}</KEYVALUE></KEYBINDING></INSTANCENAME></INSTANCEPATH></VALUE.REFERENCE>\
                 </PROPERTY.REFERENCE>"
            )
        };
        let expected = format!(
            "<INSTANCE CLASSNAME=\"Test_Member\">{}{}<PROPERTY NAME=\"note\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY>\
             </INSTANCE>",
            reference("Part", "1002"),
            reference("Whole", "1001"),
        );
        assert_eq!(text, expected);
        let properties = [
            ("ProcessId", CimValue::Uint8(5)),
            ("CreationDate", string("20261220084529.500000-300")),
            ("Name", CimValue::Null),
        ];
        assert_eq!(
            client.cim_xml("Win32_Process", &properties).await.expect("text"),
            "<INSTANCE CLASSNAME=\"Win32_Process\"><PROPERTY NAME=\"ProcessId\" TYPE=\"uint32\"><VALUE>5</VALUE></PROPERTY>\
             <PROPERTY NAME=\"CreationDate\" TYPE=\"datetime\"><VALUE>20261220084529.500000-300</VALUE></PROPERTY>\
             <PROPERTY NAME=\"Name\" TYPE=\"string\"></PROPERTY></INSTANCE>"
        );
        let error = client.cim_xml("Win32_Process", &[("Nope", string("x"))]).await;
        assert!(matches!(error, Err(Error::Property(_))), "{error:?}");
        let links = client.query("SELECT * FROM Test_Link").await.expect("query");
        let error = client
            .row_cim_xml(&links[0], &[])
            .await
            .expect_err("an embedded object");
        assert!(error.to_string().contains("Snapshot"), "{error}");

        let query = AssociationQuery::references(r#"root\cimv2:Win32_Process.Handle="1001""#).result_class("Test_Link");
        let links = client.query_associations(&query).await.expect("references");
        assert_eq!(links.len(), 1);
        rows.extend(links);

        let properties = [("Id", string("new")), ("Tags", CimValue::Array(vec![string("x")]))];
        let path = client.create("Test_Link", &properties).await.expect("create");
        assert_eq!(path, r#"root\cimv2:Test_Link.Id="new""#);
        let error = client.create("Test_Link", &properties).await.expect_err("it is there");
        assert_eq!(error.cim_status(), CimStatus::ALREADY_EXISTS, "{error}");
        rows.push(client.get(&path).await.expect("get"));
        let tags = [("Tags", CimValue::Array(vec![string("y"), string("z")]))];
        client.update(&path, &tags).await.expect("update");
        rows.push(client.get(&path).await.expect("get"));
        assert_eq!(rows.last().and_then(|r| r.get("Tags")), Some(&tags[0].1));
        client.delete(&path).await.expect("delete");
        for error in [
            client.get(&path).await.expect_err("it is gone"),
            client.delete(&path).await.expect_err("it is gone"),
            client.update(&path, &tags).await.expect_err("it is gone"),
        ] {
            assert_eq!(error.cim_status(), CimStatus::NOT_FOUND, "{error}");
        }
        assert!(client.get("Test_Link.Id").await.is_err(), "not a path");
        assert!(client.delete("Test_Link").await.is_err(), "a class");
        client.close().await.expect("close");
        results.push(rows);
    }
    assert_eq!(results[0], results[1]);
}

/// What a query gave, even of some properties only, is enough to go on with: read it again, call a method on it, follow it to
/// others, change it and delete it.
#[tokio::test(flavor = "multi_thread")]
async fn an_object_got_earlier() {
    let mut results = Vec::new();
    for is_dcom in [false, true] {
        let config = || ServerConfig::with_user("alice", "s3cret!");
        let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
        let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
        let port = if is_dcom { closed_port() } else { winrm.address().port() };
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        let mut client = WmiQueryClient::connect(winrm, dcom, "root\\other")
            .await
            .expect("connect");

        let query = "SELECT Name FROM Win32_Process WHERE Handle = '1001'";
        let mut rows = client.query_in(NAMESPACE, query).await.expect("query");
        assert_eq!((rows[0].server_name(), rows[0].namespace()), ("127.0.0.1", NAMESPACE));
        let path = rows[0].path().expect("a path").to_owned();
        assert_eq!(path, r#"root\cimv2:Win32_Process.Handle="1001""#);
        let names: Vec<_> = rows[0].properties().map(|(name, _)| name).collect();
        assert_eq!(names, ["Handle", "Name"]);

        let whole = client.get(&path).await.expect("get");
        assert_eq!(whole.path(), Some(path.as_str()));
        assert_eq!(whole.get("ProcessId"), Some(&CimValue::Uint32(1001)));
        let output = client.invoke(&path, "SetPriority", &[("Priority", CimValue::Sint32(5))]);
        let output = output.await.expect("invoke");
        assert_eq!(output.path(), None);
        rows.extend([whole, output]);

        let references = AssociationQuery::references(path.as_str()).result_class("Test_Member");
        let member = client.query_associations(&references).await.expect("references");
        let member = member.into_iter().next().expect("a reference");
        let member_path = member.path().expect("a path").to_owned();
        assert_eq!(
            member_path,
            r#"root\cimv2:Test_Member.Part="Win32_Process.Handle=\"1002\"",Whole="Win32_Process.Handle=\"1001\"""#
        );
        assert_eq!(client.get(&member_path).await.expect("get"), member);
        let part = member.reference("Part").expect("a reference");
        assert_eq!(part, r#"root\cimv2:Win32_Process.Handle="1002""#);
        let part = client.get(&part).await.expect("get");
        let associators = AssociationQuery::associators(path.as_str()).association_class("Test_Member");
        let associated = client.query_associations(&associators).await.expect("associators");
        assert_eq!(associated, [part]);

        let note = [("Note", CimValue::String("changed".into()))];
        client.update(&member_path, &note).await.expect("update");
        let changed = client.get(&member_path).await.expect("get");
        assert_eq!(changed.get("Note"), Some(&note[0].1));
        client.delete(&member_path).await.expect("delete");
        let error = client.get(&member_path).await.expect_err("it is gone");
        assert_eq!(error.cim_status(), CimStatus::NOT_FOUND, "{error}");
        let keys = [
            ("Whole", CimValue::Reference(path.clone())),
            ("Part", CimValue::Reference(path.clone())),
        ];
        let created = client.create(r"root\cimv2:Test_Member", &keys).await.expect("create");
        let created = client.get(&created).await.expect("get");
        assert_eq!(created.reference("Part"), Some(path));

        let only = client.query_in(NAMESPACE, "SELECT Size FROM Test_Only").await;
        let only = only.expect("query").remove(0);
        assert_eq!(only.path(), Some(r"root\cimv2:Test_Only=@"));
        let only = client.get(only.path().expect("a path")).await.expect("get");
        rows.extend(associated);
        rows.extend([member, changed, created, only]);
        client.close().await.expect("close");
        results.push(rows);
    }
    assert_eq!(results[0], results[1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_password_is_not_tried_again() {
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
    let winrm = WinRmConnector::http(&winrm.address().to_string(), credentials("wrong"));
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
    let error = WmiQueryClient::connect(winrm.clone(), dcom.clone(), NAMESPACE)
        .await
        .expect_err("a wrong password");
    assert_eq!(error.hresult(), 0x8007_0005, "{error}");
    let client = WmiQueryClient::connect_if(winrm, dcom, NAMESPACE, Timeouts::default(), |_| true)
        .await
        .expect("connect over DCOM");
    assert_eq!(client.transport(), WmiTransport::Dcom);
}

#[test]
fn unavailable() {
    let io = |kind: std::io::ErrorKind| Error::Io(kind.into());
    assert!(WmiQueryClient::is_unavailable(&io(
        std::io::ErrorKind::ConnectionRefused
    )));
    assert!(WmiQueryClient::is_unavailable(&io(std::io::ErrorKind::ConnectionReset)));
    assert!(WmiQueryClient::is_unavailable(&Error::Timeout("late".into())));
}

/// Without a server that was asked: the client refuses its own user.
#[cfg(windows)]
#[tokio::test]
async fn a_user_who_cannot_log_in_is_not_a_missing_winrm() {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ImpersonateAnonymousToken(thread: isize) -> i32;
        fn RevertToSelf() -> i32;
    }

    // A thread of its own: nothing else runs as this user.
    let connector = std::thread::spawn(|| {
        // SAFETY: -2 is the current thread.
        assert_ne!(unsafe { ImpersonateAnonymousToken(-2) }, 0);
        let connector = WinRmConnector::http("server", Credentials::current_user());
        // SAFETY: it has no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        connector
    })
    .join()
    .expect("connector");
    let (stream, _server) = tokio::io::duplex(4096);
    let stream = ironwmi_tokio::UpstreamStream::plain(stream);
    let error = connector.connect_over(stream, "root\\cimv2").await.expect_err("nobody");
    // Access denied, or no such package for this user: Windows does not say the same everywhere.
    assert!(matches!(error.hresult(), 0x8007_0005 | 0x8009_0305), "{error}");
    assert!(!WmiQueryClient::is_unavailable(&error), "{error}");
}

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Clients of a Windows server over WinRM and over DCOM.
async fn connect_to_windows() -> Option<[WmiQueryClient; 2]> {
    connect_to(&variable("IRONWMI_TEST_SERVER")?).await
}

async fn connect_to(server: &str) -> Option<[WmiQueryClient; 2]> {
    let (user, password) = (variable("IRONWMI_TEST_USER")?, variable("IRONWMI_TEST_PASSWORD")?);
    let credentials = || Credentials::new(user.as_str(), password.as_str()).with_package(AuthPackage::Ntlm);
    let connect = |host: String| {
        let winrm = WinRmConnector::http(&host, credentials());
        let dcom = DcomClient::new(server, credentials());
        async move { WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect") }
    };
    let first = connect(server.to_owned()).await;
    let second = connect(format!("127.0.0.1:{}", closed_port())).await;
    assert_eq!(
        (first.transport(), second.transport()),
        (WmiTransport::WinRm, WmiTransport::Dcom)
    );
    Some([first, second])
}

/// The rows of a query, which are the same over both transports but for the values of `changing`.
async fn same_rows(
    [first, second]: &mut [WmiQueryClient; 2],
    (namespace, query): (&str, &str),
    changing: &[&str],
) -> Vec<Row> {
    let mut expected = second.query_in(namespace, query).await.expect(query);
    let mut actual = first.query_in(namespace, query).await.expect(query);
    // Some providers give another order each time.
    for rows in [&mut expected, &mut actual] {
        rows.sort_by_cached_key(|row| row.path().map(str::to_owned));
    }
    assert_eq!(expected.len(), actual.len(), "{query}");
    for (i, (expected, actual)) in expected.iter().zip(&actual).enumerate() {
        assert_eq!(expected.class_name(), actual.class_name(), "{query}");
        assert_eq!(expected.path(), actual.path(), "{query}");
        assert_eq!(expected.server_name(), actual.server_name());
        if let Some(path) = expected.path().filter(|_| i < 2) {
            let again = first.get(path).await.expect(path);
            assert_eq!(again.path(), Some(path), "{query}");
            assert_eq!(second.get(path).await.expect(path).path(), Some(path), "{query}");
        }
        let values = |row| {
            Row::properties(row)
                .filter(|p| !changing.contains(&p.0))
                .collect::<Vec<_>>()
        };
        for (expected, actual) in values(expected).iter().zip(&values(actual)) {
            assert_eq!(expected, actual, "{query}");
        }
        assert_eq!(values(expected).len(), values(actual).len(), "{query}");
    }
    actual
}

/// Against Windows: one object, a method, associations, and an environment variable made, changed and deleted.
#[tokio::test(flavor = "multi_thread")]
async fn windows_does_the_same() {
    let Some(clients) = connect_to_windows().await else {
        return;
    };
    let string = |s: &str| CimValue::String(s.into());
    let mut results = Vec::new();
    for mut client in clients {
        let service = r#"Win32_Service.Name="LanmanWorkstation""#;
        let mut rows = vec![client.get(service).await.expect("get")];
        assert_eq!(rows[0].class_name(), "Win32_Service");
        for query in [
            AssociationQuery::associators(service).result_class("Win32_ComputerSystem"),
            AssociationQuery::references(service).result_class("Win32_SystemServices"),
        ] {
            let associated = client.query_associations(&query).await.expect("associations");
            assert_eq!(associated.len(), 1, "{query:?}");
            rows.extend(associated);
        }
        let arguments = [
            ("hDefKey", CimValue::Sint64(0x8000_0002)),
            ("sSubKeyName", string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")),
            ("sValueName", string("SystemRoot")),
        ];
        let output = client.invoke("StdRegProv", "GetStringValue", &arguments).await;
        rows.push(output.expect("invoke"));
        let root = rows.last().and_then(|r| r.get("sValue"));
        assert!(matches!(root, Some(CimValue::String(root)) if root.eq_ignore_ascii_case(r"C:\Windows")));

        let name = format!("IRONWMI_TEST_{}_{}", std::process::id(), results.len());
        let properties = [
            ("Name", string(&name)),
            ("UserName", string("<SYSTEM>")),
            ("VariableValue", string("one")),
        ];
        let path = client.create("Win32_Environment", &properties).await.expect("create");
        let before = client.get(&path).await;
        let update = client.update(&path, &[("VariableValue", string("two"))]).await;
        let after = client.get(&path).await;
        client.delete(&path).await.expect("delete");
        update.expect("update");
        for (row, value) in [(before, "one"), (after, "two")] {
            assert_eq!(row.expect("get").get("VariableValue"), Some(&string(value)));
        }
        let error = client.get(&path).await.expect_err("it is gone");
        assert_eq!(error.cim_status(), CimStatus::NOT_FOUND, "{error}");
        results.push(rows);
    }
    assert_eq!(results[0], results[1]);
}

/// Against Windows: what each transport leaves out or writes its own way.
#[tokio::test(flavor = "multi_thread")]
async fn windows_gives_the_same_rows() {
    let Some(mut clients) = connect_to_windows().await else {
        return;
    };
    for (query, changing) in [
        ("SELECT * FROM Win32_BIOS", ""),
        ("SELECT * FROM Win32_ComputerSystem", ""),
        ("SELECT * FROM Win32_Processor", "LoadPercentage"),
        ("SELECT * FROM Win32_LogicalDisk", "FreeSpace"),
        ("SELECT * FROM Win32_NetworkAdapterConfiguration", ""),
        ("SELECT * FROM Win32_VideoController", ""),
        ("SELECT * FROM Win32_PhysicalMemory", ""),
        ("SELECT * FROM Win32_Printer", ""),
        ("SELECT * FROM Win32_Share", ""),
        ("SELECT * FROM Win32_Group WHERE LocalAccount = 'True'", ""),
        ("SELECT * FROM Win32_QuickFixEngineering", ""),
        ("SELECT * FROM Win32_LogicalDiskToPartition", ""),
        ("SELECT EndingAddress FROM Win32_LogicalDiskToPartition", ""),
        ("SELECT Started FROM CIM_Service WHERE Name = 'LanmanWorkstation'", ""),
        ("SELECT CSName, Version FROM Win32_OperatingSystem", ""),
        ("SELECT * FROM Win32_WMISetting", ""),
        ("SELECT Name FROM Win32_Volume", ""),
        ("SELECT PartComponent FROM Win32_SystemServices", ""),
        (
            "SELECT Caption, InstallDate, MUILanguages FROM Win32_OperatingSystem",
            "",
        ),
        (
            "SELECT Name, State, DelayedAutoStart FROM Win32_Service WHERE StartMode = 'Auto'",
            "",
        ),
        (
            "ASSOCIATORS OF {Win32_DiskPartition.DeviceID='Disk #0, Partition #0'} WHERE ResultClass = Win32_DiskDrive",
            "",
        ),
    ] {
        same_rows(&mut clients, (NAMESPACE, query), &[changing]).await;
    }
}

/// What dbatools reads of a server, and of SQL Server when there is one: `IRONWMI_SQLSERVER_TEST_HOST`, whose firewall lets
/// DCOM in if `IRONWMI_SQLSERVER_TEST_DCOM` is set.
#[tokio::test(flavor = "multi_thread")]
async fn what_dbatools_reads() {
    const POWER: &str = r"root\cimv2\power";
    const FIREWALL: &str = r"root\StandardCimv2";
    const SQL_SERVER: &str = r"root\Microsoft\SQLServer";
    let sql_server =
        variable("IRONWMI_SQLSERVER_TEST_HOST").filter(|_| variable("IRONWMI_SQLSERVER_TEST_DCOM").is_some());
    for server in [variable("IRONWMI_TEST_SERVER"), sql_server.clone()]
        .into_iter()
        .flatten()
    {
        let Some(mut clients) = connect_to(&server).await else {
            return;
        };
        for (namespace, query, changing) in [
            (NAMESPACE, "SELECT * FROM Win32_ComputerSystem", &[][..]),
            (NAMESPACE, "SELECT * FROM Win32_Processor", &["LoadPercentage"]),
            (
                NAMESPACE,
                "SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, CurrentTimeZone, Locale, \
                 TotalVisibleMemorySize FROM Win32_OperatingSystem",
                &[],
            ),
            (NAMESPACE, "SELECT * FROM Win32_TimeZone", &[]),
            (NAMESPACE, "SELECT * FROM Win32_PhysicalMemory", &[]),
            (NAMESPACE, "SELECT * FROM Win32_SystemServices", &[]),
            (
                NAMESPACE,
                "SELECT * FROM Win32_Volume WHERE FileSystem='NTFS'",
                &["FreeSpace"],
            ),
            (
                NAMESPACE,
                "SELECT * FROM Win32_Volume WHERE DriveType = 2 OR DriveType = 3",
                &["FreeSpace"],
            ),
            (NAMESPACE, "SELECT * FROM Win32_MountPoint", &[]),
            (NAMESPACE, "SELECT * FROM Win32_DiskPartition", &[]),
            (NAMESPACE, "SELECT * FROM Win32_PageFile", &[]),
            (
                NAMESPACE,
                "SELECT * FROM Win32_PageFileUsage",
                &["CurrentUsage", "PeakUsage"],
            ),
            (NAMESPACE, "SELECT * FROM Win32_PageFileSetting", &[]),
            (
                NAMESPACE,
                "SELECT * FROM Win32_Service WHERE DisplayName LIKE '%SQL%'",
                &[],
            ),
            (NAMESPACE, "SELECT State FROM Win32_Service WHERE Name = 'MSDTC'", &[]),
            (POWER, "SELECT * FROM Win32_PowerPlan", &[]),
            (r"root\Microsoft", "SELECT * FROM __NAMESPACE", &[]),
            (
                FIREWALL,
                "SELECT * FROM MSFT_NetFirewallRule WHERE DisplayGroup LIKE 'Windows Management%'",
                &[],
            ),
        ] {
            let rows = same_rows(&mut clients, (namespace, query), changing).await;
            let is_optional = ["PageFile", "PhysicalMemory", "MountPoint", "%SQL%"];
            assert!(
                !rows.is_empty() || is_optional.iter().any(|class| query.contains(class)),
                "{query}"
            );
        }
        // These come and go between two queries.
        for client in &mut clients {
            for query in [
                "SELECT * FROM Win32_Process",
                "SELECT * FROM Win32_PerfFormattedData_PerfProc_Thread WHERE Name LIKE 'svchost%'",
                "SELECT * FROM Win32_PerfFormattedData_Tcpip_NetworkInterface",
            ] {
                let rows = client.query(query).await.expect(query);
                assert!(!rows.is_empty(), "{query}");
                assert!(rows.iter().all(|row| row.path().is_some()), "{query}");
            }
        }

        // From a partition to its volumes, and from a rule to its ports and its program.
        for client in &mut clients {
            let mut volumes = 0;
            for partition in client
                .query("SELECT Name FROM Win32_DiskPartition")
                .await
                .expect("partitions")
            {
                let path = partition.path().expect("a path");
                let query = AssociationQuery::associators(path).association_class("Win32_LogicalDiskToPartition");
                volumes += client.query_associations(&query).await.expect("volumes").len();
            }
            assert!(volumes > 0);
            let query = "SELECT DisplayName FROM MSFT_NetFirewallRule WHERE InstanceID = 'WMI-RPCSS-In-TCP'";
            let rules = client.query_in(FIREWALL, query).await.expect("rule");
            let path = rules[0].path().expect("a path");
            for (class, property, value) in [
                ("MSFT_NetProtocolPortFilter", "Protocol", "TCP"),
                (
                    "MSFT_NetApplicationFilter",
                    "AppPath",
                    r"%SystemRoot%\system32\svchost.exe",
                ),
            ] {
                let query = AssociationQuery::associators(path).result_class(class);
                let filters = client.query_associations(&query).await.expect(class);
                assert_eq!(filters.len(), 1);
                let actual = filters[0].get(property).and_then(CimValue::as_str);
                assert!(
                    actual.is_some_and(|actual| actual.eq_ignore_ascii_case(value)),
                    "{actual:?}"
                );
            }
        }

        if sql_server.as_ref() != Some(&server) {
            continue;
        }
        let query = "SELECT Name FROM __NAMESPACE WHERE Name LIKE 'ComputerManagement%'";
        let rows = same_rows(&mut clients, (SQL_SERVER, query), &[]).await;
        let name = rows.last().and_then(|row| row.get("Name")?.as_str()).expect("a name");
        let namespace = format!(r"{SQL_SERVER}\{name}");
        for class in [
            "SqlService",
            "SqlServiceAdvancedProperty",
            "ServerSettings",
            "ServerNetworkProtocol",
            "ServerNetworkProtocolProperty",
            "ServerNetworkProtocolIPAddress",
            "ClientNetworkProtocol",
            "SqlServerAlias",
            "FilestreamSettings",
            "HADRServiceSettings",
        ] {
            let query = format!("SELECT * FROM {class}");
            let rows = same_rows(&mut clients, (&namespace, &query), &[]).await;
            let is_optional = ["ClientNetworkProtocol", "SqlServerAlias", "HADRServiceSettings"].contains(&class);
            assert!(!rows.is_empty() || is_optional, "{class}");
        }
    }
}

/// The methods that dbatools calls, on what a query gave, with what the server already has.
#[tokio::test(flavor = "multi_thread")]
async fn what_dbatools_calls() {
    const LOCAL_MACHINE: (&str, CimValue) = ("hDefKey", CimValue::Uint32(0x8000_0002));
    let Some(clients) = connect_to_windows().await else {
        return;
    };
    let string = |value: &str| CimValue::String(value.to_owned());
    for mut client in clients {
        for (query, method, status) in [
            // It runs already.
            ("Name = 'LanmanWorkstation'", "StartService", 10),
            // It does not run.
            ("Name = 'RemoteAccess' AND State = 'Stopped'", "StopService", 5),
        ] {
            let query = format!("SELECT State FROM Win32_Service WHERE {query}");
            let row = client.query(&query).await.expect("query").remove(0);
            let path = row.path().expect("a path");
            let service = client.get(path).await.expect("get");
            let mode = match service.get("StartMode").and_then(CimValue::as_str) {
                Some("Auto") => "Automatic",
                Some(mode) => mode,
                None => panic!("a start mode"),
            };
            let arguments = [("StartMode", string(mode))];
            let output = client
                .invoke(path, "ChangeStartMode", &arguments)
                .await
                .expect("start mode");
            assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(0)));
            let output = client.invoke(path, method, &[]).await.expect(method);
            assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(status)), "{method}");
            assert_eq!(client.get(path).await.expect("get"), service);
        }

        for namespace in [NAMESPACE, r"root\default"] {
            let registry = format!("{namespace}:StdRegProv");
            let key = ("sSubKeyName", string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"));
            let output = client
                .invoke(&registry, "EnumValues", &[LOCAL_MACHINE, key.clone()])
                .await;
            let output = output.expect("values");
            let names = output.get("sNames");
            assert!(matches!(names, Some(CimValue::Array(names)) if names.contains(&string("CurrentBuild"))));
            let arguments = [LOCAL_MACHINE, key.clone(), ("sValueName", string("CurrentBuild"))];
            let output = client
                .invoke(&registry, "GetStringValue", &arguments)
                .await
                .expect("value");
            let build = output.get("sValue").and_then(CimValue::as_str).expect("a value");
            assert!(build.parse::<u32>().is_ok(), "{build}");
            let arguments = [LOCAL_MACHINE, key, ("sValueName", string("IronWmi None"))];
            let output = client
                .invoke(&registry, "GetStringValue", &arguments)
                .await
                .expect("no value");
            assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(1)));
            assert_eq!(output.get("sValue").and_then(CimValue::as_str), None);
        }
    }
}

/// A service that Windows has only for old programs, and that does nothing: it is stopped before and after. On
/// `IRONWMI_SERVICE_TEST_HOST` only, which is not the server of the other tests by default.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_dbatools_starts_and_stops() {
    const SERVICE: &str = "Win32_Service.Name='RpcLocator'";
    let Some(server) = variable("IRONWMI_SERVICE_TEST_HOST") else {
        return;
    };
    let Some(clients) = connect_to(&server).await else {
        return;
    };
    for mut client in clients {
        let before = client.get(SERVICE).await.expect("get");
        assert_eq!(before.get("State").and_then(CimValue::as_str), Some("Stopped"));
        let started = client.invoke(SERVICE, "StartService", &[]).await;
        let running = waits_for_state(&mut client, SERVICE, "Running").await;
        let stopped = client.invoke(SERVICE, "StopService", &[]).await;
        let is_stopped = waits_for_state(&mut client, SERVICE, "Stopped").await;
        for (output, method) in [(started, "StartService"), (stopped, "StopService")] {
            let output = output.expect(method);
            assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(0)), "{method}");
        }
        assert!(running && is_stopped, "running: {running}, stopped: {is_stopped}");
        // Its exit code was that it never ran.
        let after = client.get(SERVICE).await.expect("get");
        assert_eq!(after.get("StartMode"), before.get("StartMode"));
        assert_eq!(after.get("ExitCode"), Some(&CimValue::Uint32(0)));
    }
}

async fn waits_for_state(client: &mut WmiQueryClient, path: &str, state: &str) -> bool {
    for _ in 0..60 {
        let service = client.get(path).await;
        if service.is_ok_and(|service| service.get("State").and_then(CimValue::as_str) == Some(state)) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    false
}

/// An alias of the clients on the computer of SQL Server, which nothing uses: with `IRONWMI_SQLSERVER_TEST_WRITE`. A computer
/// without protocols of clients takes no alias, from Windows' own client neither.
#[tokio::test(flavor = "multi_thread")]
async fn an_alias_that_dbatools_creates_and_removes() {
    let (Some(server), Some(_), Some(_)) = (
        variable("IRONWMI_SQLSERVER_TEST_HOST"),
        variable("IRONWMI_SQLSERVER_TEST_DCOM"),
        variable("IRONWMI_SQLSERVER_TEST_WRITE"),
    ) else {
        return;
    };
    let Some(clients) = connect_to(&server).await else {
        return;
    };
    for mut client in clients {
        let query = "SELECT Name FROM __NAMESPACE WHERE Name LIKE 'ComputerManagement%'";
        let names = client
            .query_in(r"root\Microsoft\SQLServer", query)
            .await
            .expect("names");
        let name = names.last().and_then(|row| row.get("Name")?.as_str()).expect("a name");
        let namespace = format!(r"root\Microsoft\SQLServer\{name}");
        let before = client.query_in(&namespace, "SELECT * FROM SqlServerAlias").await;
        let before = before.expect("aliases");
        let alias = format!("ironwmi-test-{:?}-{}", client.transport(), std::process::id());
        let properties = [
            ("AliasName", alias.as_str()),
            ("ServerName", "ironwmi.invalid"),
            ("ProtocolName", "tcp"),
            ("ConnectionString", "51433"),
        ]
        .map(|(name, value)| (name, CimValue::String(value.to_owned())));
        let protocols = client.query_in(&namespace, "SELECT * FROM ClientNetworkProtocol").await;
        let created = client.create(&format!("{namespace}:SqlServerAlias"), &properties).await;
        if protocols.expect("protocols").is_empty() {
            let error = created.expect_err("no protocol for it");
            assert_eq!(error.cim_status(), CimStatus::INVALID_PARAMETER, "{error}");
            let after = client.query_in(&namespace, "SELECT * FROM SqlServerAlias").await;
            assert_eq!(after.expect("aliases"), before);
            continue;
        }
        let created = created.expect("create");
        let query = format!("SELECT * FROM SqlServerAlias WHERE AliasName = '{alias}'");
        let rows = client.query_in(&namespace, &query).await;
        let stored = client.get(&created).await;
        client.delete(&created).await.expect("delete");

        let (rows, stored) = (rows.expect("query"), stored.expect("get"));
        assert_eq!(rows.len(), 1);
        for (name, value) in &properties {
            assert_eq!(
                (rows[0].get(name), stored.get(name)),
                (Some(value), Some(value)),
                "{name}"
            );
        }
        let after = client.query_in(&namespace, "SELECT * FROM SqlServerAlias").await;
        assert_eq!(after.expect("aliases"), before);
    }
}

/// What dbatools does with a failover cluster and with Reporting Services: the lab of the live tests has neither.
#[tokio::test(flavor = "multi_thread")]
async fn clusters_and_reporting_services() {
    const CLUSTER: &str = r"root\MSCluster";
    const REPORTS: &str = r"root\Microsoft\SQLServer\ReportServer\RS_SSRS\v15\Admin";
    // Those that are only read, besides the resources and their disks.
    const READ: [&str; 8] = [
        "MSCluster_Cluster",
        "MSCluster_Node",
        "MSCluster_ResourceGroup",
        "MSCluster_ResourceType",
        "MSCluster_Network",
        "MSCluster_NetworkInterface",
        "MSCluster_AvailableDisk",
        "MSCluster_ClusterSharedVolume",
    ];
    let repository = || {
        let mut repository = Repository::new();
        let class = |name: &str, key: &str| {
            format!(
                r#"<CLASS NAME="{name}"><PROPERTY NAME="{key}" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Type" TYPE="string"></PROPERTY><PROPERTY NAME="State" TYPE="uint32"></PROPERTY><PROPERTY NAME="TotalSize" TYPE="uint64"></PROPERTY></CLASS>"#
            )
        };
        let link = |name: &str, from: &str, to: &str| {
            let key = r#"<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#;
            format!(
                r#"<CLASS NAME="{name}"><PROPERTY.REFERENCE NAME="GroupComponent" REFERENCECLASS="{from}">{key}</PROPERTY.REFERENCE>
<PROPERTY.REFERENCE NAME="PartComponent" REFERENCECLASS="{to}">{key}</PROPERTY.REFERENCE></CLASS>"#
            )
        };
        for (name, key) in [
            ("MSCluster_Resource", "Name"),
            ("MSCluster_Disk", "ID"),
            ("MSCluster_DiskPartition", "Path"),
        ] {
            repository.add_class(CLUSTER, &class(name, key)).expect("class");
        }
        for name in READ {
            repository.add_class(CLUSTER, &class(name, "Name")).expect("class");
            let instance = Instance::new(name, "").with("Name", Value::Text(format!("of {name}")));
            repository.add(CLUSTER, instance.with("State", Value::Text("3".to_owned())));
        }
        let links = [
            ("MSCluster_ResourceToDisk", "MSCluster_Resource", "MSCluster_Disk"),
            (
                "MSCluster_DiskToDiskPartition",
                "MSCluster_Disk",
                "MSCluster_DiskPartition",
            ),
        ];
        for (name, from, to) in links {
            repository.add_class(CLUSTER, &link(name, from, to)).expect("class");
        }
        let text = |value: &str| Value::Text(value.to_owned());
        for (name, kind) in [("Cluster Disk 1", "Physical Disk"), ("Witness", "File Share Witness")] {
            let resource = Instance::new("MSCluster_Resource", "").with("Name", text(name));
            repository.add(CLUSTER, resource.with("Type", text(kind)).with("State", text("2")));
        }
        repository.add(CLUSTER, Instance::new("MSCluster_Disk", "").with("ID", text("1234")));
        let partition = Instance::new("MSCluster_DiskPartition", "").with("Path", text("E:"));
        repository.add(CLUSTER, partition.with("TotalSize", text("1048576")));
        let ends = [
            [("Name", "Cluster Disk 1"), ("ID", "1234")],
            [("ID", "1234"), ("Path", "E:")],
        ];
        for ((name, from, to), [one, other]) in links.into_iter().zip(ends) {
            let end = |class: &str, key: (&str, &str)| Value::Reference(Reference::new(CLUSTER, class, &[key]));
            let link = Instance::new(name, "").with("GroupComponent", end(from, one));
            repository.add(CLUSTER, link.with("PartComponent", end(to, other)));
        }
        let class = class("MSReportServer_ConfigurationSetting", "InstanceName");
        repository.add_class(REPORTS, &class).expect("class");
        let setting = Instance::new("MSReportServer_ConfigurationSetting", "");
        repository.add(REPORTS, setting.with("InstanceName", text("SSRS")));
        repository
    };
    for is_dcom in [false, true] {
        let config = || ServerConfig::with_user("alice", "s3cret!");
        let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
        let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
        let port = if is_dcom { closed_port() } else { winrm.address().port() };
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        let mut client = WmiQueryClient::connect(winrm, dcom, CLUSTER).await.expect("connect");

        for class in READ {
            let rows = client.query(&format!("SELECT * FROM {class}")).await.expect(class);
            assert_eq!(rows.len(), 1, "{class}");
            assert_eq!(rows[0].class_name(), class);
            let name = rows[0].get("Name").and_then(CimValue::as_str);
            assert_eq!(name, Some(format!("of {class}").as_str()));
            assert_eq!(rows[0].get("State"), Some(&CimValue::Uint32(3)));
        }
        let error = client
            .query("SELECT * FROM MSCluster_Nodes")
            .await
            .expect_err("no class");
        assert_eq!(error.cim_status(), CimStatus::INVALID_CLASS);
        let query = r#"SELECT * FROM MSCluster_Resource WHERE Type = "File Share Witness""#;
        assert_eq!(client.query(query).await.expect("query").len(), 1);
        let query = "SELECT Name FROM MSCluster_Resource WHERE Type = 'Physical Disk'";
        let mut row = client.query(query).await.expect("query").remove(0);
        for class in ["MSCluster_Disk", "MSCluster_DiskPartition"] {
            let query = AssociationQuery::associators(row.path().expect("a path")).result_class(class);
            row = client.query_associations(&query).await.expect(class).remove(0);
            assert_eq!(row.class_name(), class);
        }
        assert_eq!(row.get("TotalSize"), Some(&CimValue::Uint64(1_048_576)));

        let query = "SELECT * FROM MSReportServer_ConfigurationSetting";
        let settings = client.query_in(REPORTS, query).await.expect("settings");
        assert_eq!(settings[0].get("InstanceName").and_then(CimValue::as_str), Some("SSRS"));
        client.close().await.expect("close");
    }
}

/// The definition of the class of an embedded object is not always there for the client.
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_object_of_an_unknown_class_loses_no_row() {
    let repository = || {
        let mut repository = repository();
        let elsewhere = Instance::new("Test_Elsewhere", "")
            .with("Name", Value::Text("x".into()))
            .with("Since", Value::DateTime("2026-12-20T08:45:29.5-05:00".into()))
            .with("Names", Value::Array(vec![Value::Null, Value::Text("y".into())]));
        repository.add(
            NAMESPACE,
            Instance::new("Test_Link", "")
                .with("Id", Value::Text("other".into()))
                .with("Snapshot", Value::Instance(elsewhere)),
        );
        repository
    };
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
    for port in [winrm.address().port(), closed_port()] {
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        let mut client = WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect");
        let rows = client.query("SELECT * FROM Test_Link").await.expect("query");
        assert_eq!(rows.len(), 4);
        let embedded = rows[3].object("Snapshot").expect("an embedded object");
        assert_eq!(embedded.class_name(), "Test_Elsewhere");
        assert_eq!(embedded.get("Name"), Some(&CimValue::String("x".into())));
        client.close().await.expect("close");
    }
}
