//! Live tests against a Windows server. They do nothing unless `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER`
//! (`DOMAIN\user`, an administrator) and `IRONWMI_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_tokio::connector::Login;
use ironwmi_tokio::wmio::{CimValue, ClassType};
use ironwmi_tokio::{AuthLevel, AuthPackage, Credentials, DcomClient, WmiClient};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn target() -> Option<(String, Credentials)> {
    let server = env("IRONWMI_TEST_SERVER")?;
    let credentials = Credentials::new(env("IRONWMI_TEST_USER")?, env("IRONWMI_TEST_PASSWORD")?);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    Some((server, credentials))
}

/// Calls that are signed and not encrypted, a service principal name, and a language.
#[tokio::test(flavor = "multi_thread")]
async fn session_options() {
    let Some((server, credentials)) = target() else { return };
    let kdc = env("IRONWMI_TEST_KDC");
    let packages = [Some(AuthPackage::Ntlm), kdc.is_some().then_some(AuthPackage::Kerberos)];
    for package in packages.into_iter().flatten() {
        let credentials = Credentials {
            package,
            kdc_url: kdc.clone(),
            ..credentials.clone()
        };
        let dcom = DcomClient::new(&server, credentials)
            .with_auth_level(AuthLevel::PKT_INTEGRITY)
            .with_spn(format!("host/{server}"));
        let login = Login {
            locale: Some("MS_409".to_owned()),
            ..Login::new("root\\cimv2")
        };
        let client = WmiClient::connect_with(dcom, login).await.expect("connect");
        let systems = client.query_instances("SELECT Name FROM Win32_ComputerSystem").await;
        assert_eq!(systems.expect("query").len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn operating_system_query() {
    let Some((server, credentials)) = target() else { return };
    let client = WmiClient::connect(&server, credentials, "root\\cimv2")
        .await
        .expect("connect");

    let instances = client
        .query_instances("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(instances.len(), 1);
    let os = &instances[0];
    assert_eq!(os.instance.class_name, "Win32_OperatingSystem");
    let caption = os.get("Caption").and_then(CimValue::as_str).expect("Caption");
    assert!(caption.contains("Windows"), "{caption}");
    assert!(matches!(os.get("Version"), Some(CimValue::String(_))));
    let time = |name| {
        let value = os.get(name).and_then(CimValue::as_date_time);
        let time = value.and_then(|v| v.timestamp()?.to_system_time());
        time.unwrap_or_else(|| panic!("{name} is a date"))
    };
    let (boot, now) = (time("LastBootUpTime"), time("LocalDateTime"));
    assert!(boot < now);
    let day = std::time::Duration::from_secs(86_400);
    let here = std::time::SystemTime::now();
    assert!(here - day < now && now < here + day);

    // Paging: more services than one page holds.
    let mut results = client
        .exec_query(
            &ironwmi_tokio::connector::Query::new("SELECT Name, State FROM Win32_Service"),
            7,
        )
        .await
        .expect("query services");
    let mut services = 0;
    let mut pages = 0;
    while let Some(page) = results.next_page().await.expect("page") {
        pages += 1;
        for service in page.instances() {
            assert!(service.get("Name").and_then(CimValue::as_str).is_some());
            services += 1;
        }
    }
    assert!(services > 7 && pages > 1, "{services} services in {pages} pages");

    let error = client
        .query("SELECT * FROM NoSuchClass_Ironwmi")
        .await
        .expect_err("invalid class");
    assert!(error.status().is_some(), "{error}");

    client.close().await.expect("close");
}

async fn connect() -> Option<WmiClient> {
    let (server, credentials) = target()?;
    Some(
        WmiClient::connect(&server, credentials, "root\\cimv2")
            .await
            .expect("connect"),
    )
}

fn not_found(error: &ironwmi_tokio::Error) -> bool {
    error.status() == Some(ironwmi_tokio::pdu::WbemStatus::WBEM_E_NOT_FOUND)
}

/// `Win32_Process.Create` of a harmless, long-running command, then `Terminate` on the new instance.
#[tokio::test(flavor = "multi_thread")]
async fn process_create_and_terminate() {
    let Some(client) = connect().await else { return };

    let class = client.get_class("Win32_Process").await.expect("Win32_Process class");
    let mut input = class
        .method("Create")
        .expect("Create")
        .input_parameters()
        .expect("Create input");
    input
        .set(
            "CommandLine",
            CimValue::String("cmd.exe /c ping -n 300 127.0.0.1 > nul".into()),
        )
        .expect("CommandLine");
    let output = client
        .exec_method("Win32_Process", "Create", Some(input))
        .await
        .expect("Create")
        .expect("Create output");
    assert_eq!(output.get("ReturnValue").and_then(CimValue::as_u64), Some(0));
    let pid = output.get("ProcessId").and_then(CimValue::as_u64).expect("ProcessId");
    assert_ne!(pid, 0);

    let path = format!("Win32_Process.Handle=\"{pid}\"");
    let process = client.get_instance(&path).await.expect("new process");
    assert_eq!(process.get("Name").and_then(CimValue::as_str), Some("cmd.exe"));
    assert_eq!(process.get("ProcessId").and_then(CimValue::as_u64), Some(pid));

    let mut reason = class
        .method("Terminate")
        .expect("Terminate")
        .input_parameters()
        .expect("Terminate input");
    reason.set("Reason", CimValue::Uint32(0)).expect("Reason");
    let output = client
        .exec_method(&path, "Terminate", Some(reason))
        .await
        .expect("Terminate")
        .expect("Terminate output");
    assert_eq!(output.get("ReturnValue").and_then(CimValue::as_u64), Some(0));

    let mut gone = false;
    for _ in 0..20 {
        match client.get_instance(&path).await {
            Err(error) if not_found(&error) => {
                gone = true;
                break;
            }
            Err(error) => panic!("{error}"),
            Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    }
    assert!(gone, "process {pid} still running");

    client.close().await.expect("close");
}

/// `PutInstance` of a system environment variable, `GetObject`, then `DeleteInstance`.
#[tokio::test(flavor = "multi_thread")]
async fn environment_put_and_delete() {
    let Some(client) = connect().await else { return };

    let name = format!("IRONWMI_TEST_{}", std::process::id());
    let path = format!("Win32_Environment.Name=\"{name}\",UserName=\"<SYSTEM>\"");
    let mut variable = client
        .get_class("Win32_Environment")
        .await
        .expect("Win32_Environment class")
        .spawn_instance();
    variable.set("Name", CimValue::String(name.clone())).expect("Name");
    variable
        .set("UserName", CimValue::String("<SYSTEM>".into()))
        .expect("UserName");
    variable
        .set("VariableValue", CimValue::String("ironwmi".into()))
        .expect("VariableValue");
    client
        .put_instance(&ironwmi_tokio::connector::PutInstance::new(variable))
        .await
        .expect("PutInstance");

    let stored = client.get_instance(&path).await.expect("stored variable");
    assert_eq!(stored.get("VariableValue").and_then(CimValue::as_str), Some("ironwmi"));

    client.delete_instance(&path).await.expect("DeleteInstance");
    let error = client.get_instance(&path).await.expect_err("deleted variable");
    assert!(not_found(&error), "{error}");

    client.close().await.expect("close");
}

/// `New-NetFirewallRule -LocalPort 51433,51434`, disabled: the provider takes the ports as an array in the context.
#[tokio::test]
async fn firewall_rule() {
    let context = ironwmi_tokio::new_context()
        .with("Protocol", "TCP".into())
        .with("LocalPort", vec!["51433", "51434"].into());
    let ports = ["51433", "51434"].map(|port| CimValue::String(port.into()));
    let class = "MSFT_NetFirewallRuleFilterByProtocolPort";
    creates_a_rule(context, class, "LocalPort", CimValue::Array(ports.to_vec())).await;
}

/// `New-NetFirewallRule -Program`, disabled.
#[tokio::test]
async fn firewall_rule_of_a_program() {
    const PROGRAM: &str = r"C:\ironwmi-test\none.exe";
    let context = ironwmi_tokio::new_context()
        .with("Protocol", "TCP".into())
        .with("Program", PROGRAM.into());
    let class = "MSFT_NetFirewallRuleFilterByApplication";
    creates_a_rule(context, class, "AppPath", CimValue::String(PROGRAM.into())).await;
}

/// A rule with `context`, whose filter of the association `class` has the value.
async fn creates_a_rule(context: ironwmi_tokio::WbemContext, class: &str, property: &str, expected: CimValue) {
    let Some((server, credentials)) = target() else { return };
    let association = class;
    let client = WmiClient::connect(&server, credentials, r"root\StandardCimv2").await;
    let mut client = client.expect("connect");
    let name = format!("ironwmi-test-{property}-{}", std::process::id());
    let class = client.get_class("MSFT_NetFirewallRule").await.expect("class");
    let mut rule = class.spawn_instance();
    for (property, value) in [
        ("InstanceID", CimValue::String(name.clone())),
        ("ElementName", CimValue::String(name.clone())),
        ("Enabled", CimValue::Uint16(2)),
        ("Direction", CimValue::Uint16(1)),
        ("Action", CimValue::Uint16(2)),
        ("Profiles", CimValue::Uint16(0)),
    ] {
        rule.set(property, value).expect(property);
    }
    let mut put = ironwmi_tokio::connector::PutInstance::new(rule);
    put.flags = ironwmi_tokio::pdu::flags::CREATE_ONLY;
    let created = client.with_context(Some(context)).put_instance(&put).await;
    created.expect("PutInstance");

    let path = format!(
        "MSFT_NetFirewallRule.CreationClassName=\"MSFT|FW|FirewallRule|{name}\",PolicyRuleName=\"\",\
         SystemCreationClassName=\"\",SystemName=\"\""
    );
    let stored = client.get_instance(&path).await;
    let filters = match &stored {
        Ok(rule) => client.associators(rule, Some(association), None).await,
        Err(_) => Ok(Vec::new()),
    };
    client.delete_instance(&path).await.expect("DeleteInstance");
    let stored = stored.expect("the rule");
    assert_eq!(stored.get("ElementName").and_then(CimValue::as_str), Some(&*name));
    let filters = filters.expect("the filter");
    assert_eq!(filters[0].get(property), Some(&expected));
}

#[tokio::test(flavor = "multi_thread")]
async fn instance_enumeration() {
    let Some(client) = connect().await else { return };
    let systems = client.instances("Win32_ComputerSystem").await.expect("instances");
    assert_eq!(systems.len(), 1);
    assert!(systems[0].get("Name").and_then(CimValue::as_str).is_some());
    client.close().await.expect("close");
}

/// From a service to those that it needs, and back.
#[tokio::test]
async fn associations() {
    let Some(client) = connect().await else { return };
    let service = client
        .get_instance("Win32_Service.Name=\"Winmgmt\"")
        .await
        .expect("service");
    let class = Some("Win32_DependentService");
    let related = client.associators(&service, class, Some("Win32_BaseService")).await;
    let related = related.expect("associators");
    let is_named = |o: &ironwmi_tokio::wmio::InstanceType, name: &str| {
        o.get("Name")
            .and_then(CimValue::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    };
    let rpc = related.iter().find(|o| is_named(o, "RpcSs")).expect("it needs RPC");
    let back = client.associators(rpc, class, None).await.expect("associators");
    assert!(back.iter().any(|o| is_named(o, "Winmgmt")));
    let links = client.references(&service, class).await.expect("references");
    assert!(links.len() >= related.len());
    // Two associations away: the computer of the service, then its operating system.
    let all = client.associators(&service, None, None).await.expect("associators");
    let computer = all.iter().find(|o| o.class_name() == "Win32_ComputerSystem");
    let class = Some("Win32_SystemOperatingSystem");
    let systems = client.associators(computer.expect("a computer"), class, None).await;
    assert_eq!(systems.expect("associators").len(), 1);
}

/// The network-optimized enumerator returns the same instances as `IEnumWbemClassObject`, across pages
/// that carry instances without their class.
#[tokio::test(flavor = "multi_thread")]
async fn smart_enumeration() {
    let Some(mut client) = connect().await else { return };
    async fn names(client: &WmiClient, smart: bool) -> Vec<String> {
        let query = ironwmi_tokio::connector::Query::new("SELECT Name, State FROM Win32_Service");
        let mut results = client.exec_query(&query, 5).await.expect("query");
        assert_eq!(results.is_smart(), smart);
        let mut names = Vec::new();
        while let Some(page) = results.next_page().await.expect("page") {
            for service in page.instances() {
                assert!(service.get("State").and_then(CimValue::as_str).is_some());
                names.push(service.get("Name").and_then(CimValue::as_str).expect("Name").to_owned());
            }
        }
        names
    }
    // The provider returns services in no fixed order.
    let mut smart = names(&client, true).await;
    client.set_smart_enum(false);
    let mut standard = names(&client, false).await;
    smart.sort();
    standard.sort();
    assert!(smart.len() > 5);
    assert_eq!(smart, standard);
    client.close().await.expect("close");
}

/// `Reset`, `Skip` and `Clone` on an enumeration that is not forward-only, through both enumerators; refused
/// on a forward-only one.
#[tokio::test(flavor = "multi_thread")]
async fn reset_skip_and_clone() {
    use ironwmi_tokio::connector::{Page, Query};
    use ironwmi_tokio::pdu::{WbemStatus, flags};

    let Some(mut client) = connect().await else { return };
    fn names(page: &Page) -> Vec<String> {
        page.instances()
            .filter_map(|s| s.get("Name").and_then(CimValue::as_str).map(str::to_owned))
            .collect()
    }
    let rewindable = Query {
        flags: flags::RETURN_IMMEDIATELY,
        ..Query::new("SELECT Name FROM Win32_Service")
    };
    for smart in [true, false] {
        client.set_smart_enum(smart);
        let mut results = client.exec_query(&rewindable, 5).await.expect("query");
        assert_eq!(results.is_smart(), smart);
        let first = names(&results.next_page().await.expect("page").expect("a page"));
        assert_eq!(first.len(), 5);
        assert_eq!(results.skip(3, -1).await.expect("skip"), WbemStatus::WBEM_S_NO_ERROR);
        let mut copy = results.try_clone().await.expect("clone");
        let next = names(&results.next_page().await.expect("page").expect("a page"));
        assert_eq!(names(&copy.next_page().await.expect("page").expect("a page")), next);
        copy.close().await.expect("close the copy");
        results.reset().await.expect("reset");
        assert_eq!(names(&results.next_page().await.expect("page").expect("a page")), first);
        results.close().await.expect("close");
    }
    let mut forward = client
        .exec_query(&Query::new("SELECT Name FROM Win32_Service"), 5)
        .await
        .expect("query");
    let error = forward.reset().await.expect_err("forward-only");
    assert!(error.status().is_some_and(|s| s.is_error()), "{error:?}");
    assert!(forward.try_clone().await.is_err());
    forward.close().await.expect("close");
    client.close().await.expect("close");
}

const HKEY_LOCAL_MACHINE: u32 = 0x8000_0002;

async fn registry(client: &WmiClient, method: &str, key: &str) -> ironwmi_tokio::wmio::InstanceType {
    let class = client.get_class("StdRegProv").await.expect("StdRegProv");
    let mut input = class.method(method).expect("method").input_parameters().expect("input");
    input
        .set("hDefKey", CimValue::Uint32(HKEY_LOCAL_MACHINE))
        .expect("hDefKey");
    input
        .set("sSubKeyName", CimValue::String(key.into()))
        .expect("sSubKeyName");
    client
        .exec_method("StdRegProv", method, Some(input))
        .await
        .expect("StdRegProv")
        .expect("output")
}

/// An `IWbemContext` asking for the 32-bit registry provider: a key it creates under `SOFTWARE` lands in
/// the 32-bit view (`SOFTWARE\WOW6432Node`) of a 64-bit server.
#[tokio::test(flavor = "multi_thread")]
async fn context_selects_provider_architecture() {
    use ironwmi_tokio::{ContextValue, WbemContext};

    let Some(mut client) = connect().await else { return };
    let name = format!("IronWmiTest{}", std::process::id());
    let wow32 = WbemContext::new(context_guid())
        .with("__ProviderArchitecture", ContextValue::I4(32))
        .with("__RequiredArchitecture", ContextValue::Bool(true));

    client.set_context(Some(wow32.clone()));
    let created = registry(&client, "CreateKey", &format!("SOFTWARE\\{name}")).await;
    assert_eq!(created.get("ReturnValue").and_then(CimValue::as_u64), Some(0));

    client.set_context(None);
    let listed = registry(&client, "EnumKey", "SOFTWARE\\WOW6432Node").await;
    let Some(CimValue::Array(names)) = listed.get("sNames") else {
        panic!("no sNames")
    };
    assert!(
        names.iter().any(|n| n.as_str() == Some(name.as_str())),
        "{name} not in WOW6432Node"
    );

    client.set_context(Some(wow32));
    let deleted = registry(&client, "DeleteKey", &format!("SOFTWARE\\{name}")).await;
    assert_eq!(deleted.get("ReturnValue").and_then(CimValue::as_u64), Some(0));
    client.close().await.expect("close");
}

fn context_guid() -> ironwmi_tokio::pdu::Uuid {
    ironwmi_tokio::pdu::Uuid::new(std::process::id(), 0x1BE, 0x11F1, *b"ironwmi!")
}

fn ready<T>(poll: ironwmi_tokio::connector::Poll<T>) -> T {
    match poll {
        ironwmi_tokio::connector::Poll::Ready(value) => value,
        ironwmi_tokio::connector::Poll::Pending => panic!("still pending after WBEM_INFINITE"),
    }
}

/// Semisynchronous calls: `PutInstance` (the new path through `GetResultString`), `GetObject` (through
/// `GetResultObject`), `DeleteInstance` (through `GetCallStatus`), and a failure through `GetResultObject`.
#[tokio::test(flavor = "multi_thread")]
async fn semisynchronous_calls() {
    use ironwmi_tokio::pdu::WBEM_INFINITE;

    let Some(client) = connect().await else { return };
    let name = format!("IRONWMI_SEMISYNC_{}", std::process::id());
    let path = format!("Win32_Environment.Name=\"{name}\",UserName=\"<SYSTEM>\"");
    let mut variable = client
        .get_class("Win32_Environment")
        .await
        .expect("class")
        .spawn_instance();
    variable.set("Name", CimValue::String(name.clone())).expect("Name");
    variable
        .set("UserName", CimValue::String("<SYSTEM>".into()))
        .expect("UserName");
    variable
        .set("VariableValue", CimValue::String("semisync".into()))
        .expect("VariableValue");

    let put = client
        .put_instance_semisync(&ironwmi_tokio::connector::PutInstance::new(variable))
        .await
        .expect("PutInstance");
    // MS-WMI 3.1.4.5.2: the path of the instance written, as the test server gives it.
    let written = ready(put.string(WBEM_INFINITE).await.expect("GetResultString"));
    assert_eq!(written, path);
    put.release().await.expect("release");

    let get = client.get_object_semisync(&path).await.expect("GetObject");
    let object = ready(get.object(WBEM_INFINITE).await.expect("GetResultObject")).expect("object");
    let stored = object.object.as_instance().expect("instance");
    assert_eq!(stored.get("VariableValue").and_then(CimValue::as_str), Some("semisync"));
    // No result string after GetObject.
    let error = get.string(WBEM_INFINITE).await.expect_err("no result string");
    assert_eq!(
        error.status(),
        Some(ironwmi_tokio::pdu::WbemStatus::WBEM_E_INVALID_OPERATION),
        "{error}"
    );
    get.release().await.expect("release");

    let delete = client.delete_instance_semisync(&path).await.expect("DeleteInstance");
    ready(delete.status(WBEM_INFINITE).await.expect("GetCallStatus"));
    delete.release().await.expect("release");

    let missing = client.get_object_semisync(&path).await.expect("GetObject");
    let error = missing.object(WBEM_INFINITE).await.expect_err("deleted");
    assert!(not_found(&error), "{error}");
    missing.release().await.expect("release");

    client.close().await.expect("close");
}

/// An association, whose keys are references, made by each transport: got, changed, followed and deleted by its path.
#[cfg(feature = "winrm")]
async fn links(dcom: &WmiClient, winrm: &mut ironwmi_tokio::WinRmClient) {
    use ironwmi_tokio::wmio::AssociationQuery;

    let string = |s: &str| CimValue::String(s.into());
    for name in ["w", r#"a "quoted" \ name"#] {
        dcom.create_row("IronWmi_Thing", &[("Name", string(name))])
            .await
            .expect("create a thing");
    }
    let query = r"SELECT Count FROM IronWmi_Thing WHERE Name LIKE 'a %'";
    let things = winrm.query_rows(query).await.expect("WinRM rows");
    assert_eq!(things, dcom.query_rows(query).await.expect("DCOM rows"));
    let part = things[0].path().expect("a path").to_owned();
    let whole = part.replace(r#"a \"quoted\" \\ name"#, "w");
    assert_ne!(part, whole);
    let reference = |path: &str| CimValue::Reference(path.to_owned());
    let properties = [("Whole", reference(&whole)), ("Part", reference(&part))];
    let mut results = Vec::new();
    for is_dcom in [false, true] {
        let path = if is_dcom {
            dcom.create_row("IronWmi_Link", &properties).await
        } else {
            winrm.create_row("IronWmi_Link", &properties).await
        };
        let path = path.expect("create a link");
        let spare = [("Spare", reference(&whole))];
        if is_dcom {
            dcom.update_row(&path, &spare).await.expect("update");
        } else {
            winrm.update_row(&path, &spare).await.expect("update");
        }
        let row = dcom.get_row(&path).await.expect("get over DCOM");
        assert_eq!(row.path(), Some(path.as_str()));
        assert_eq!(row.reference("Spare"), row.reference("Whole"));
        assert_eq!(row.reference("Part").as_deref(), Some(part.as_str()));
        assert_eq!(row, winrm.get_row(&path).await.expect("get over WinRM"));
        for query in [
            "SELECT * FROM IronWmi_Link".to_owned(),
            "SELECT Spare FROM IronWmi_Link".to_owned(),
            AssociationQuery::associators(whole.as_str())
                .association_class("IronWmi_Link")
                .result_role("Part")
                .to_wql()
                .expect("a query"),
        ] {
            let rows = dcom.query_rows(&query).await.expect("DCOM rows");
            assert_eq!(rows.len(), 1, "{query}");
            let expected = if query.starts_with("ASSOC") { &part } else { &path };
            assert_eq!(rows[0].path(), Some(expected.as_str()), "{query}");
            assert_eq!(rows, winrm.query_rows(&query).await.expect("WinRM rows"), "{query}");
        }
        if is_dcom {
            dcom.delete_row(&path).await.expect("delete");
        } else {
            winrm.delete_row(&path).await.expect("delete");
        }
        let error = winrm.get_row(&path).await.expect_err("it is gone");
        assert_eq!(error.cim_status(), ironwmi_tokio::CimStatus::NOT_FOUND, "{error}");
        results.push(row);
    }
    assert_eq!(results[0], results[1]);
}

/// An object in another, of a class that the namespace does not have.
#[cfg(feature = "winrm")]
async fn an_object_of_an_unknown_class(dcom: &WmiClient, winrm: &mut ironwmi_tokio::WinRmClient) {
    use ironwmi_tokio::connector::{PutClass, PutInstance};
    use ironwmi_tokio::wmio::{CimBaseType, ClassAndMethods, ClassPart, ClassType, ObjectBlock, Property, Qualifier};
    use ironwmi_tokio::wmio::{InstanceType, QualifierFlavor};

    let define = |name: &str, properties: &[(&str, CimBaseType, &str)]| {
        let to_all = QualifierFlavor::PROPAGATE_TO_INSTANCE | QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS;
        let properties = properties.iter().zip(0..).map(|((name, ty, kind), order)| {
            let mut property = Property::new(*name, (*ty).into(), order, 0);
            let kind = CimValue::String((*kind).into());
            let kind = Qualifier::new("CIMTYPE", to_all, CimBaseType::String.into(), kind);
            property.qualifiers.push(kind);
            if order == 0 {
                let key = Qualifier::flag("key", to_all | QualifierFlavor::NOT_OVERRIDABLE);
                property.qualifiers.push(key);
            }
            property
        });
        let mut class = ClassPart {
            name: Some(name.into()),
            properties: properties.collect(),
            ..ClassPart::default()
        };
        class.sort_properties();
        ClassType {
            parent: ClassAndMethods::default(),
            current: ClassAndMethods { class, methods: vec![] },
        }
    };
    let set = |instance: &mut InstanceType, name: &str, value| instance.set(name, value).expect(name);
    let string = |s: &str| CimValue::String(s.into());
    let name = ("Name", CimBaseType::String, "string");
    let since = CimValue::DateTime("20261220084529.500000-300".into());
    let count = ("Count", CimBaseType::Uint32, "uint32");
    let mut elsewhere = define(
        "IronWmi_Elsewhere",
        &[name, count, ("Since", CimBaseType::DateTime, "datetime")],
    )
    .spawn_instance();
    set(&mut elsewhere, "Name", string("x"));
    set(&mut elsewhere, "Count", CimValue::Uint32(3));
    set(&mut elsewhere, "Since", since.clone());
    let holder = define("IronWmi_Holder", &[name, ("Held", CimBaseType::Object, "object")]);
    dcom.put_class(&PutClass::new(holder)).await.expect("PutClass");
    let mut holder = dcom.get_class("IronWmi_Holder").await.expect("class").spawn_instance();
    for name in ["empty", "full"] {
        set(&mut holder, "Name", string(name));
        dcom.put_instance(&PutInstance::new(holder.clone()))
            .await
            .expect("PutInstance");
        let held = CimValue::Object(Box::new(ObjectBlock::instance(elsewhere.clone())));
        set(&mut holder, "Held", held);
    }
    let query = "SELECT * FROM IronWmi_Holder";
    for (rows, is_typed) in [
        (winrm.query_rows(query).await.expect("WinRM rows"), false),
        (dcom.query_rows(query).await.expect("DCOM rows"), true),
    ] {
        assert_eq!(rows.len(), 2);
        let full = |row: &&ironwmi_tokio::Row| row.get("Name") == Some(&string("full"));
        let held = rows
            .iter()
            .find(full)
            .and_then(|row| row.object("Held"))
            .expect("an object");
        assert_eq!(held.class_name(), "IronWmi_Elsewhere");
        assert_eq!(held.get("Name"), Some(&string("x")));
        let count = if is_typed { CimValue::Uint32(3) } else { string("3") };
        assert_eq!(held.get("Count"), Some(&count));
        assert_eq!(held.get("Since"), Some(&since));
    }
    dcom.delete_class("IronWmi_Holder").await.expect("DeleteClass");
}

/// `PutClass` of a static class in a throwaway namespace, an instance of it, then `DeleteClass` and the
/// deletion of the namespace.
#[tokio::test(flavor = "multi_thread")]
async fn class_put_and_delete() {
    use ironwmi_tokio::connector::{PutClass, PutInstance};
    use ironwmi_tokio::wmio::{
        CimBaseType, CimType, ClassAndMethods, ClassPart, ClassType, Property, Qualifier, QualifierFlavor,
    };

    let Some((server, credentials)) = target() else { return };
    #[cfg(feature = "winrm")]
    let winrm_credentials = credentials.clone().with_package(AuthPackage::Ntlm);
    let namespace = format!("IronWmiTest{}", std::process::id());
    let root = WmiClient::connect(&server, credentials.clone(), "root")
        .await
        .expect("connect root");
    let mut ns = root
        .get_class("__NAMESPACE")
        .await
        .expect("__NAMESPACE")
        .spawn_instance();
    ns.set("Name", CimValue::String(namespace.clone())).expect("Name");
    root.put_instance(&PutInstance::new(ns))
        .await
        .expect("create namespace");

    let client = WmiClient::connect(&server, credentials, &format!("root\\{namespace}"))
        .await
        .expect("connect test namespace");
    // As the MOF compiler makes them: WinRM finds no key without them.
    let to_all = QualifierFlavor::PROPAGATE_TO_INSTANCE | QualifierFlavor::PROPAGATE_TO_DERIVED_CLASS;
    let key = || Qualifier::flag("key", to_all | QualifierFlavor::NOT_OVERRIDABLE);
    let kind = |text: &str| {
        let value = CimValue::String(text.into());
        Qualifier::new("CIMTYPE", to_all, CimBaseType::String.into(), value)
    };
    let mut name = Property::new("Name", CimBaseType::String.into(), 0, 0);
    name.qualifiers.extend([kind("string"), key()]);
    let count = Property::new("Count", CimBaseType::Uint32.into(), 1, 0);
    let tags = Property::new("Tags", CimType::array_of(CimBaseType::String), 2, 0);
    let mut class = ClassPart {
        name: Some("IronWmi_Thing".into()),
        properties: vec![name, count, tags],
        ..ClassPart::default()
    };
    class.sort_properties();
    client
        .put_class(&PutClass::new(ClassType {
            parent: ClassAndMethods::default(),
            current: ClassAndMethods { class, methods: vec![] },
        }))
        .await
        .expect("PutClass");

    let stored = client.get_class("IronWmi_Thing").await.expect("stored class");
    assert!(stored.current.class.property("Name").is_some());
    assert_eq!(
        stored.current.class.property("Count").map(|p| p.cim_type),
        Some(CimBaseType::Uint32.into())
    );

    let mut thing = stored.spawn_instance();
    thing.set("Name", CimValue::String("a".into())).expect("Name");
    thing.set("Count", CimValue::Uint32(3)).expect("Count");
    let array = |middle| CimValue::Array(vec![CimValue::String("a".into()), middle, CimValue::String("b".into())]);
    thing.set("Tags", array(CimValue::Null)).expect("Tags");
    let error = client
        .put_instance(&PutInstance::new(thing.clone()))
        .await
        .expect_err("an element without value");
    assert_eq!(error.hresult(), 0x8000_4005, "{error}");
    // Strings of the dictionary, which is not for values.
    thing.set("Name", CimValue::String("key".into())).expect("Name");
    let tags = array(CimValue::String(String::new()));
    thing.set("Tags", tags.clone()).expect("Tags");
    client
        .put_instance(&PutInstance::new(thing))
        .await
        .expect("PutInstance");
    let read = client
        .get_instance("IronWmi_Thing.Name=\"key\"")
        .await
        .expect("instance");
    assert_eq!(read.get("Count").and_then(CimValue::as_u64), Some(3));
    assert_eq!(read.get("Tags"), Some(&tags));
    #[cfg(feature = "winrm")]
    {
        let connector = ironwmi_tokio::WinRmConnector::http(&server, winrm_credentials);
        let mut winrm = connector
            .connect(&format!("root\\{namespace}"))
            .await
            .expect("connect WinRM");
        let query = "SELECT * FROM IronWmi_Thing";
        let rows = winrm.query_rows(query).await.expect("WinRM rows");
        assert_eq!(rows, client.query_rows(query).await.expect("DCOM rows"));
        let reference = |name: &str, order, is_key: bool| {
            let mut property = Property::new(name, CimBaseType::Reference.into(), order, 0);
            property.qualifiers.push(kind("ref:IronWmi_Thing"));
            if is_key {
                property.qualifiers.push(key());
            }
            property
        };
        let mut class = ClassPart {
            name: Some("IronWmi_Link".into()),
            qualifiers: vec![Qualifier::flag("Association", QualifierFlavor::empty())],
            properties: vec![
                reference("Whole", 0, true),
                reference("Part", 1, true),
                reference("Spare", 2, false),
            ],
            ..ClassPart::default()
        };
        class.sort_properties();
        client
            .put_class(&PutClass::new(ClassType {
                parent: ClassAndMethods::default(),
                current: ClassAndMethods { class, methods: vec![] },
            }))
            .await
            .expect("PutClass");
        links(&client, &mut winrm).await;
        client.delete_class("IronWmi_Link").await.expect("DeleteClass");
        an_object_of_an_unknown_class(&client, &mut winrm).await;
    }

    client.delete_class("IronWmi_Thing").await.expect("DeleteClass");
    let error = client.get_class("IronWmi_Thing").await.expect_err("deleted class");
    assert!(error.status().is_some(), "{error}");
    client.close().await.expect("close");

    root.delete_instance(&format!("__NAMESPACE.Name=\"{namespace}\""))
        .await
        .expect("delete namespace");
    root.close().await.expect("close root");
}

/// `OpenNamespace` from `root` to `cimv2`, then `CreateClassEnum` there; then the semisynchronous
/// `OpenNamespace` (`GetResultServices`), and its error for a missing namespace.
#[tokio::test(flavor = "multi_thread")]
async fn open_namespace_and_class_enum() {
    let Some((server, credentials)) = target() else { return };
    let root = WmiClient::connect(&server, credentials, "root")
        .await
        .expect("connect root");
    let cimv2 = root.open_namespace("cimv2").await.expect("OpenNamespace");
    assert_eq!(cimv2.namespace(), "root\\cimv2");
    assert_eq!(
        cimv2
            .query_instances("SELECT * FROM Win32_OperatingSystem")
            .await
            .expect("query")
            .len(),
        1
    );
    let classes = cimv2.classes("CIM_LogicalDisk").await.expect("CreateClassEnum");
    assert!(
        classes.iter().any(|c| c.name() == Some("Win32_LogicalDisk")),
        "{:?}",
        classes.iter().map(ClassType::name).collect::<Vec<_>>()
    );
    cimv2.close().await.expect("close");

    let pending = root
        .open_namespace_semisync("cimv2")
        .await
        .expect("semisynchronous OpenNamespace");
    let ironwmi_tokio::connector::Poll::Ready(cimv2) = pending.client(-1).await.expect("GetResultServices") else {
        panic!("not ready with an infinite timeout");
    };
    pending.release().await.expect("release");
    assert_eq!(
        cimv2.instances("Win32_OperatingSystem").await.expect("instances").len(),
        1
    );
    cimv2.close().await.expect("close");
    let pending = root
        .open_namespace_semisync("ironwmiNowhere")
        .await
        .expect("call result");
    let error = pending.client(-1).await.expect_err("missing namespace");
    assert_eq!(
        error.status(),
        Some(ironwmi_tokio::pdu::WbemStatus::WBEM_E_INVALID_NAMESPACE),
        "{error}"
    );
    pending.release().await.expect("release");
    root.close().await.expect("close root");
}

/// `ExecNotificationQuery`: the creation event of a process started through `Win32_Process.Create`, with
/// the new process as an embedded `TargetInstance`.
#[tokio::test(flavor = "multi_thread")]
async fn process_creation_event() {
    let Some(client) = connect().await else { return };
    let mut events = client
        .exec_notification_query(&ironwmi_tokio::connector::NotificationQuery::new(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 \
             WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'",
        ))
        .await
        .expect("ExecNotificationQuery");

    let class = client.get_class("Win32_Process").await.expect("class");
    let mut input = class
        .method("Create")
        .and_then(|m| m.input_parameters())
        .expect("input");
    input
        .set(
            "CommandLine",
            CimValue::String("cmd.exe /c ping -n 60 127.0.0.1 > nul".into()),
        )
        .expect("CommandLine");
    let output = client
        .exec_method("Win32_Process", "Create", Some(input))
        .await
        .expect("Create")
        .expect("output");
    let pid = output.get("ProcessId").and_then(CimValue::as_u64).expect("ProcessId");

    let mut seen = false;
    for _ in 0..20 {
        for event in events.next_events(10, 1000).await.expect("events") {
            let event = event.object.as_instance().expect("event instance").clone();
            assert_eq!(event.class_name(), "__InstanceCreationEvent");
            let Some(CimValue::Object(target)) = event.get("TargetInstance") else {
                panic!("no TargetInstance")
            };
            let target = target.as_instance().expect("target instance");
            if target.get("ProcessId").and_then(CimValue::as_u64) == Some(pid) {
                seen = true;
            }
        }
        if seen {
            break;
        }
    }
    events.close().await.expect("close subscription");
    let _ = client
        .exec_method(&format!("Win32_Process.Handle=\"{pid}\""), "Terminate", None)
        .await;
    assert!(seen, "no creation event for process {pid}");
    client.close().await.expect("close");
}

/// The relative path of a queried instance leads back to it, and calls on one client run concurrently.
#[tokio::test(flavor = "multi_thread")]
async fn relative_paths_and_concurrent_calls() {
    let Some(client) = connect().await else { return };
    let services = client
        .query_instances("SELECT * FROM Win32_Service WHERE Name = 'Winmgmt'")
        .await
        .expect("query");
    let path = services[0].relative_path().expect("relative path");
    assert_eq!(path, "Win32_Service.Name=\"Winmgmt\"");
    let service = client.get_instance(&path).await.expect("GetObject by relative path");
    assert_eq!(service.relative_path().as_deref(), Some(path.as_str()));

    let os = client
        .query_instances("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("os");
    assert_eq!(os[0].relative_path().as_deref(), Some("Win32_OperatingSystem=@"));

    let (a, b, c) = tokio::join!(
        client.get_instance("Win32_OperatingSystem=@"),
        client.query_instances("SELECT Name FROM Win32_Service"),
        client.get_class("Win32_Process"),
    );
    assert!(a.expect("GetObject").get("Caption").is_some());
    assert!(b.expect("query").len() > 10);
    assert!(c.expect("class").method("Create").is_some());
    client.close().await.expect("close");
}

/// `call_method`: input parameters by name, a static method then an instance method of the same class.
#[tokio::test(flavor = "multi_thread")]
async fn call_method_by_name() {
    let Some(client) = connect().await else { return };
    let output = client
        .call_method(
            "Win32_Process",
            "Create",
            [(
                "CommandLine",
                CimValue::String("cmd.exe /c ping -n 60 127.0.0.1 > nul".into()),
            )],
        )
        .await
        .expect("Create")
        .expect("output");
    assert_eq!(output.get("ReturnValue").and_then(CimValue::as_u64), Some(0));
    let pid = output.get("ProcessId").and_then(CimValue::as_u64).expect("ProcessId");

    let output = client
        .call_method(
            &format!("Win32_Process.Handle=\"{pid}\""),
            "Terminate",
            [("Reason", CimValue::Sint32(0))],
        )
        .await
        .expect("Terminate")
        .expect("output");
    assert_eq!(output.get("ReturnValue").and_then(CimValue::as_u64), Some(0));

    assert!(client.call_method("Win32_Process", "NoSuchMethod", []).await.is_err());
    client.close().await.expect("close");
}

/// Kerberos through a KDC proxy ([MS-KKDCP]) when `IRONWMI_TEST_KDC` (`tcp://kdc:88`) is set: an in-test proxy
/// relays to it. `IRONWMI_TEST_SERVER` must then be the server's FQDN.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_through_a_kdc_proxy() {
    let (Some((server, credentials)), Some(kdc)) = (target(), env("IRONWMI_TEST_KDC")) else {
        return;
    };
    let proxy = ironwmi_server::KdcProxyServer::start(kdc.trim_start_matches("tcp://"))
        .await
        .expect("KDC proxy");
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let before = proxy.requests();
        let credentials = credentials.clone().with_package(package).with_kdc_url(proxy.url(false));
        let client = WmiClient::connect(&server, credentials, "root\\cimv2")
            .await
            .unwrap_or_else(|e| panic!("connect with {package:?} through the KDC proxy: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert_eq!(os.len(), 1);
        assert!(
            proxy.requests() >= before + 2,
            "{package:?}: {} relayed",
            proxy.requests() - before
        );
    }
}

/// A refresher on Windows: a high-performance enumeration and object (`Win32_PerfRawData_*`, refreshed by
/// the server) and a plain class (read by the client); the counters move between refreshes.
#[tokio::test(flavor = "multi_thread")]
async fn refresher() {
    let Some(client) = connect().await else { return };
    let mut refresher = client.refresher().await.expect("IWbemRefreshingServices");
    let processors = refresher
        .add_enum("Win32_PerfRawData_PerfOS_Processor")
        .await
        .expect("processors");
    let memory = refresher
        .add_object("Win32_PerfRawData_PerfOS_Memory=@")
        .await
        .expect("memory");
    let os = refresher.add_enum("Win32_OperatingSystem").await.expect("os");
    assert_eq!(refresher.is_remote(processors), Some(true));
    assert_eq!(refresher.is_remote(memory), Some(true));
    assert_eq!(refresher.is_remote(os), Some(false));

    let total = |refreshed: &[ironwmi_tokio::connector::Refreshed]| -> u64 {
        let entry = refreshed.iter().find(|r| r.id == processors).expect("processors");
        let total = entry
            .instances
            .iter()
            .find(|i| i.get("Name").and_then(CimValue::as_str) == Some("_Total"))
            .expect("_Total");
        match total.get("PercentProcessorTime") {
            Some(CimValue::Uint64(value)) => *value,
            other => panic!("PercentProcessorTime: {other:?}"),
        }
    };
    let first = refresher.refresh().await.expect("refresh");
    assert_eq!(first.len(), 3);
    let memory_entry = first.iter().find(|r| r.id == memory).expect("memory");
    assert_eq!(memory_entry.instances.len(), 1);
    assert!(matches!(
        memory_entry.instances[0].get("AvailableBytes"),
        Some(CimValue::Uint64(bytes)) if *bytes > 0
    ));
    let os_entry = first.iter().find(|r| r.id == os).expect("os");
    assert!(
        os_entry.instances[0]
            .get("Caption")
            .and_then(CimValue::as_str)
            .is_some()
    );
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = refresher.refresh().await.expect("refresh");
    assert!(total(&second) > total(&first), "the processor time moves");

    refresher.remove(processors).await.expect("stop");
    let third = refresher.refresh().await.expect("refresh");
    assert!(third.iter().all(|r| r.id != processors));
    refresher.close().await.expect("close");
}

/// Asynchronous calls: the server calls back the sink the client hosts. The server must reach the client (its
/// address toward the server, or `IRONWMI_TEST_CALLBACK_ADDRESS`) on port 135: Windows resolves the sinks there and
/// refuses an address with another port (`IRONWMI_TEST_CALLBACK_PORT`). So the client is not Windows, whose own object
/// resolver listens there, but such as a Linux machine in the server's network. The server must accept to call back without
/// authentication ([MS-WMI] 3.1.1.1.3: `AllowAnonymousCallback` 1 and `UnsecAppAccessControlDefault` 0 in
/// `HKLM\SOFTWARE\Microsoft\WBEM\CIMOM`). Skipped unless `IRONWMI_TEST_ASYNC` is set.
///
/// [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
#[cfg(feature = "async-calls")]
#[tokio::test(flavor = "multi_thread")]
async fn asynchronous_calls() {
    if env("IRONWMI_TEST_ASYNC").is_none() {
        return;
    }
    let Some(mut client) = connect().await else { return };
    if let Some(address) = env("IRONWMI_TEST_CALLBACK_ADDRESS") {
        client.set_callback_address(address.parse().expect("an IP address"));
    }
    client.set_callback_port(env("IRONWMI_TEST_CALLBACK_PORT").map_or(135, |port| port.parse().expect("a port")));
    let (objects, status) = client
        .exec_query_async("SELECT Name FROM Win32_Service")
        .await
        .expect("ExecQueryAsync")
        .finish()
        .await
        .expect("results");
    assert!(objects.len() > 10, "{} services", objects.len());
    assert_eq!(status.status, ironwmi_tokio::pdu::WbemStatus::WBEM_S_NO_ERROR);

    let error = client
        .call_async(
            ironwmi_tokio::pdu::AsyncCall::GetObject {
                path: "Win32_Service.Name=\"NoSuchService\"",
            },
            0,
        )
        .await
        .expect("GetObjectAsync starts")
        .finish()
        .await
        .expect_err("no such service");
    assert!(not_found(&error), "{error}");
    client.close().await.expect("close");
}

/// `SetClientInfo` at the login, then `IWbemBackupRestore::Backup` to `IRONWMI_TEST_BACKUP_FILE` (a path on
/// the server, which the test leaves there) and `IWbemBackupRestoreEx::Pause` / `Resume`. `Restore` is not
/// tried: it would replace the server's repository. Skipped unless `IRONWMI_TEST_BACKUP_FILE` is set.
#[tokio::test(flavor = "multi_thread")]
async fn client_info_and_backup() {
    let Some(file) = env("IRONWMI_TEST_BACKUP_FILE") else {
        return;
    };
    let Some((server, credentials)) = target() else { return };
    let login = Login::new("root\\cimv2").with_client_info("IRONWMI", 4242);
    let client = WmiClient::connect_with(DcomClient::new(&server, credentials.clone()), login)
        .await
        .expect("login with SetClientInfo");
    let admin = ironwmi_tokio::WmiBackupRestore::connect(&server, credentials)
        .await
        .expect("WbemBackupRestore");
    admin.backup(&file).await.expect("backup");
    if admin.is_extended() {
        admin.pause().await.expect("pause");
        let twice = admin.pause().await.expect_err("already paused");
        assert_eq!(
            twice.status(),
            Some(ironwmi_tokio::pdu::WbemStatus::WBEM_E_INVALID_OPERATION)
        );
        admin.resume().await.expect("resume");
    }
    admin.close().await.expect("close");
    client.close().await.expect("close");
}

/// `QueryObjectSink`: a temporary event class (derived from `__ExtrinsicEvent`) is created in `root\cimv2`,
/// an instance indicated to the server's sink reaches an event subscription, and the class is deleted.
/// Skipped unless `IRONWMI_TEST_OBJECT_SINK` is set.
///
/// On Windows 11 (build 26100) `QueryObjectSink` succeeds but `Indicate` ends the WMI service with an
/// unhandled C++ exception (0xe06d7363), taking down the services in its svchost; the class, never committed,
/// is gone after the restart. Run it only against a machine whose services may be restarted.
#[tokio::test(flavor = "multi_thread")]
async fn query_object_sink() {
    use ironwmi_tokio::connector::{NotificationQuery, PutClass};
    use ironwmi_tokio::wmio::{CimBaseType, ClassAndMethods, ClassType, EncodingUnit, ObjectBlock, Property};

    if env("IRONWMI_TEST_OBJECT_SINK").is_none() {
        return;
    }
    let Some(client) = connect().await else { return };
    let name = format!("IronWmi_TestEvent{}", std::process::id());
    let base = client.get_class("__ExtrinsicEvent").await.expect("__ExtrinsicEvent");
    let mut class = base.current.class.clone();
    class.derivation.insert(0, "__ExtrinsicEvent".into());
    class.name = Some(name.clone());
    class.qualifiers.clear();
    class.encoded = None;
    for property in &mut class.properties {
        property.inherited = true;
    }
    let order = u16::try_from(class.properties.len()).unwrap();
    let origin = u32::try_from(class.derivation.len()).unwrap();
    class
        .properties
        .push(Property::new("Message", CimBaseType::String.into(), order, origin));
    class.sort_properties();
    client
        .put_class(&PutClass::new(ClassType {
            parent: base.current.clone(),
            current: ClassAndMethods { class, methods: vec![] },
        }))
        .await
        .expect("PutClass");

    let checked = async {
        let mut subscription = client
            .exec_notification_query(&NotificationQuery::new(format!("SELECT * FROM {name}")))
            .await?;
        let sink = client.query_object_sink().await?;
        let mut event = client.get_class(&name).await?.spawn_instance();
        event
            .set("Message", CimValue::String("from ironwmi".into()))
            .expect("Message");
        sink.indicate(vec![EncodingUnit::new(ObjectBlock::instance(event))])
            .await?;
        sink.release().await?;
        let mut received = Vec::new();
        for _ in 0..10 {
            received = subscription.next_events(1, 1000).await?;
            if !received.is_empty() {
                break;
            }
        }
        subscription.close().await?;
        Ok::<_, ironwmi_tokio::Error>(received)
    }
    .await;
    if client.delete_class(&name).await.is_err() {
        // The connection may be gone: delete the class on a new one.
        let again = connect().await.expect("reconnect");
        again.delete_class(&name).await.expect("DeleteClass");
        again.close().await.expect("close");
    }
    drop(client.close().await);

    let received = checked.expect("events through QueryObjectSink");
    assert_eq!(received.len(), 1, "one event");
    let event = received[0].object.as_instance().expect("an instance");
    assert!(event.class_name().eq_ignore_ascii_case(&name));
    assert_eq!(event.get("Message").and_then(CimValue::as_str), Some("from ironwmi"));
}
