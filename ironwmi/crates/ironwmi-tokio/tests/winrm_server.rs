//! WinRmClient against ironwmi-server on a local port: NTLM, message encryption, WS-Transfer,
//! WS-Enumeration, methods and events, with no Windows machine.

use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{AuthPackage, Credentials, Error, WinRmClient};

const NAMESPACE: &str = "root\\cimv2";

fn process(name: &str, handle: &str) -> Instance {
    Instance::new("Win32_Process", "")
        .with("Name", Value::Text(name.into()))
        .with("Handle", Value::Text(handle.into()))
        .with("ProcessId", Value::Text(handle.into()))
}

async fn server() -> WinRmServer {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "")
            .with("Caption", Value::Text("ironwmi test OS".into()))
            .with(
                "LastBootUpTime",
                Value::DateTime("2026-12-20T08:45:29.557429-05:00".into()),
            ),
    );
    for i in 0..250 {
        repository.add(NAMESPACE, process(&format!("p{i}.exe"), &(1000 + i).to_string()));
    }
    repository.set_keys(NAMESPACE, "Win32_Environment", &["Name", "UserName"]);
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "GetOwner",
        Box::new(|target, _| {
            let target = target.expect("an instance method");
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                (
                    "User".into(),
                    Value::Text(format!("owner-of-{}", target.text("Name").unwrap_or("?"))),
                ),
            ])
        }),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(|target, input| {
            assert!(target.is_none(), "a static method");
            let Some(Value::Instance(startup)) = input.get("ProcessStartupInformation") else {
                return Ok(vec![("ReturnValue".into(), Value::Text("21".into()))]);
            };
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                (
                    "ProcessId".into(),
                    Value::Text(startup.text("PriorityClass").unwrap_or("?").into()),
                ),
            ])
        }),
    );
    WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("start the server")
}

async fn connect(server: &WinRmServer) -> WinRmClient {
    WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("alice".to_owned(), "s3cret!".to_owned()),
        NAMESPACE,
    )
    .await
    .expect("connect")
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_is_refused() {
    let server = server().await;
    let result = WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("alice".to_owned(), "wrong".to_owned()),
        NAMESPACE,
    )
    .await;
    assert!(matches!(result, Err(Error::Http(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_and_get() {
    let server = server().await;
    let mut client = connect(&server).await;
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    assert_eq!(os[0].text("Caption"), Some("ironwmi test OS"));
    assert_eq!(os[0].text("LastBootUpTime"), Some("2026-12-20T08:45:29.557429-05:00"));

    // Several pages (100 per response by default).
    let all = client
        .query("SELECT * FROM Win32_Process")
        .await
        .expect("query processes");
    assert_eq!(all.len(), 250);
    client.set_batch_size(7);
    let names = client
        .query("SELECT Name FROM Win32_Process WHERE Handle = '1042'")
        .await
        .expect("projection");
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].class_name, None);
    assert_eq!(names[0].text("Name"), Some("p42.exe"));

    let one = client.get("Win32_Process", &[("Handle", "1100")]).await.expect("Get");
    assert_eq!(one.text("Name"), Some("p100.exe"));
    let missing = client.get("Win32_Process", &[("Handle", "1")]).await;
    let Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))) = missing else {
        panic!("{missing:?}")
    };
    assert_eq!(fault.wsman_code, Some(0x8004_1002));
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn methods() {
    let server = server().await;
    let mut client = connect(&server).await;
    let owner = client
        .invoke("Win32_Process", &[("Handle", "1007")], "GetOwner", &[])
        .await
        .expect("GetOwner");
    assert_eq!(owner.text("User"), Some("owner-of-p7.exe"));
    let startup = Instance::new(
        "Win32_ProcessStartup",
        ironwmi_tokio::wsman::wmi_resource_uri(NAMESPACE, "Win32_ProcessStartup"),
    )
    .with("PriorityClass", Value::Text("16384".into()));
    let created = client
        .invoke(
            "Win32_Process",
            &[],
            "Create",
            &[
                ("CommandLine", Value::Text("cmd.exe".into())),
                ("ProcessStartupInformation", Value::Instance(startup)),
            ],
        )
        .await
        .expect("Create");
    assert_eq!(
        created.text("ProcessId"),
        Some("16384"),
        "the embedded instance reached the handler"
    );
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn create_put_delete() {
    let server = server().await;
    let mut client = connect(&server).await;
    let reference = client
        .create(
            "Win32_Environment",
            &[
                ("Name", Value::Text("IRONWMI_TEST".into())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text("1".into())),
            ],
        )
        .await
        .expect("Create");
    let selectors: Vec<(&str, &str)> = reference
        .selectors
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    assert_eq!(selectors.len(), 2, "the declared keys");
    let updated = client
        .put(
            "Win32_Environment",
            &selectors,
            &[("VariableValue", Value::Text("2".into()))],
        )
        .await
        .expect("Put");
    assert_eq!(updated.text("VariableValue"), Some("2"));
    assert_eq!(
        client
            .get("Win32_Environment", &selectors)
            .await
            .expect("Get")
            .text("VariableValue"),
        Some("2")
    );
    client.delete("Win32_Environment", &selectors).await.expect("Delete");
    assert!(client.get("Win32_Environment", &selectors).await.is_err());
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn events() {
    let server = server().await;
    let mut client = connect(&server).await;
    let mut subscription = client
        .subscribe(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 \
             WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'",
        )
        .await
        .expect("Subscribe");
    assert!(
        client
            .next_events(&mut subscription, 10, 100)
            .await
            .expect("empty pull")
            .is_empty()
    );
    {
        let repository = server.repository();
        let mut repository = repository.lock().expect("repository");
        for name in ["notepad.exe", "cmd.exe"] {
            repository.raise_event(
                NAMESPACE,
                Instance::new("__InstanceCreationEvent", "")
                    .with("TargetInstance", Value::Instance(process(name, "77"))),
            );
        }
    }
    let events = client.next_events(&mut subscription, 10, 100).await.expect("pull");
    assert_eq!(events.len(), 1, "only the cmd.exe event matches");
    let Some(Value::Instance(target)) = events[0].get("TargetInstance") else {
        panic!("{:?}", events[0])
    };
    assert_eq!(target.text("Name"), Some("cmd.exe"));
    let mut stale = subscription.clone();
    client.unsubscribe(subscription).await.expect("Unsubscribe");
    assert!(client.next_events(&mut stale, 1, 100).await.is_err());
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn spnego_and_domain_user() {
    let server = server().await;
    for (user, package) in [("alice", AuthPackage::Negotiate), ("TEST\\alice", AuthPackage::Ntlm)] {
        let credentials = Credentials::new(user.to_owned(), "s3cret!".to_owned()).with_package(package);
        let mut client = WinRmClient::connect(&server.address().to_string(), credentials, NAMESPACE)
            .await
            .unwrap_or_else(|e| panic!("connect as {user} with {package:?}: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert_eq!(os[0].text("Caption"), Some("ironwmi test OS"));
        client.close().await.expect("close");
    }
    let other_domain = Credentials::new("OTHER\\alice".to_owned(), "s3cret!".to_owned());
    assert!(
        WinRmClient::connect_ntlm(&server.address().to_string(), other_domain, NAMESPACE)
            .await
            .is_err()
    );
}
