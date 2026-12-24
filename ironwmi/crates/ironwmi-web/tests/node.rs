//! The WebAssembly build in Node.js (its WebSocket is the browser's), through ironwmi-server's stand-ins for
//! Devolutions Gateway's `/jet/fwd/tcp` (WinRM) and `/jet/jmux` (DCOM). Start them, put the variables they
//! print in the environment, then run:
//!
//! ```sh
//! cargo run -p ironwmi-server --features dcom --example gateway_standin   # prints IRONWMI_WEB_TEST_...=...
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironwmi-web --target wasm32-unknown-unknown
//! ```
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwmi_web::{ConnectOptions, DcomConnectOptions, WinRmSession, WmiDcomPendingCall, WmiDcomSession};
use js_sys::{Array, JSON, Object, Reflect};
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

const USER: &str = "alice";
const PASSWORD: &str = "s3cret!";

/// Node.js 22 has `WebSocket` but not `CloseEvent`, which gloo-net's close handler expects.
fn close_event_shim() {
    let shim = js_sys::Function::new_no_args(
        "if (typeof globalThis.CloseEvent === 'undefined') { \
           globalThis.CloseEvent = class CloseEvent extends Event { \
             constructor(type, init = {}) { super(type, init); \
               this.code = init.code ?? 0; this.reason = init.reason ?? ''; this.wasClean = init.wasClean ?? false; } \
           }; \
         }",
    );
    shim.call0(&JsValue::UNDEFINED).unwrap();
}

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
    close_event_shim();
    let global = js_sys::global();
    let process = Reflect::get(&global, &JsValue::from_str("process")).ok()?;
    let env = Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    Reflect::get(&env, &JsValue::from_str(name)).ok()?.as_string()
}

/// The gateway URL and server name of a test, from the stand-in's variables: `None` (the test is skipped)
/// when neither is set, unless `IRONWMI_WEB_TEST_REQUIRE` is `1`; a panic when only one is.
fn targets(url: &str, server: &str) -> Option<(String, String)> {
    match (env(url), env(server)) {
        (Some(url), Some(server)) => Some((url, server)),
        (None, None) if env("IRONWMI_WEB_TEST_REQUIRE").as_deref() != Some("1") => None,
        (url_value, server_value) => {
            panic!("{url} is {url_value:?} and {server} is {server_value:?}: start the gateway stand-in and set both")
        }
    }
}

/// The context object of the context tests: `__ProviderArchitecture` 32, `__RequiredArchitecture` and an
/// array.
fn wow32_context() -> Object {
    let context = Object::new();
    Reflect::set(&context, &"__ProviderArchitecture".into(), &JsValue::from(32)).unwrap();
    Reflect::set(&context, &"__RequiredArchitecture".into(), &JsValue::TRUE).unwrap();
    let tags: Array = ["a", "b"].iter().map(|t| JsValue::from_str(t)).collect();
    Reflect::set(&context, &"Tags".into(), &tags).unwrap();
    context
}

fn get(object: &JsValue, key: &str) -> JsValue {
    Reflect::get(object, &JsValue::from_str(key)).unwrap()
}

fn text(object: &JsValue, key: &str) -> Option<String> {
    get(object, key).as_string()
}

fn object(pairs: &[(&str, &str)]) -> Object {
    let object = Object::new();
    for (key, value) in pairs {
        Reflect::set(&object, &JsValue::from_str(key), &JsValue::from_str(value)).unwrap();
    }
    object
}

/// The `Name` of each instance, sorted.
fn names(instances: &Array) -> Vec<String> {
    let mut names: Vec<String> = instances
        .iter()
        .map(|i| text(&get(&i, "properties"), "Name").unwrap())
        .collect();
    names.sort();
    names
}

/// The class definition both transports must give for `Win32_Process`.
fn check_process_class(class: &JsValue) {
    assert_eq!(text(class, "name").as_deref(), Some("Win32_Process"));
    assert_eq!(text(class, "superclass").as_deref(), Some("CIM_Process"));
    let properties = Array::from(&get(class, "properties"));
    let property_names: Vec<String> = properties.iter().map(|p| text(&p, "name").unwrap()).collect();
    // Sorted, inherited ones included.
    assert_eq!(
        property_names,
        ["CreationDate", "Handle", "Name", "Parent", "ProcessId", "Tags"]
    );
    let property = |name: &str| {
        properties
            .iter()
            .find(|p| text(p, "name").as_deref() == Some(name))
            .unwrap()
    };
    assert_eq!(get(&property("Handle"), "key").as_bool(), Some(true));
    assert_eq!(text(&property("CreationDate"), "type").as_deref(), Some("datetime"));
    assert_eq!(text(&property("Tags"), "type").as_deref(), Some("string[]"));
    assert_eq!(text(&property("Parent"), "type").as_deref(), Some("reference"));
    assert_eq!(text(&property("Parent"), "className").as_deref(), Some("Win32_Process"));
    let methods = Array::from(&get(class, "methods"));
    let method = |name: &str| {
        methods
            .iter()
            .find(|m| text(m, "name").as_deref() == Some(name))
            .unwrap()
    };
    let create = method("Create");
    assert_eq!(get(&create, "isStatic").as_bool(), Some(true));
    assert_eq!(text(&create, "returnType").as_deref(), Some("uint32"));
    let parameters = Array::from(&get(&create, "parameters"));
    assert_eq!(text(&parameters.get(0), "name").as_deref(), Some("CommandLine"));
    assert_eq!(get(&parameters.get(0), "in").as_bool(), Some(true));
    assert_eq!(get(&parameters.get(1), "out").as_bool(), Some(true));
    assert_eq!(get(&method("GetOwner"), "isStatic").as_bool(), Some(false));
}

/// The query of the creation events of processes, which the stand-in's `Win32_Process.Create` raises.
const PROCESS_CREATION: &str =
    "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";

/// The `Name` of the `TargetInstance` of each event.
fn target_names(events: &Array) -> Vec<String> {
    events
        .iter()
        .map(|event| {
            text(
                &get(&get(&get(&event, "properties"), "TargetInstance"), "properties"),
                "Name",
            )
            .unwrap()
        })
        .collect()
}

/// Waits up to 10 seconds, with `next(max, timeoutMs)`, for the event of the process `name`; the names of the
/// processes of the events received until then (the test server queues events per namespace, so earlier
/// `Create` calls of the same test may come first).
async fn wait_for_target<F, Fut>(name: &str, mut next: F) -> Vec<String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Array>,
{
    let mut received = Vec::new();
    for _ in 0..20 {
        received.extend(target_names(&next().await));
        if received.iter().any(|n| n == name) {
            break;
        }
    }
    received
}

/// WinRM: create, change, read and delete an instance.
async fn winrm_instances(session: &WinRmSession) {
    let reference = session
        .create(
            "Win32_Service".to_owned(),
            object(&[("Name", "NewSvc"), ("State", "Stopped")]),
        )
        .await
        .unwrap();
    assert_eq!(text(&get(&reference, "selectors"), "Name").as_deref(), Some("NewSvc"));
    let key = || object(&[("Name", "NewSvc")]);
    let updated = session
        .put_instance("Win32_Service".to_owned(), key(), object(&[("State", "Running")]))
        .await
        .unwrap();
    assert_eq!(text(&get(&updated, "properties"), "State").as_deref(), Some("Running"));
    let read = session.get("Win32_Service".to_owned(), key()).await.unwrap();
    assert_eq!(text(&get(&read, "properties"), "State").as_deref(), Some("Running"));
    session.delete("Win32_Service".to_owned(), key()).await.unwrap();
    assert!(session.get("Win32_Service".to_owned(), key()).await.is_err());
}

/// WinRM: the creation event of a process `Create` started, pulled over the session.
async fn winrm_events(session: &WinRmSession) {
    let events = session
        .subscribe(PROCESS_CREATION.to_owned(), Some(60_000))
        .await
        .unwrap();
    assert_eq!(events.expires_ms(), Some(60_000.0));
    // As WinRM, the test server cannot renew; the subscription goes on.
    assert!(events.renew(60_000).await.is_err());
    let output = session
        .invoke(
            "Win32_Process".to_owned(),
            Object::new(),
            "Create".to_owned(),
            object(&[("CommandLine", "winrm.exe")]),
        )
        .await
        .unwrap();
    assert_eq!(text(&get(&output, "properties"), "ProcessId").as_deref(), Some("4242"));
    let received = wait_for_target("winrm.exe", || async { events.next(10, 500).await.unwrap() }).await;
    assert_eq!(received, ["winrm.exe"]);
    events.close().await.unwrap();
}

/// DCOM: create, change, read and delete an instance; creating one that exists fails.
async fn dcom_instances(session: &WmiDcomSession) {
    let path = "Win32_Service.Name=\"NewSvc\"".to_owned();
    session
        .create_instance(
            "Win32_Service".to_owned(),
            object(&[("Name", "NewSvc"), ("State", "Stopped")]),
        )
        .await
        .unwrap();
    assert!(
        session
            .create_instance("Win32_Service".to_owned(), object(&[("Name", "NewSvc")]))
            .await
            .is_err(),
        "the instance exists"
    );
    session
        .update_instance(path.clone(), object(&[("State", "Running")]))
        .await
        .unwrap();
    let read = session.get_object(path.clone()).await.unwrap();
    assert_eq!(text(&get(&read, "properties"), "State").as_deref(), Some("Running"));
    session.delete_instance(path.clone()).await.unwrap();
    assert!(session.get_object(path).await.is_err());
}

/// The `Test_Context.Read` output of `session`: its context's architecture, required flag and tags.
async fn read_context(session: &WmiDcomSession) -> [String; 3] {
    let output = session
        .call_method("Test_Context".to_owned(), "Read".to_owned(), Object::new())
        .await
        .unwrap();
    let properties = get(&output, "properties");
    ["Architecture", "Required", "Tags"].map(|name| text(&properties, name).unwrap_or_default())
}

/// DCOM: `setContext` sends an `IWbemContext` with every call; a session without one sends none.
async fn dcom_context(session: &WmiDcomSession) {
    assert_eq!(read_context(session).await, ["", "", ""]);
    let (url, server) = (
        env("IRONWMI_WEB_TEST_JMUX").unwrap(),
        env("IRONWMI_WEB_TEST_DCOM").unwrap(),
    );
    let mut options = DcomConnectOptions::new(url, server, format!("TEST\\{USER}"), PASSWORD.to_owned());
    options.set_package("ntlm".to_owned());
    let bad = Object::new();
    Reflect::set(&bad, &"x".into(), &Object::new()).unwrap();
    assert!(options.set_context(bad).is_err(), "an object is not a context value");
    options.set_context(wow32_context()).unwrap();
    let wow32 = WmiDcomSession::connect(options).await.expect("connect with a context");
    assert_eq!(read_context(&wow32).await, ["32", "true", "a,b"]);
    wow32.close().await.unwrap();
}

/// Polls a semisynchronous call until it is done; its value.
async fn finish(call: WmiDcomPendingCall) -> JsValue {
    for _ in 0..50 {
        let answer = call.poll(200).await.unwrap();
        if get(&answer, "done").as_bool() == Some(true) {
            call.close().await.unwrap();
            return get(&answer, "value");
        }
    }
    panic!("the call did not finish");
}

/// DCOM: the semisynchronous stand-ins for asynchronous calls.
async fn dcom_semisync(session: &WmiDcomSession) {
    let call = session
        .start_create_instance(
            "Win32_Service".to_owned(),
            object(&[("Name", "Later"), ("State", "Stopped")]),
        )
        .await
        .unwrap();
    let path = finish(call).await.as_string().expect("the path of the new instance");
    assert!(path.contains("Later"), "{path}");
    let call = session
        .start_update_instance(path.clone(), object(&[("State", "Running")]))
        .await
        .unwrap();
    assert!(finish(call).await.as_string().is_some_and(|p| p.contains("Later")));
    let read = session.get_object(path.clone()).await.unwrap();
    assert_eq!(text(&get(&read, "properties"), "State").as_deref(), Some("Running"));
    session.delete_instance(path).await.unwrap();

    let system_path = || "Win32_Process.Handle=\"4\"".to_owned();
    let system = finish(session.start_get_object(system_path()).await.unwrap()).await;
    assert_eq!(text(&get(&system, "properties"), "Name").as_deref(), Some("System"));
    let call = session
        .start_method(system_path(), "GetOwner".to_owned(), Object::new())
        .await
        .unwrap();
    let owner = finish(call).await;
    assert_eq!(text(&get(&owner, "properties"), "User").as_deref(), Some("SYSTEM"));
    let doomed = || "Win32_Service.Name=\"Doomed\"".to_owned();
    session
        .create_instance("Win32_Service".to_owned(), object(&[("Name", "Doomed")]))
        .await
        .unwrap();
    let deleted = finish(session.start_delete_instance(doomed()).await.unwrap()).await;
    assert!(deleted.is_null());
    assert!(session.get_object(doomed()).await.is_err());
    let call = session
        .start_get_object("Win32_Process.Handle=\"999\"".to_owned())
        .await
        .unwrap();
    assert!(call.poll(5000).await.is_err(), "a missing object rejects the poll");
    call.close().await.unwrap();
}

/// DCOM: a refresher with an object and an enumeration.
async fn dcom_refresher(session: &WmiDcomSession) {
    let refresher = session.refresher().await.unwrap();
    let object_id = refresher
        .add_object("Win32_Process.Handle=\"4\"".to_owned())
        .await
        .unwrap();
    let enum_id = refresher.add_enum("Win32_Process".to_owned()).await.unwrap();
    assert!(refresher.is_remote(object_id).is_some());
    for _ in 0..2 {
        let refreshed = refresher.refresh().await.unwrap();
        assert_eq!(refreshed.length(), 2);
        for entry in refreshed.iter() {
            let instances = Array::from(&get(&entry, "instances"));
            let id = get(&entry, "id");
            if id == object_id {
                assert_eq!(names(&instances), ["System"]);
            } else {
                assert_eq!(id, JsValue::from(enum_id));
                assert_eq!(names(&instances), ["System", "cmd.exe"]);
            }
        }
    }
    refresher.remove(enum_id).await.unwrap();
    assert_eq!(refresher.refresh().await.unwrap().length(), 1);
    refresher.close().await.unwrap();
}

/// DCOM: the creation event of a process `Create` started.
async fn dcom_events(session: &WmiDcomSession) {
    let events = session.subscribe(PROCESS_CREATION.to_owned()).await.unwrap();
    session
        .call_method(
            "Win32_Process".to_owned(),
            "Create".to_owned(),
            object(&[("CommandLine", "dcom.exe")]),
        )
        .await
        .unwrap();
    let received = wait_for_target("dcom.exe", || async { events.next(10, 500).await.unwrap() }).await;
    // Not the process that this test created before.
    assert_eq!(received, ["dcom.exe"]);
    events.close().await.unwrap();
}

/// The `Test_Context.Read` output over WinRM: the context the server made of the session's options.
async fn read_winrm_context(session: &WinRmSession) -> [String; 3] {
    let output = session
        .invoke(
            "Test_Context".to_owned(),
            Object::new(),
            "Read".to_owned(),
            Object::new(),
        )
        .await
        .unwrap();
    let properties = get(&output, "properties");
    ["Architecture", "Required", "Tags"].map(|name| text(&properties, name).unwrap_or_default())
}

/// WinRM: `setContext` sends the context as `wmi:` and `wmiarray:` options; a session without one sends
/// none.
async fn winrm_context(session: &WinRmSession, url: &str, server: &str) {
    assert_eq!(read_winrm_context(session).await, ["", "", ""]);
    let mut options = ConnectOptions::new(url.to_owned(), server.to_owned(), USER.to_owned(), PASSWORD.to_owned());
    options.set_package("ntlm".to_owned());
    let bad = Object::new();
    Reflect::set(&bad, &"x".into(), &Array::new()).unwrap();
    assert!(
        options.set_context(bad).is_err(),
        "an empty array is not a context value"
    );
    options.set_context(wow32_context()).unwrap();
    let wow32 = WinRmSession::connect(options).await.expect("connect with a context");
    assert_eq!(read_winrm_context(&wow32).await, ["32", "true", "a,b"]);
    wow32.close().await.unwrap();
}

async fn winrm_class(url: &str, server: &str) -> Option<String> {
    let session = WinRmSession::connect(ConnectOptions::new(
        url.to_owned(),
        server.to_owned(),
        USER.to_owned(),
        PASSWORD.to_owned(),
    ))
    .await
    .ok()?;
    let class = session.get_class("Win32_Process".to_owned()).await.ok()?;
    session.close().await.ok()?;
    JSON::stringify(&class).ok()?.as_string()
}

/// WinRM through `/jet/fwd/tcp`: queries, a get, method calls, the class definition, associations, instances
/// created, changed and deleted, and events.
#[wasm_bindgen_test]
async fn winrm_through_jet_fwd_tcp() {
    let Some((url, server)) = targets("IRONWMI_WEB_TEST_FWD", "IRONWMI_WEB_TEST_WINRM") else {
        return;
    };
    let mut options = ConnectOptions::new(url.clone(), server.clone(), USER.to_owned(), PASSWORD.to_owned());
    options.set_package("ntlm".to_owned());
    let session = WinRmSession::connect(options).await.expect("connect");

    let processes = session.query("SELECT * FROM Win32_Process".to_owned()).await.unwrap();
    assert_eq!(names(&processes), ["System", "cmd.exe"]);
    let system = session
        .get("Win32_Process".to_owned(), object(&[("Handle", "4")]))
        .await
        .unwrap();
    assert_eq!(text(&get(&system, "properties"), "Name").as_deref(), Some("System"));
    let owner = session
        .invoke(
            "Win32_Process".to_owned(),
            object(&[("Handle", "4")]),
            "GetOwner".to_owned(),
            Object::new(),
        )
        .await
        .unwrap();
    assert_eq!(text(&get(&owner, "properties"), "User").as_deref(), Some("SYSTEM"));

    check_process_class(&session.get_class("Win32_Process".to_owned()).await.unwrap());
    assert!(session.get_class("No_Such_Class".to_owned()).await.is_err());

    let winmgmt = || object(&[("Name", "Winmgmt")]);
    let associated = session
        .associators("Win32_Service".to_owned(), winmgmt(), None)
        .await
        .unwrap();
    assert_eq!(names(&associated), ["Other", "RpcSs"]);
    let dependents = session
        .associators(
            "Win32_Service".to_owned(),
            winmgmt(),
            Some(object(&[("resultRole", "Dependent")])),
        )
        .await
        .unwrap();
    assert_eq!(names(&dependents), ["Other"]);
    let references = session
        .references("Win32_Service".to_owned(), winmgmt(), None)
        .await
        .unwrap();
    assert_eq!(references.length(), 2);
    assert!(
        session
            .associators("Win32_Service".to_owned(), winmgmt(), Some(object(&[("bogus", "x")])))
            .await
            .is_err()
    );
    // The session is still usable after a refused call.
    assert_eq!(
        session
            .query("SELECT * FROM Win32_Service".to_owned())
            .await
            .unwrap()
            .length(),
        3
    );
    let identity = session.identify().await.unwrap();
    assert!(!text(&identity, "productVendor").unwrap_or_default().is_empty());
    assert!(Array::from(&get(&identity, "protocolVersions")).length() > 0);
    winrm_instances(&session).await;
    winrm_events(&session).await;
    winrm_context(&session, &url, &server).await;
    session.close().await.unwrap();
}

/// The virtual machines of the server.
async fn dcom_hyperv() {
    let mut options = DcomConnectOptions::new(
        env("IRONWMI_WEB_TEST_JMUX").unwrap(),
        env("IRONWMI_WEB_TEST_DCOM").unwrap(),
        format!("TEST\\{USER}"),
        PASSWORD.to_owned(),
    );
    options.set_package("ntlm".to_owned());
    options.set_namespace("root\\virtualization\\v2".to_owned());
    let session = WmiDcomSession::connect(options).await.expect("connect");
    let hyperv = session.hyperv();

    let machines = hyperv.machines().await.unwrap();
    let machine = machines.get(0);
    let id = text(&machine, "id").unwrap();
    assert_eq!(text(&machine, "name").as_deref(), Some("web <1>"));
    assert!(get(&machine, "uptime").as_f64().is_some());

    let seen = Array::new();
    let push = js_sys::Function::new_with_args("status", "this.push(status)").bind0(&seen);
    hyperv
        .request(id.clone(), "start".to_owned(), Some(push))
        .await
        .unwrap();
    assert_eq!(get(&seen.get(0), "percentComplete").as_f64(), Some(100.0));
    assert!(hyperv.request(id.clone(), "explode".to_owned(), None).await.is_err());
    // It is off.
    assert!(hyperv.shut_down(id.clone(), false, None).await.is_err());

    let picture = hyperv.thumbnail(id.clone(), 2, 2).await.unwrap();
    if !picture.is_null() {
        let size = |name| get(&picture, name).as_f64().unwrap();
        let data = get(&picture, "data").unchecked_into::<js_sys::Uint8ClampedArray>();
        assert_eq!(f64::from(data.length()), size("width") * size("height") * 4.0);
    }
    let checkpoints = hyperv.checkpoints(id.clone()).await.unwrap();
    assert_eq!(get(&checkpoints.get(0), "depth").as_f64(), Some(0.0));
    let checkpoint = text(&checkpoints.get(0), "id").unwrap();
    hyperv
        .rename_checkpoint(id.clone(), checkpoint, "b & c".to_owned())
        .await
        .unwrap();
    assert!(
        hyperv
            .delete_checkpoint(id, "none".to_owned(), false, None)
            .await
            .is_err()
    );
    session.close().await.unwrap();
    assert!(hyperv.machines().await.is_err());
}

/// DCOM through `/jet/jmux`: queries, a get, method calls, the class definitions (which equal WinRM's),
/// instances created, changed and deleted, semisynchronous calls, a refresher and events.
#[wasm_bindgen_test]
async fn dcom_through_jet_jmux() {
    let Some((url, server)) = targets("IRONWMI_WEB_TEST_JMUX", "IRONWMI_WEB_TEST_DCOM") else {
        return;
    };
    let mut options = DcomConnectOptions::new(url, server, format!("TEST\\{USER}"), PASSWORD.to_owned());
    options.set_package("ntlm".to_owned());
    let session = WmiDcomSession::connect(options).await.expect("connect");

    let processes = session.query("SELECT * FROM Win32_Process".to_owned()).await.unwrap();
    assert_eq!(names(&processes), ["System", "cmd.exe"]);
    let system = session
        .get_object("Win32_Process.Handle=\"4\"".to_owned())
        .await
        .unwrap();
    assert_eq!(text(&get(&system, "properties"), "Name").as_deref(), Some("System"));
    let owner = session
        .call_method(
            "Win32_Process.Handle=\"100\"".to_owned(),
            "GetOwner".to_owned(),
            Object::new(),
        )
        .await
        .unwrap();
    assert_eq!(text(&get(&owner, "properties"), "User").as_deref(), Some("alice"));
    let created = session
        .call_method(
            "Win32_Process".to_owned(),
            "Create".to_owned(),
            object(&[("CommandLine", "notepad.exe")]),
        )
        .await
        .unwrap();
    assert_eq!(get(&get(&created, "properties"), "ProcessId").as_f64(), Some(4242.0));

    let class = session.get_class("Win32_Process".to_owned()).await.unwrap();
    check_process_class(&class);
    assert!(session.get_class("No_Such_Class".to_owned()).await.is_err());
    let classes: Vec<String> = session
        .classes(Some("CIM_Process".to_owned()), Some(true))
        .await
        .unwrap()
        .iter()
        .map(|c| c.as_string().unwrap())
        .collect();
    assert_eq!(classes, ["Win32_Process"]);
    let all = session.classes(None, None).await.unwrap();
    assert!(all.iter().any(|c| c.as_string().as_deref() == Some("Win32_Service")));

    // The same JavaScript object as over WinRM, when both stand-ins run.
    if let Some((fwd, winrm)) = targets("IRONWMI_WEB_TEST_FWD", "IRONWMI_WEB_TEST_WINRM") {
        let over_winrm = winrm_class(&fwd, &winrm).await.expect("the class over WinRM");
        assert_eq!(JSON::stringify(&class).unwrap().as_string().unwrap(), over_winrm);
    }
    dcom_instances(&session).await;
    assert!(session.delete_class("No_Such_Class".to_owned()).await.is_err());
    dcom_semisync(&session).await;
    dcom_refresher(&session).await;
    dcom_events(&session).await;
    dcom_context(&session).await;
    dcom_hyperv().await;
    assert!(session.ping().await.unwrap());
    session.close().await.unwrap();
}
