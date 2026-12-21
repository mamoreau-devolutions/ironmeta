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

use ironwmi_web::{ConnectOptions, DcomConnectOptions, WinRmSession, WmiDcomSession};
use js_sys::{Array, JSON, Object, Reflect};
use wasm_bindgen::JsValue;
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

/// WinRM through `/jet/fwd/tcp`: queries, a get, method calls, the class definition and associations.
#[wasm_bindgen_test]
async fn winrm_through_jet_fwd_tcp() {
    let (Some(url), Some(server)) = (env("IRONWMI_WEB_TEST_FWD"), env("IRONWMI_WEB_TEST_WINRM")) else {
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
    session.close().await.unwrap();
}

/// DCOM through `/jet/jmux`: queries, a get, method calls and the class definitions, which equal WinRM's.
#[wasm_bindgen_test]
async fn dcom_through_jet_jmux() {
    let (Some(url), Some(server)) = (env("IRONWMI_WEB_TEST_JMUX"), env("IRONWMI_WEB_TEST_DCOM")) else {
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
    if let (Some(fwd), Some(winrm)) = (env("IRONWMI_WEB_TEST_FWD"), env("IRONWMI_WEB_TEST_WINRM")) {
        let over_winrm = winrm_class(&fwd, &winrm).await.expect("the class over WinRM");
        assert_eq!(JSON::stringify(&class).unwrap().as_string().unwrap(), over_winrm);
    }
    assert!(session.ping().await.unwrap());
    session.close().await.unwrap();
}
