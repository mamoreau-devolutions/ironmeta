//! Runs the WinRM and DCOM test servers behind stand-ins for Devolutions Gateway's `/jet/fwd/tcp` and
//! `/jet/jmux`, for clients outside this process: ironwmi-web's WebAssembly tests in Node.js. Prints the
//! variables those tests read, one `NAME=value` per line, and serves for the number of seconds given (default
//! 600).
//!
//! ```sh
//! cargo run -p ironwmi-server --features dcom --example gateway_standin
//! ```
//!
//! Both servers know the user `alice` (`s3cret!`, NTLM) and hold the same `root\cimv2`: `Win32_Process`
//! (subclass of `CIM_Process`, with `GetOwner` and the static `Create`, which raises an
//! `__InstanceCreationEvent` of the process named by its `CommandLine`), two processes, services and their
//! `Win32_DependentService` associations, and `Test_Context.Read`, whose output parameters are the
//! `__ProviderArchitecture`, `__RequiredArchitecture` and `Tags` of the call's context (empty without one). The JMUX stand-in sends every channel to the host `dcomtest` to the
//! DCOM server.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::io::Write as _;
use std::time::Duration;

use ironwmi_server::wsman::{Instance, Reference, Value};
use std::sync::{Arc, Mutex};

use ironwmi_server::{JetForwarder, JmuxForwarder, Repository, ServerConfig, WinRmServer, WmiDcomServer};
use tokio::sync::mpsc;

const NAMESPACE: &str = "root\\cimv2";
const TOKEN: &str = "test";
/// The name the JMUX stand-in routes to the DCOM server.
const DCOM_HOST: &str = "dcomtest";

const CIM_PROCESS: &str = r#"<CLASS NAME="CIM_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
</CLASS>"#;

const WIN32_PROCESS: &str = r#"<CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<PROPERTY.ARRAY NAME="Tags" TYPE="string"></PROPERTY.ARRAY>
<PROPERTY.REFERENCE NAME="Parent" REFERENCECLASS="Win32_Process"></PROPERTY.REFERENCE>
<METHOD NAME="GetOwner" TYPE="uint32">
<PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
<METHOD NAME="Create" TYPE="uint32">
<QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

const TEST_CONTEXT: &str = r#"<CLASS NAME="Test_Context">
<METHOD NAME="Read" TYPE="uint32">
<QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PARAMETER NAME="Architecture" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="Required" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="Tags" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

#[path = "../../ironwmi-tokio/tests/common/hyperv.rs"]
#[expect(dead_code, reason = "the tests of ironwmi-tokio use the rest")]
mod hyperv;

const WIN32_SERVICE: &str = r#"<CLASS NAME="Win32_Service">
<PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="State" TYPE="string"></PROPERTY>
</CLASS>"#;

/// The repository; `Create` sends its creation events to `events`.
fn repository(events: mpsc::UnboundedSender<Instance>) -> Repository {
    let mut repository = Repository::new();
    for class in [CIM_PROCESS, WIN32_PROCESS, WIN32_SERVICE, TEST_CONTEXT] {
        repository.add_class(NAMESPACE, class).unwrap();
    }
    for (name, id) in [("System", 4u32), ("cmd.exe", 100)] {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "")
                .with("Handle", Value::Text(id.to_string()))
                .with("Name", Value::Text(name.into()))
                .with("ProcessId", Value::Text(id.to_string())),
        );
    }
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "GetOwner",
        Box::new(|instance, _| {
            let user = match instance.and_then(|i| i.text("Name")) {
                Some("System") => "SYSTEM",
                _ => "alice",
            };
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                ("User".into(), Value::Text(user.into())),
            ])
        }),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(move |_, input| {
            let name = input.text("CommandLine").unwrap_or_default();
            let process = Instance::new("Win32_Process", "")
                .with("Handle", Value::Text("4242".into()))
                .with("Name", Value::Text(name.into()))
                .with("ProcessId", Value::Text("4242".into()));
            let _ = events
                .send(Instance::new("__InstanceCreationEvent", "").with("TargetInstance", Value::Instance(process)));
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                ("ProcessId".into(), Value::Text("4242".into())),
            ])
        }),
    );
    repository.on_method_with_context(
        NAMESPACE,
        "Test_Context",
        "Read",
        Box::new(|_, _, context| {
            let value = |name: &str| {
                let value = context.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
                Value::Text(value.unwrap_or_default())
            };
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                ("Architecture".into(), value("__ProviderArchitecture")),
                ("Required".into(), value("__RequiredArchitecture")),
                ("Tags".into(), value("Tags")),
            ])
        }),
    );
    let service = |name: &str| {
        Instance::new("Win32_Service", "")
            .with("Name", Value::Text(name.into()))
            .with("State", Value::Text("Running".into()))
    };
    let reference = |name: &str| Value::Reference(Reference::new(NAMESPACE, "Win32_Service", &[("Name", name)]));
    for name in ["Winmgmt", "RpcSs", "Other"] {
        repository.add(NAMESPACE, service(name));
    }
    for (antecedent, dependent) in [("RpcSs", "Winmgmt"), ("Winmgmt", "Other")] {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_DependentService", "")
                .with("Antecedent", reference(antecedent))
                .with("Dependent", reference(dependent)),
        );
    }
    repository
}

/// Raises the events the method handlers send, in the server's repository.
fn raise_events(repository: Arc<Mutex<Repository>>, mut events: mpsc::UnboundedReceiver<Instance>) {
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            repository.lock().unwrap().raise_event(NAMESPACE, event);
        }
    });
}

#[tokio::main]
async fn main() {
    let seconds = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(600);
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let (winrm_events, winrm_raised) = mpsc::unbounded_channel();
    let winrm = WinRmServer::start(config(), repository(winrm_events)).await.unwrap();
    raise_events(winrm.repository(), winrm_raised);
    let fwd = JetForwarder::start(winrm.address(), Some(TOKEN.to_owned()))
        .await
        .unwrap();
    let (dcom_events, dcom_raised) = mpsc::unbounded_channel();
    let mut objects = repository(dcom_events);
    hyperv::add_to(&mut objects, &hyperv::Calls::default());
    // Its jobs are done when a client asks.
    objects.replace(hyperv::NAMESPACE, hyperv::job("7", "100"));
    let dcom = WmiDcomServer::start(config(), objects).await.unwrap();
    raise_events(dcom.repository(), dcom_raised);
    let jmux = JmuxForwarder::start(DCOM_HOST, dcom.address(), Some(TOKEN.to_owned()))
        .await
        .unwrap();
    println!(
        "IRONWMI_WEB_TEST_FWD={}",
        fwd.url("00000000-0000-0000-0000-000000005985", TOKEN)
    );
    println!("IRONWMI_WEB_TEST_WINRM={}", winrm.address());
    println!("IRONWMI_WEB_TEST_JMUX={}", jmux.url(TOKEN));
    println!("IRONWMI_WEB_TEST_DCOM={DCOM_HOST}");
    std::io::stdout().flush().unwrap();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}
