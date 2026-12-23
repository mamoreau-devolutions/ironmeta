//! HTTP Digest, and requests as a server that is not Windows takes them, such as Intel AMT: straight to the test server, and
//! through the proxy, which has the password of the server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use ironwmi_proxy::{Decision, Policy, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::inspect::RequestInfo;
use ironwmi_tokio::wsman::request::{EnumerateOptions, standard_resource_uri};
use ironwmi_tokio::wsman::{Instance, Reference, Value};
use ironwmi_tokio::{Credentials, Error, WinRmConnector};

/// Where the test server keeps the classes of the DMTF and Intel schemas.
const NAMESPACE: &str = "root\\cimv2";

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

fn config(user: &str, password: &str) -> ServerConfig {
    let mut config = ServerConfig::with_user(user, password);
    config.allow_digest = true;
    config.allow_unencrypted = true;
    config
}

/// `states`: the power states that the server was asked for, with the machine.
async fn server(config: ServerConfig, states: &Arc<Mutex<Vec<String>>>) -> WinRmServer {
    let mut repository = Repository::new();
    let instances = [
        Instance::new("CIM_KVMRedirectionSAP", "").with("EnabledState", text("6")),
        Instance::new("CIM_AssociatedPowerManagementService", "").with("PowerState", text("2")),
        Instance::new("CIM_AssociatedPowerManagementService", "").with("PowerState", text("8")),
        Instance::new("IPS_OptInService", "").with("OptInRequired", text("1")),
        Instance::new("AMT_BootSettingData", "")
            .with("InstanceID", text("Intel(r) AMT:BootSettingData 0"))
            .with("UseSOL", text("false"))
            .with("RSEPassword", Value::Null),
    ];
    for instance in instances {
        repository.add(NAMESPACE, instance);
    }
    let states = Arc::clone(states);
    repository.on_method(
        NAMESPACE,
        "CIM_PowerManagementService",
        "RequestPowerStateChange",
        Box::new(move |_, input| {
            let Some(Value::Reference(machine)) = input.get("ManagedElement") else {
                panic!("no reference: {input:?}");
            };
            let state = input.text("PowerState").unwrap_or_default();
            let selector = machine.selectors.iter().map(|(name, value)| format!("{name}={value}"));
            let selectors: Vec<_> = selector.collect();
            let machine = format!("{state} {} {}", machine.resource_uri, selectors.join(","));
            states.lock().unwrap().push(machine);
            Ok(vec![("ReturnValue".into(), text("0"))])
        }),
    );
    WinRmServer::start(config, repository).await.unwrap()
}

/// What the library of a remote control of computers does with Intel AMT.
async fn use_computer(connector: WinRmConnector) {
    let mut client = connector.connect("").await.expect("connect");
    let kvm = client.get("CIM_KVMRedirectionSAP", &[]).await.expect("get");
    assert_eq!(kvm.text("EnabledState"), Some("6"));
    let options = EnumerateOptions {
        optimize: false,
        max_elements: 1,
        ..EnumerateOptions::default()
    };
    let power = client
        .enumerate("CIM_AssociatedPowerManagementService", &options)
        .await
        .expect("enumerate");
    let power: Vec<_> = power.iter().map(|p| p.text("PowerState").unwrap()).collect();
    assert_eq!(power, ["2", "8"]);

    let system = standard_resource_uri("CIM_ComputerSystem").unwrap();
    let machine = Reference::at(system, &[("Name", "ManagedSystem")]);
    let output = client
        .invoke(
            "CIM_PowerManagementService",
            &[],
            "RequestPowerStateChange",
            &[
                ("PowerState", text("10")),
                ("ManagedElement", Value::Reference(machine)),
            ],
        )
        .await
        .expect("invoke");
    assert_eq!(output.text("ReturnValue"), Some("0"));

    let mut boot = client.get("AMT_BootSettingData", &[]).await.expect("get");
    for (name, value) in &mut boot.properties {
        if name == "UseSOL" {
            *value = text("true");
        }
    }
    let properties: Vec<_> = boot.properties.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
    client.put("AMT_BootSettingData", &[], &properties).await.expect("put");
    let boot = client.get("AMT_BootSettingData", &[]).await.expect("get");
    assert_eq!(boot.text("UseSOL"), Some("true"));
}

const CHANGE: &str = "10 http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem Name=ManagedSystem";

#[tokio::test(flavor = "multi_thread")]
async fn straight_to_the_server() {
    // The second server closes the connection after the enumeration, which is the fourth request: the client goes on with an
    // old nonce on the next one.
    for requests_per_connection in [None, Some(4)] {
        let states = Arc::default();
        let mut config = config("admin", "a secret");
        config.requests_per_connection = requests_per_connection;
        let server = server(config, &states).await;
        let address = server.address().to_string();
        Box::pin(use_computer(WinRmConnector::amt(
            &address,
            Credentials::new("admin", "a secret"),
        )))
        .await;
        assert_eq!(*states.lock().unwrap(), [CHANGE]);
        for (user, password) in [("admin", "A secret"), ("other", "a secret")] {
            let connector = WinRmConnector::amt(&address, Credentials::new(user, password));
            match connector.connect("").await {
                Err(Error::Http(error)) => assert!(error.to_string().contains("401"), "{error}"),
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A server without Digest: the client says so, and sent no password.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_digest() {
    let server = server(ServerConfig::with_user("admin", "a secret"), &Arc::default()).await;
    let address = server.address().to_string();
    let connector = WinRmConnector::amt(&address, Credentials::new("admin", "a secret"));
    assert!(connector.connect("").await.is_err());
}

/// Refuses the changes of one class, and keeps the requests.
struct NoOptIn(Arc<Mutex<Vec<String>>>);

impl Policy for NoOptIn {
    fn request(&self, _user: &str, request: &RequestInfo, envelope: &str) -> Decision {
        self.0.lock().unwrap().push(envelope.to_owned());
        if request.class.as_deref() == Some("IPS_OptInService") {
            Decision::Deny("not this one".into())
        } else {
            Decision::Allow
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn through_the_proxy() {
    let states = Arc::default();
    let server = server(config("admin", "a secret"), &states).await;
    let envelopes = Arc::default();
    let proxy = WinRmProxy::start(
        config("alice", "proxy secret"),
        WinRmConnector::amt(&server.address().to_string(), Credentials::new("admin", "a secret")),
        NoOptIn(Arc::clone(&envelopes)),
    )
    .await
    .unwrap();
    let connector = WinRmConnector::amt(&proxy.address().to_string(), Credentials::new("alice", "proxy secret"));
    Box::pin(use_computer(connector.clone())).await;
    assert_eq!(*states.lock().unwrap(), [CHANGE]);
    let mut client = connector.connect("").await.expect("connect");
    let refused = client.get("IPS_OptInService", &[]).await.unwrap_err();
    assert!(refused.to_string().contains("not this one"), "{refused}");
    for envelope in envelopes.lock().unwrap().iter() {
        for extra in ["msftwinrm", "MaxEnvelopeSize", "Locale", "OptionSet", "xsi:nil"] {
            assert!(!envelope.contains(extra), "{extra} in {envelope}");
        }
    }
}
