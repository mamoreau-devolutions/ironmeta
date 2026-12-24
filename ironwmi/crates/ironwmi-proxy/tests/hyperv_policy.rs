//! A sample policy for Hyper-V over WinRM, to start from: users see the virtual machines, and those who may, also start and
//! stop them. Nothing else goes through, on Hyper-V or on the rest of the server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_proxy::{Decision, Policy, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::inspect::{Operation, RequestInfo};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, Error, MachineAction, WinRmClient, WinRmConnector};

struct HyperVPolicy {
    /// Who may also start and stop machines, as the proxy knows them.
    operators: Vec<String>,
}

impl HyperVPolicy {
    const NAMESPACE: &str = "root/virtualization/v2";

    /// Whether a method only reads, although WMI has it as a call.
    fn is_reading(class: &str, method: &str) -> bool {
        class.eq_ignore_ascii_case("Msvm_VirtualSystemManagementService")
            && ["GetSummaryInformation", "GetVirtualSystemThumbnailImage"]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(method))
    }

    /// Whether a method starts a machine or stops it, by its system or by its power.
    fn is_power(class: &str, method: &str, request: &RequestInfo) -> bool {
        // Start and turn off; without the others, such as save, pause and reset.
        const STATES: [&str; 2] = ["2", "3"];
        if class.eq_ignore_ascii_case("Msvm_ShutdownComponent") {
            return method.eq_ignore_ascii_case("InitiateShutdown");
        }
        let mut states = request.arguments.iter().map(|(name, value)| {
            // Hyper-V does not need the other argument, a time limit.
            name == "RequestedState" && STATES.contains(&value.as_str())
        });
        class.eq_ignore_ascii_case("Msvm_ComputerSystem")
            && method.eq_ignore_ascii_case("RequestStateChange")
            && states.next() == Some(true)
            && states.next().is_none()
    }
}

impl Policy for HyperVPolicy {
    fn request(&self, user: &str, request: &RequestInfo, _envelope: &str) -> Decision {
        // Those that continue a query already judged have the resource of it, or none.
        if matches!(
            request.operation,
            Operation::Identify | Operation::Pull | Operation::Release
        ) {
            return Decision::Allow;
        }
        let namespace = request.namespace.as_deref();
        let is_hyperv = namespace.is_some_and(|n| n.eq_ignore_ascii_case(Self::NAMESPACE));
        let class = request.class.as_deref().unwrap_or_default();
        let is_allowed = is_hyperv
            && match &request.operation {
                Operation::Invoke(method) => {
                    Self::is_reading(class, method)
                        || self.operators.iter().any(|o| o == user) && Self::is_power(class, method, request)
                }
                operation => operation.is_read_only(),
            };
        if is_allowed {
            Decision::Allow
        } else {
            Decision::Deny(format!("{user} may not do this with Hyper-V"))
        }
    }
}

const NAMESPACE: &str = "root\\virtualization\\v2";
const REFUSAL: &str = "alice may not do this with Hyper-V";
const ID: &str = "A1B2C3D4-0000-1111-2222-333344445555";

async fn server() -> WinRmServer {
    let key = r#"<PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>"#;
    let input = r#"<QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#;
    let machine = format!(
        r#"<CLASS NAME="Msvm_ComputerSystem">{key}<PROPERTY NAME="ElementName" TYPE="string"></PROPERTY>
<PROPERTY NAME="EnabledState" TYPE="uint16"></PROPERTY><PROPERTY NAME="Caption" TYPE="string"></PROPERTY>
<METHOD NAME="RequestStateChange" TYPE="uint32"><PARAMETER NAME="RequestedState" TYPE="uint16">{input}</PARAMETER></METHOD></CLASS>"#
    );
    let service = format!(
        r#"<CLASS NAME="Msvm_VirtualSystemManagementService">{key}
<METHOD NAME="GetSummaryInformation" TYPE="uint32"><PARAMETER.ARRAY NAME="RequestedInformation" TYPE="uint32">{input}</PARAMETER.ARRAY></METHOD>
<METHOD NAME="DestroySystem" TYPE="uint32"><PARAMETER NAME="AffectedSystem" TYPE="string">{input}</PARAMETER></METHOD></CLASS>"#
    );
    let mut repository = Repository::new();
    for class in [machine, service] {
        repository.add_class(NAMESPACE, &class).unwrap();
    }
    let text = |value: &str| Value::Text(value.to_owned());
    let machine = Instance::new("Msvm_ComputerSystem", "").with("Name", text(ID));
    let machine = machine.with("ElementName", text("web"));
    repository.add(NAMESPACE, machine.with("EnabledState", text("3")));
    let service = Instance::new("Msvm_VirtualSystemManagementService", "").with("Name", text("vmms"));
    repository.add(NAMESPACE, service);
    for (class, method) in [
        ("Msvm_ComputerSystem", "RequestStateChange"),
        ("Msvm_VirtualSystemManagementService", "GetSummaryInformation"),
        ("Msvm_VirtualSystemManagementService", "DestroySystem"),
    ] {
        let done = || vec![("ReturnValue".to_owned(), Value::Text("0".to_owned()))];
        repository.on_method(NAMESPACE, class, method, Box::new(move |_, _| Ok(done())));
    }
    repository
        .add_class("root\\cimv2", &format!(r#"<CLASS NAME="Win32_Share">{key}</CLASS>"#))
        .unwrap();
    WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn users_see_machines_and_operators_start_them() {
    let server = server().await;
    for is_operator in [false, true] {
        let upstream = WinRmConnector::http(
            &server.address().to_string(),
            Credentials::new("service", "server secret"),
        );
        let operators = if is_operator {
            vec!["alice".to_owned()]
        } else {
            Vec::new()
        };
        let policy = HyperVPolicy { operators };
        let proxy = WinRmProxy::start(ServerConfig::with_user("alice", "proxy secret"), upstream, policy)
            .await
            .unwrap();
        let address = proxy.address().to_string();
        let connect = async |namespace| {
            let credentials = Credentials::new("alice", "proxy secret");
            WinRmClient::connect_ntlm(&address, credentials, namespace)
                .await
                .unwrap()
        };

        let mut client = connect(NAMESPACE).await;
        let mut hyperv = client.hyperv();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        assert_eq!(machine.name, "web");
        assert!(hyperv.summaries().await.is_ok());
        for (action, is_power) in [
            (MachineAction::Start, true),
            (MachineAction::TurnOff, true),
            (MachineAction::Reset, false),
        ] {
            let result = hyperv.request(&machine, action, |_| {}).await;
            if is_operator && is_power {
                result.expect("an operator");
            } else {
                assert!(is_refused(&result), "{action:?} {result:?}");
            }
        }
        let service = "Msvm_VirtualSystemManagementService.Name=\"vmms\"";
        assert!(is_refused(&client.invoke_row(service, "DestroySystem", &[]).await));
        for (path, method) in [
            (service, "ModifySystemSettings"),
            ("Msvm_VirtualSystemSnapshotService.Name=\"a\"", "CreateSnapshot"),
            ("Msvm_VirtualSystemSnapshotService.Name=\"a\"", "ApplySnapshot"),
            ("Msvm_VirtualSystemSnapshotService.Name=\"a\"", "DestroySnapshot"),
            ("Msvm_VirtualSystemSnapshotService.Name=\"a\"", "DestroySnapshotTree"),
            ("Msvm_ConcreteJob.InstanceID=\"a\"", "RequestStateChange"),
            ("Msvm_ShutdownComponent.DeviceID=\"a\"", "InitiateReboot"),
        ] {
            let resource = path.split('.').next().unwrap();
            let request = ironwmi_tokio::wsman::request::invoke(
                &format!(
                    "http://schemas.microsoft.com/wbem/wsman/1/wmi/{}/{resource}",
                    NAMESPACE.replace('\\', "/")
                ),
                &[],
                method,
                &[],
            );
            let answer = client.send(&request).await.expect("an answer");
            assert!(answer.contains(REFUSAL), "{method}: {answer}");
        }
        let config = "http://schemas.microsoft.com/wbem/wsman/1/config";
        let request = ironwmi_tokio::wsman::request::get(config, &[("__cimnamespace", NAMESPACE)]);
        let answer = client.send(&request).await.expect("an answer");
        assert!(answer.contains(REFUSAL), "{answer}");
        let query = "SELECT * FROM Msvm_ComputerSystem";
        assert!(is_refused(&client.subscribe(query).await));
        assert!(is_refused(
            &connect("root\\cimv2").await.query("SELECT * FROM Win32_Share").await
        ));
    }
}

fn is_refused<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault)))
        if fault.reason == REFUSAL)
}
