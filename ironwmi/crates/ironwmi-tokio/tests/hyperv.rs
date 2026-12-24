//! Jobs, and the virtual machines of Hyper-V, against ironwmi-server, over DCOM and WinRM. The classes have the members that
//! Hyper-V gives them, of which only those that the client uses are here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
use ironwmi_tokio::connector::Login;
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{
    AuthPackage, Checkpoint, CheckpointKind, ClusterMachine, Credentials, DcomClient, Error, JobStatus, MachineAction,
    MachineError, OFF, RUNNING, Thumbnail, WinRmConnector, WmiClient, WmiQueryClient, WmiTransport,
};

const NAMESPACE: &str = "root\\virtualization\\v2";
const ID: &str = "5E8D3A5C-2B8F-4D8E-9A41-3C6D0A7B1F20";
const OTHER: &str = "0B3F6D77-6C1E-4B57-8B6A-F2A9C1D4E8AA";
const JOB: &str = "root\\virtualization\\v2:Msvm_ConcreteJob.InstanceID=\"J1\"";

fn property(name: &str, ty: &str) -> String {
    format!(r#"<PROPERTY NAME="{name}" TYPE="{ty}"></PROPERTY>"#)
}

fn key(name: &str) -> String {
    format!(
        r#"<PROPERTY NAME="{name}" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>"#
    )
}

fn method(name: &str, inputs: &[(&str, &str)]) -> String {
    let parameters: String = inputs
        .iter()
        .map(|(name, ty)| {
            let (element, ty) = if *ty == "ref" {
                ("PARAMETER.REFERENCE", String::new())
            } else {
                ("PARAMETER", format!(r#" TYPE="{ty}""#))
            };
            format!(
                r#"<{element} NAME="{name}"{ty}><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></{element}>"#
            )
        })
        .collect();
    format!(
        r#"<METHOD NAME="{name}" TYPE="uint32">{parameters}<PARAMETER.REFERENCE NAME="Job"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFERENCE></METHOD>"#
    )
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

const SUMMARY_METHOD: &str = r#"<METHOD NAME="GetSummaryInformation" TYPE="uint32">
<PARAMETER.REFARRAY NAME="SettingData"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFARRAY>
<PARAMETER.ARRAY NAME="RequestedInformation" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
<PARAMETER.ARRAY NAME="SummaryInformation" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Msvm_SummaryInformation</VALUE></QUALIFIER></PARAMETER.ARRAY>
</METHOD>"#;

const THUMBNAIL_METHOD: &str = r#"<METHOD NAME="GetVirtualSystemThumbnailImage" TYPE="uint32">
<PARAMETER.REFERENCE NAME="TargetSystem"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFERENCE>
<PARAMETER NAME="WidthPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="HeightPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER.ARRAY NAME="ImageData" TYPE="uint8"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
</METHOD>"#;

fn array(values: &[&str]) -> Value {
    Value::Array(values.iter().map(|value| text(value)).collect())
}

const REALIZED: &str = "Microsoft:Hyper-V:System:Realized";
const SNAPSHOT: &str = "Microsoft:Hyper-V:Snapshot:Realized";

/// The settings of the machine or of a checkpoint of it.
fn settings(id: &str, label: &str, kind: &str, parent: Option<&str>) -> Instance {
    let settings = Instance::new("Msvm_VirtualSystemSettingData", "")
        .with("InstanceID", text(id))
        .with("ElementName", text(label))
        .with("VirtualSystemIdentifier", text(ID))
        .with("VirtualSystemType", text(kind))
        .with("UserSnapshotType", text("3"));
    match parent {
        Some(id) => settings.with(
            "Parent",
            text(&format!(
                "\\\\SRV\\{NAMESPACE}:Msvm_VirtualSystemSettingData.InstanceID=\"{id}\""
            )),
        ),
        None => settings,
    }
}

fn job(state: &str, percent: &str) -> Instance {
    Instance::new("Msvm_ConcreteJob", "")
        .with("InstanceID", text("J1"))
        .with("JobState", text(state))
        .with("PercentComplete", text(percent))
        .with("JobStatus", text("Working"))
}

fn system(name: &str, label: &str, state: &str) -> Instance {
    Instance::new("Msvm_ComputerSystem", "")
        .with("CreationClassName", text("Msvm_ComputerSystem"))
        .with("Name", text(name))
        .with("ElementName", text(label))
        .with("EnabledState", text(state))
}

/// The integration service of the machine for the shutdown; `status` is 2 while its system answers.
fn shutdown_component(status: &str) -> Instance {
    Instance::new("Msvm_ShutdownComponent", "")
        .with("CreationClassName", text("Msvm_ShutdownComponent"))
        .with("DeviceID", text("Microsoft:1"))
        .with("SystemCreationClassName", text("Msvm_ComputerSystem"))
        .with("SystemName", text(ID))
        .with("OperationalStatus", Value::Array(vec![text(status)]))
}

/// The calls that the server got.
type Calls = Arc<Mutex<Vec<String>>>;

fn repository(calls: &Calls) -> Repository {
    let mut repository = Repository::new();
    let classes = [
        (
            "Msvm_ComputerSystem",
            vec![
                key("CreationClassName"),
                key("Name"),
                property("ElementName", "string"),
                property("EnabledState", "uint16"),
                method(
                    "RequestStateChange",
                    &[("RequestedState", "uint16"), ("TimeoutPeriod", "datetime")],
                ),
            ],
        ),
        (
            "Msvm_ShutdownComponent",
            vec![
                key("CreationClassName"),
                key("DeviceID"),
                key("SystemCreationClassName"),
                key("SystemName"),
                r#"<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"></PROPERTY.ARRAY>"#.to_owned(),
                method("InitiateShutdown", &[("Force", "boolean"), ("Reason", "string")]),
                method("InitiateReboot", &[("Force", "boolean"), ("Reason", "string")]),
            ],
        ),
        (
            "Msvm_VirtualSystemSettingData",
            vec![
                key("InstanceID"),
                property("ElementName", "string"),
                property("VirtualSystemIdentifier", "string"),
                property("VirtualSystemType", "string"),
                property("Parent", "string"),
                property("UserSnapshotType", "uint16"),
            ],
        ),
        (
            "Msvm_VirtualSystemSnapshotService",
            vec![
                key("Name"),
                method(
                    "CreateSnapshot",
                    &[
                        ("AffectedSystem", "ref"),
                        ("SnapshotSettings", "string"),
                        ("SnapshotType", "uint16"),
                    ],
                ),
                method("ApplySnapshot", &[("Snapshot", "ref")]),
                method("DestroySnapshot", &[("AffectedSnapshot", "ref")]),
                method("DestroySnapshotTree", &[("SnapshotSettingData", "ref")]),
            ],
        ),
        (
            "Msvm_VirtualSystemManagementService",
            vec![
                key("Name"),
                method("ModifySystemSettings", &[("SystemSettings", "string")]),
                SUMMARY_METHOD.to_owned(),
                THUMBNAIL_METHOD.to_owned(),
            ],
        ),
        (
            "Msvm_SummaryInformation",
            vec![
                property("Name", "string"),
                property("ElementName", "string"),
                property("EnabledState", "uint16"),
                property("ProcessorLoad", "uint16"),
                property("MemoryUsage", "uint64"),
                property("MemoryAvailable", "sint32"),
                property("UpTime", "uint64"),
                r#"<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"></PROPERTY.ARRAY>"#.to_owned(),
                r#"<PROPERTY.ARRAY NAME="StatusDescriptions" TYPE="string"></PROPERTY.ARRAY>"#.to_owned(),
            ],
        ),
        (
            "Msvm_GuestNetworkAdapterConfiguration",
            vec![
                key("InstanceID"),
                r#"<PROPERTY.ARRAY NAME="IPAddresses" TYPE="string"></PROPERTY.ARRAY>"#.to_owned(),
            ],
        ),
        (
            "Msvm_ConcreteJob",
            vec![
                key("InstanceID"),
                property("JobState", "uint16"),
                property("PercentComplete", "uint16"),
                property("ErrorCode", "uint16"),
                property("ErrorDescription", "string"),
                property("JobStatus", "string"),
                method(
                    "RequestStateChange",
                    &[("RequestedState", "uint16"), ("TimeoutPeriod", "datetime")],
                ),
            ],
        ),
    ];
    for (name, members) in &classes {
        repository
            .add_class(
                NAMESPACE,
                &format!(r#"<CLASS NAME="{name}">{}</CLASS>"#, members.concat()),
            )
            .expect(name);
    }
    repository
        .add_class("root\\cimv2", r#"<CLASS NAME="Other"></CLASS>"#)
        .expect("class");
    repository.add(NAMESPACE, system("HOST", "HOST", "2"));
    repository.add(NAMESPACE, system(ID, "web <1>", "3"));
    repository.add(
        NAMESPACE,
        settings("Microsoft:0", "web <1>", REALIZED, Some("Microsoft:1")),
    );
    repository.add(NAMESPACE, settings("Microsoft:1", "before", SNAPSHOT, None));
    repository.add(
        NAMESPACE,
        settings("Microsoft:2", "after", SNAPSHOT, Some("Microsoft:1")),
    );
    for service in [
        "Msvm_VirtualSystemSnapshotService",
        "Msvm_VirtualSystemManagementService",
    ] {
        repository.add(NAMESPACE, Instance::new(service, "").with("Name", text("service")));
    }
    for (class, method, inputs, result) in [
        (
            "Msvm_ComputerSystem",
            "RequestStateChange",
            vec!["RequestedState"],
            "4096",
        ),
        (
            "Msvm_VirtualSystemSnapshotService",
            "CreateSnapshot",
            vec!["AffectedSystem", "SnapshotSettings", "SnapshotType"],
            "4096",
        ),
        (
            "Msvm_VirtualSystemSnapshotService",
            "ApplySnapshot",
            vec!["Snapshot"],
            "32775",
        ),
        (
            "Msvm_VirtualSystemSnapshotService",
            "DestroySnapshot",
            vec!["AffectedSnapshot"],
            "0",
        ),
        (
            "Msvm_VirtualSystemSnapshotService",
            "DestroySnapshotTree",
            vec!["SnapshotSettingData"],
            "0",
        ),
        (
            "Msvm_VirtualSystemManagementService",
            "ModifySystemSettings",
            vec!["SystemSettings"],
            "0",
        ),
        ("Msvm_ConcreteJob", "RequestStateChange", vec!["RequestedState"], "0"),
        // The reason is the result.
        (
            "Msvm_ShutdownComponent",
            "InitiateShutdown",
            vec!["Force", "Reason"],
            "",
        ),
        ("Msvm_ShutdownComponent", "InitiateReboot", vec!["Force", "Reason"], ""),
    ] {
        let calls = Arc::clone(calls);
        repository.on_method(
            NAMESPACE,
            class,
            method,
            Box::new(move |target, input| {
                assert!(target.is_some());
                let input_text = |name: &&str| match input.get(name) {
                    Some(Value::Reference(reference)) => reference.to_path(),
                    _ => input.text(name).unwrap_or("null").to_owned(),
                };
                let inputs: Vec<_> = inputs.iter().map(input_text).collect();
                calls
                    .lock()
                    .expect("lock")
                    .push(format!("{method}({})", inputs.join(", ")));
                let result = match result {
                    "" => input.text("Reason").unwrap_or("0"),
                    // Of version 1, and for a machine that is off or saved.
                    "4096" if matches!(input.text("RequestedState"), Some("4" | "10")) => "32773",
                    result => result,
                };
                let mut output = vec![("ReturnValue".to_owned(), text(result))];
                if result == "4096" {
                    // Windows gives the whole path, with a name of the server that the client may not know.
                    output.push(("Job".to_owned(), text(&format!("\\\\SRV\\{JOB}"))));
                }
                Ok(output)
            }),
        );
    }
    repository.on_method(
        NAMESPACE,
        "Msvm_VirtualSystemManagementService",
        "GetSummaryInformation",
        Box::new(|_, input| {
            assert!(matches!(input.get("SettingData"), None | Some(Value::Null)));
            assert!(
                matches!(input.get("RequestedInformation"), Some(Value::Array(codes)) if codes.contains(&text("105")))
            );
            let summary = |id: &str, name: &str, state: &str| {
                Instance::new("Msvm_SummaryInformation", "")
                    .with("Name", text(id))
                    .with("ElementName", text(name))
                    .with("EnabledState", text(state))
            };
            let running = summary(ID, "web <1>", "2")
                .with("ProcessorLoad", text("7"))
                .with("MemoryUsage", text("4096"))
                .with("MemoryAvailable", text("-5"))
                .with("UpTime", text("3600000"))
                .with("OperationalStatus", array(&["2", "32768"]))
                .with("StatusDescriptions", array(&["Operating normally", "Merging"]));
            let off = summary(OTHER, "db", "3").with("MemoryAvailable", text("2147483647"));
            Ok(vec![
                ("ReturnValue".to_owned(), text("0")),
                (
                    "SummaryInformation".to_owned(),
                    Value::Array(vec![Value::Instance(running), Value::Instance(off)]),
                ),
            ])
        }),
    );
    // Red, green, blue and grey in turn, with 4 octets more than the picture has.
    repository.on_method(
        NAMESPACE,
        "Msvm_VirtualSystemManagementService",
        "GetVirtualSystemThumbnailImage",
        Box::new(|_, input| {
            assert!(
                matches!(input.get("TargetSystem"), Some(Value::Reference(settings)) if settings.to_path().ends_with("\"Microsoft:0\""))
            );
            let size = |name| input.text(name).and_then(|t| t.parse::<usize>().ok()).expect("a size");
            let length = size("WidthPixels") * size("HeightPixels") * 2 + 4;
            let octets = ["0", "248", "224", "7", "31", "0", "16", "132"].into_iter().cycle();
            Ok(vec![
                ("ReturnValue".to_owned(), text("0")),
                ("ImageData".to_owned(), array(&octets.take(length).collect::<Vec<_>>())),
            ])
        }),
    );
    for (adapter, addresses) in [
        (
            format!("Microsoft:GuestNetwork\\{ID}\\{OTHER}"),
            ["10.0.0.5", "fe80::1"],
        ),
        (format!("Microsoft:GuestNetwork\\{ID}\\A"), ["10.0.1.5", ""]),
    ] {
        repository.add(
            NAMESPACE,
            Instance::new("Msvm_GuestNetworkAdapterConfiguration", "")
                .with("InstanceID", text(&adapter))
                .with("IPAddresses", array(&addresses)),
        );
    }
    repository.add(NAMESPACE, job("3", "0"));
    repository
}

/// A server of one transport.
struct Server {
    _dcom: Option<WmiDcomServer>,
    _winrm: Option<WinRmServer>,
    repository: Arc<Mutex<Repository>>,
}

impl Server {
    /// With a client on another namespace than that of Hyper-V.
    async fn start(transport: WmiTransport, repository: Repository) -> (Self, WmiQueryClient) {
        let config = ServerConfig::with_user("alice", "s3cret!");
        let credentials = || Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
        let dcom_client = DcomClient::new("127.0.0.1", credentials());
        let connect = async |port, dcom| {
            let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials());
            let client = WmiQueryClient::connect(winrm, dcom, "root\\cimv2").await;
            client.expect("connect")
        };
        let (server, client) = match transport {
            WmiTransport::Dcom => {
                let server = WmiDcomServer::start(config, repository).await.expect("server");
                // Nothing listens there.
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let port = listener.local_addr().expect("address").port();
                drop(listener);
                let client = connect(port, dcom_client.with_connector(server.connector())).await;
                let server = Self {
                    repository: server.repository(),
                    _dcom: Some(server),
                    _winrm: None,
                };
                (server, client)
            }
            WmiTransport::WinRm => {
                let server = WinRmServer::start(config, repository).await.expect("server");
                let client = connect(server.address().port(), dcom_client).await;
                let server = Self {
                    repository: server.repository(),
                    _dcom: None,
                    _winrm: Some(server),
                };
                (server, client)
            }
        };
        assert_eq!(client.transport(), transport);
        (server, client)
    }

    fn replace(&self, instance: Instance) {
        self.repository.lock().expect("lock").replace(NAMESPACE, instance);
    }

    /// Takes the job of the server to its next state each time the client has seen one.
    fn play(&self, states: Vec<Instance>) -> impl FnMut(&JobStatus) + use<> {
        let repository = Arc::clone(&self.repository);
        let mut states = states.into_iter();
        move |_| {
            if let Some(next) = states.next() {
                repository.lock().expect("lock").replace(NAMESPACE, next);
            }
        }
    }
}

const TRANSPORTS: [WmiTransport; 2] = [WmiTransport::WinRm, WmiTransport::Dcom];

#[tokio::test]
async fn machines() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, repository(&calls)).await;
        let mut hyperv = client.hyperv();
        let machines = hyperv.machines().await.expect("machines");
        let [machine] = machines.as_slice() else {
            panic!("{machines:?}")
        };
        assert_eq!(
            (machine.id.as_str(), machine.name.as_str(), machine.state),
            (ID, "web <1>", 3)
        );

        let mut next = server.play(vec![job("4", "40"), job("7", "100")]);
        let mut seen = Vec::new();
        hyperv
            .request(machine, MachineAction::Start, |status| {
                seen.push((status.state, status.percent_complete, status.description.clone()));
                next(status);
            })
            .await
            .expect("start");
        assert_eq!(
            seen,
            [(3, 0), (4, 40), (7, 100)].map(|(state, percent)| (state, percent, "Working".to_owned()))
        );
        assert_eq!(*calls.lock().expect("lock"), ["RequestStateChange(2)"]);
    }
}

#[tokio::test]
async fn shutdown_of_the_system() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, repository(&calls)).await;
        let mut hyperv = client.hyperv();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        let failure = |result: Result<(), Error>| match result {
            Err(Error::Machine(error)) => error,
            other => panic!("{other:?}"),
        };

        assert_eq!(
            failure(hyperv.shut_down(&machine, false, "0").await),
            MachineError::NotRunning { state: OFF }
        );
        server.replace(system(ID, "web <1>", "2"));
        assert_eq!(
            failure(hyperv.shut_down(&machine, false, "0").await),
            MachineError::NoIntegrationServices
        );
        server
            .repository
            .lock()
            .expect("lock")
            .add(NAMESPACE, shutdown_component("12"));
        assert_eq!(
            failure(hyperv.restart(&machine, false, "0").await),
            MachineError::NoIntegrationServices
        );
        assert!(calls.lock().expect("lock").is_empty());

        server.replace(shutdown_component("2"));
        for (code, error) in [
            ("32780", MachineError::NotReady),
            ("32781", MachineError::Locked),
            ("32782", MachineError::ShuttingDown),
        ] {
            assert_eq!(failure(hyperv.shut_down(&machine, false, code).await), error);
        }
        let error = hyperv.restart(&machine, false, "32768").await.expect_err("failed");
        assert!(matches!(error, Error::Method { code: 32768, .. }), "{error}");
        calls.lock().expect("lock").clear();
        hyperv.shut_down(&machine, false, "0").await.expect("shut down");
        hyperv.restart(&machine, true, "0").await.expect("restart");
        assert_eq!(
            *calls.lock().expect("lock"),
            ["InitiateShutdown(false, 0)", "InitiateReboot(true, 0)"]
        );

        let error = hyperv
            .wait_for_state(&machine, OFF, Duration::from_millis(50))
            .await
            .expect_err("it runs");
        assert!(matches!(error, Error::Timeout(_)), "{error}");
        server.replace(system(ID, "web <1>", "3"));
        hyperv
            .wait_for_state(&machine, OFF, Duration::from_secs(20))
            .await
            .expect("off");
    }
}

#[tokio::test]
async fn a_server_without_a_restart() {
    for transport in TRANSPORTS {
        let mut repository = repository(&Calls::default());
        let members = [
            key("DeviceID"),
            key("SystemName"),
            method("InitiateShutdown", &[("Force", "boolean"), ("Reason", "string")]),
        ];
        let class = format!(r#"<CLASS NAME="Msvm_ShutdownComponent">{}</CLASS>"#, members.concat());
        repository.add_class(NAMESPACE, &class).expect("class");
        repository.add(NAMESPACE, shutdown_component("2"));
        repository.replace(NAMESPACE, system(ID, "web <1>", "2"));
        let (_server, mut client) = Server::start(transport, repository).await;
        let machine = client.hyperv().machines().await.expect("machines").remove(0);
        let error = client.hyperv().restart(&machine, false, "").await.expect_err("no");
        assert!(matches!(error, Error::Machine(MachineError::NoRestart)), "{error}");
    }
}

#[tokio::test]
async fn a_list_of_machines() {
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, repository(&Calls::default())).await;
        let mut hyperv = client.hyperv();
        let summaries = hyperv.summaries().await.expect("summaries");
        let [running, off] = summaries.as_slice() else {
            panic!("{summaries:?}")
        };
        assert_eq!((running.id.as_str(), running.name.as_str()), (ID, "web <1>"));
        assert_eq!(
            (running.state, running.processor_load, running.memory),
            (RUNNING, 7, 4096)
        );
        assert_eq!(
            (running.uptime, running.available_memory),
            (Duration::from_secs(3600), Some(-5))
        );
        assert_eq!(running.status, [2, 32768]);
        assert_eq!(running.status_descriptions, ["Operating normally", "Merging"]);
        assert_eq!((off.name.as_str(), off.state, off.uptime), ("db", OFF, Duration::ZERO));
        assert_eq!((off.available_memory, off.status.len()), (None, 0));

        let addresses = hyperv.addresses().await.expect("addresses");
        let mut expected = ["10.0.0.5", "fe80::1", "10.0.1.5"].map(|a| a.parse().expect("an address"));
        let mut found = addresses[ID].clone();
        expected.sort();
        found.sort();
        assert_eq!((addresses.len(), found.as_slice()), (1, expected.as_slice()));

        let machine = hyperv.machine(&ID.to_lowercase()).await.expect("machine");
        assert_eq!(machine.expect("a machine").name, "web <1>");
        assert!(hyperv.machine(OTHER).await.expect("machine").is_none());
        assert!(hyperv.machine("x' OR Name<>'").await.is_err());
    }
}

#[tokio::test]
async fn changes_of_machines() {
    for transport in TRANSPORTS {
        let (server, mut client) = Server::start(transport, repository(&Calls::default())).await;
        let change = |state: &str, previous: &str| {
            let machine = |state| Value::Instance(system(ID, "web <1>", state));
            let event = Instance::new("__InstanceModificationEvent", "")
                .with("TargetInstance", machine(state))
                .with("PreviousInstance", machine(previous));
            server.repository.lock().expect("lock").raise_event(NAMESPACE, event);
        };
        let mut hyperv = client.hyperv();
        let mut watch = hyperv.watch().await.expect("watch");
        let none = hyperv.next_changes(&mut watch, Duration::from_millis(100)).await;
        assert_eq!(none.expect("changes"), []);

        // The first is another property that changed.
        change("2", "2");
        change("4", "2");
        change("3", "4");
        let mut changes = Vec::new();
        while changes.len() < 2 {
            let next = hyperv.next_changes(&mut watch, Duration::from_secs(20)).await;
            changes.extend(next.expect("changes"));
        }
        let states: Vec<_> = changes.iter().map(|c| (c.previous_state, c.state)).collect();
        assert_eq!(states, [(RUNNING, 4), (4, OFF)]);
        assert_eq!((changes[0].id.as_str(), changes[0].name.as_str()), (ID, "web <1>"));
        assert!(!hyperv.machines().await.expect("machines").is_empty());
        hyperv.end_watch(watch).await.expect("end");
    }
}

#[tokio::test]
async fn a_failover_cluster() {
    const CLUSTER: &str = "root\\MSCluster";
    for transport in TRANSPORTS {
        let (server, mut client) = Server::start(transport, repository(&Calls::default())).await;
        assert_eq!(client.failover_cluster().await.expect("no feature"), None);

        {
            let mut repository = server.repository.lock().expect("lock");
            for (class, properties) in [
                ("MSCluster_Cluster", vec![key("Name"), property("Fqdn", "string")]),
                ("MSCluster_Node", vec![key("Name"), property("State", "uint32")]),
                (
                    "MSCluster_Resource",
                    vec![
                        key("Name"),
                        property("Type", "string"),
                        property("OwnerNode", "string"),
                        property("State", "uint32"),
                        r#"<PROPERTY NAME="PrivateProperties" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>MSCluster_Property</VALUE></QUALIFIER></PROPERTY>"#.to_owned(),
                    ],
                ),
                ("MSCluster_Property", vec![property("VmID", "string")]),
            ] {
                let class = format!(r#"<CLASS NAME="{class}">{}</CLASS>"#, properties.concat());
                repository.add_class(CLUSTER, &class).expect("class");
            }
        }
        assert_eq!(client.failover_cluster().await.expect("no cluster"), None);

        {
            let mut repository = server.repository.lock().expect("lock");
            let named = |class, name| Instance::new(class, "").with("Name", text(name));
            let cluster = named("MSCluster_Cluster", "PROD").with("Fqdn", text("prod.example.com"));
            repository.add(CLUSTER, cluster);
            for (name, state) in [("NODE1", "0"), ("NODE2", "1")] {
                repository.add(CLUSTER, named("MSCluster_Node", name).with("State", text(state)));
            }
            let private = Instance::new("MSCluster_Property", "").with("VmID", text(&ID.to_lowercase()));
            let machine = named("MSCluster_Resource", "Virtual Machine web")
                .with("Type", text("Virtual Machine"))
                .with("OwnerNode", text("NODE1"))
                .with("State", text("2"))
                .with("PrivateProperties", Value::Instance(private));
            repository.add(CLUSTER, machine);
            let disk = named("MSCluster_Resource", "Disk").with("Type", text("Physical Disk"));
            repository.add(CLUSTER, disk);
        }
        let cluster = client.failover_cluster().await.expect("cluster").expect("a cluster");
        assert_eq!(
            (cluster.name.as_str(), cluster.domain.as_str()),
            ("PROD", "example.com")
        );
        let nodes: Vec<_> = cluster.nodes.iter().map(|n| (n.name.as_str(), n.state)).collect();
        assert_eq!(nodes, [("NODE1", 0), ("NODE2", 1)]);
        let expected = ClusterMachine {
            id: ID.to_owned(),
            resource: "Virtual Machine web".to_owned(),
            node: "NODE1".to_owned(),
            state: 2,
        };
        assert_eq!(cluster.machines, [expected]);
    }
}

/// The clients of one transport have it too.
#[tokio::test]
async fn clients_of_one_transport() {
    let credentials = || Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let repository = || repository(&Calls::default());

    let server = WmiDcomServer::start(config(), repository()).await.expect("server");
    let dcom = DcomClient::new("127.0.0.1", credentials()).with_connector(server.connector());
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("connect");
    let mut hyperv = client.hyperv();
    let machine = hyperv.machines().await.expect("machines").remove(0);
    hyperv
        .delete_checkpoint(
            &hyperv.clone().checkpoints(&machine).await.expect("checkpoints")[0],
            false,
            |_| {},
        )
        .await
        .expect("delete");

    let server = WinRmServer::start(config(), repository()).await.expect("server");
    let address = format!("127.0.0.1:{}", server.address().port());
    let connector = WinRmConnector::http(&address, credentials());
    let mut client = connector.connect(NAMESPACE).await.expect("connect");
    let mut hyperv = client.hyperv();
    assert_eq!(hyperv.machines().await.expect("machines")[0].path, machine.path);
    assert_eq!(hyperv.state(&machine).await.expect("state"), OFF);
}

#[tokio::test]
async fn failed_and_cancelled_jobs() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, repository(&calls)).await;
        let machine = client.hyperv().machines().await.expect("machines").remove(0);
        let failed = job("10", "50")
            .with("ErrorCode", text("32779"))
            .with("ErrorDescription", text("No memory"));
        let error = client
            .hyperv()
            .request(&machine, MachineAction::Start, server.play(vec![failed]))
            .await
            .expect_err("failed");
        assert_eq!(error.to_string(), "No memory (state 10, error 32779)");
        assert!(matches!(&error, Error::Job(status) if status.error_code == 32779));

        server.replace(job("4", "0"));
        let arguments = [("RequestedState", CimValue::Uint16(2))];
        let mut jobs = client.jobs();
        let started = jobs
            .start(&machine.path, "RequestStateChange", &arguments)
            .await
            .expect("start");
        let path = started.job.expect("a job");
        assert_eq!(path, JOB);
        let limited = client
            .jobs()
            .with_limit(Duration::from_millis(300))
            .wait(&path, |_| {})
            .await;
        let error = limited.expect_err("it goes on");
        assert!(
            matches!(&error, Error::Timeout(message) if message.contains("J1")),
            "{error}"
        );
        let mut jobs = client.jobs();
        jobs.cancel(&path).await.expect("cancel");
        let error = jobs
            .wait(&path, server.play(vec![job("8", "0")]))
            .await
            .expect_err("cancelled");
        assert!(matches!(&error, Error::Job(status) if status.state == 8), "{error}");
        assert_eq!(
            calls.lock().expect("lock").last().expect("a call"),
            "RequestStateChange(4)"
        );
    }
}

#[tokio::test]
async fn checkpoints() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, repository(&calls)).await;
        let mut hyperv = client.hyperv();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        let checkpoints = hyperv.checkpoints(&machine).await.expect("checkpoints");
        let names: Vec<_> = checkpoints
            .iter()
            .map(|c| (c.id.as_str(), c.name.as_str(), c.parent.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("Microsoft:1", "before", None),
                ("Microsoft:2", "after", Some("Microsoft:1")),
            ]
        );
        assert_eq!((checkpoints[0].is_current, checkpoints[1].is_current), (true, false));
        assert_eq!(
            (checkpoints[0].kind.as_str(), checkpoints[0].is_automatic),
            ("Realized", false)
        );

        let created = hyperv
            .create_checkpoint(
                &machine,
                Some("new"),
                server.play(vec![
                    settings("Microsoft:3", "by Hyper-V", SNAPSHOT, Some("Microsoft:1")),
                    settings("Microsoft:0", "web <1>", REALIZED, Some("Microsoft:3")),
                    job("7", "100"),
                ]),
            )
            .await
            .expect("create");
        assert_eq!((created.id.as_str(), created.name.as_str()), ("Microsoft:3", "new"));
        assert!(created.is_current);
        assert_eq!(created.parent.as_deref(), Some("Microsoft:1"));
        let error = hyperv
            .apply_checkpoint(&checkpoints[0], |_| {})
            .await
            .expect_err("the machine runs");
        assert!(matches!(error, Error::Method { code: 32775, .. }), "{error}");
        hyperv
            .delete_checkpoint(&checkpoints[1], false, |_| {})
            .await
            .expect("delete");
        hyperv
            .delete_checkpoint(&checkpoints[0], true, |_| {})
            .await
            .expect("delete");
        hyperv
            .rename_checkpoint(&checkpoints[1], "a & b", |_| {})
            .await
            .expect("rename");
        let reference = |id| format!("Msvm_VirtualSystemSettingData.InstanceID=\"Microsoft:{id}\"");
        let calls = calls.lock().expect("lock");
        assert_eq!(
            [&calls[..1], &calls[2..5]].concat(),
            [
                format!(
                    "CreateSnapshot(Msvm_ComputerSystem.CreationClassName=\"Msvm_ComputerSystem\",Name=\"{ID}\", , 2)"
                ),
                format!("ApplySnapshot({})", reference(1)),
                format!("DestroySnapshot({})", reference(2)),
                format!("DestroySnapshotTree({})", reference(1)),
            ]
        );
        assert!(calls[1].contains("<VALUE>new</VALUE>") && calls[1].contains("<VALUE>Microsoft:3</VALUE>"));
        assert!(calls[5].starts_with("ModifySystemSettings(<INSTANCE CLASSNAME=\"Msvm_VirtualSystemSettingData\">"));
        assert!(
            calls[5].contains("<PROPERTY NAME=\"ElementName\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY>")
        );
        assert!(calls[5].contains("<VALUE>Microsoft:2</VALUE>"));
    }
}

#[tokio::test]
async fn kinds_and_tree_of_checkpoints() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, repository(&calls)).await;
        for (id, name, parent) in [
            ("Microsoft:3", "of after", Some("Microsoft:2")),
            ("Microsoft:4", "of before", Some("Microsoft:1")),
            ("Microsoft:5", "of a deleted one", Some("Microsoft:9")),
        ] {
            server.replace(settings(id, name, SNAPSHOT, parent));
        }
        let mut hyperv = client.hyperv();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        let checkpoints = hyperv.checkpoints(&machine).await.expect("checkpoints");
        let tree: Vec<_> = Checkpoint::tree(&checkpoints)
            .into_iter()
            .map(|(depth, checkpoint)| (depth, checkpoint.name.as_str()))
            .collect();
        let expected = [
            (0, "before"),
            (1, "after"),
            (2, "of after"),
            (1, "of before"),
            (0, "of a deleted one"),
        ];
        assert_eq!(tree, expected);

        let kind = hyperv.checkpoint_kind(&machine).await.expect("kind");
        assert_eq!(kind, Some(CheckpointKind::ProductionOrStandard));
        hyperv
            .set_checkpoint_kind(&machine, CheckpointKind::Standard, |_| {})
            .await
            .expect("a change");
        let calls = calls.lock().expect("lock");
        assert!(calls[0].contains("<VALUE>Microsoft:0</VALUE>"), "{calls:?}");
        assert!(calls[0].contains("<PROPERTY NAME=\"UserSnapshotType\" TYPE=\"uint16\"><VALUE>5</VALUE></PROPERTY>"));
    }
}

#[tokio::test]
async fn thumbnails() {
    assert_eq!(Thumbnail::size_for_envelope(512_000), (104, 78));
    assert_eq!(Thumbnail::size_for_envelope(0), (0, 0));
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, repository(&Calls::default())).await;
        let mut hyperv = client.hyperv();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        let picture = hyperv.thumbnail(&machine, 104, 78).await.expect("thumbnail");
        let picture = picture.expect("a picture");
        assert_eq!(picture.pixels.len(), 104 * 78 * 2);
        assert_eq!(
            picture.to_rgba()[..16],
            [255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 131, 129, 131, 255]
        );
        let large = hyperv.thumbnail(&machine, 160, 120).await;
        match transport {
            WmiTransport::WinRm => assert!(
                matches!(large, Err(Error::Machine(MachineError::PictureTooLarge))),
                "{large:?}"
            ),
            WmiTransport::Dcom => assert_eq!(large.expect("thumbnail").expect("a picture").pixels.len(), 38400),
        }
    }
}
