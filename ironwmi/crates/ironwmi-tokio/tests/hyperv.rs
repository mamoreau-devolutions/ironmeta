//! Jobs, and the virtual machines of Hyper-V, against ironwmi-server's DCOM side. The classes have the members that
//! Hyper-V gives them, of which only those that the client uses are here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WmiDcomServer};
use ironwmi_tokio::connector::Login;
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{
    AuthPackage, Credentials, DcomClient, Error, JobStatus, MachineAction, MachineError, OFF, WmiClient,
};

const NAMESPACE: &str = "root\\virtualization\\v2";
const ID: &str = "5E8D3A5C-2B8F-4D8E-9A41-3C6D0A7B1F20";
const JOB: &str = "Msvm_ConcreteJob.InstanceID=\"J1\"";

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

async fn server(calls: &Calls) -> WmiDcomServer {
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
                r#"<PROPERTY.REFERENCE NAME="Parent"></PROPERTY.REFERENCE>"#.to_owned(),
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
    repository.add(NAMESPACE, system("HOST", "HOST", "2"));
    repository.add(NAMESPACE, system(ID, "web <1>", "3"));
    let settings = |id: &str, label: &str, kind: &str, parent: Option<&str>| {
        let settings = Instance::new("Msvm_VirtualSystemSettingData", "")
            .with("InstanceID", text(id))
            .with("ElementName", text(label))
            .with("VirtualSystemIdentifier", text(ID))
            .with("VirtualSystemType", text(kind));
        match parent {
            Some(id) => settings.with(
                "Parent",
                text(&format!("Msvm_VirtualSystemSettingData.InstanceID=\"{id}\"")),
            ),
            None => settings,
        }
    };
    let snapshot = "Microsoft:Hyper-V:Snapshot:Realized";
    repository.add(
        NAMESPACE,
        settings("Microsoft:0", "web <1>", "Microsoft:Hyper-V:System:Realized", None),
    );
    repository.add(NAMESPACE, settings("Microsoft:1", "before", snapshot, None));
    repository.add(
        NAMESPACE,
        settings("Microsoft:2", "after", snapshot, Some("Microsoft:1")),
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
                    output.push(("Job".to_owned(), text(&format!("\\\\SRV\\{NAMESPACE}:{JOB}"))));
                }
                Ok(output)
            }),
        );
    }
    repository.add(NAMESPACE, job("3", "0"));
    WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server")
}

async fn connect(server: &WmiDcomServer) -> WmiClient {
    let credentials = Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
    let dcom = DcomClient::new("127.0.0.1", credentials).with_connector(server.connector());
    WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("connect")
}

/// Takes the job of the server to its next state each time the client has seen one.
fn play(server: &WmiDcomServer, states: Vec<Instance>) -> impl FnMut(&JobStatus) + use<> {
    let repository = server.repository();
    let mut states = states.into_iter();
    move |_| {
        if let Some(next) = states.next() {
            repository.lock().expect("lock").replace(NAMESPACE, next);
        }
    }
}

#[tokio::test]
async fn machines() {
    let calls = Calls::default();
    let server = server(&calls).await;
    let client = connect(&server).await;
    let hyperv = client.hyperv();
    let machines = hyperv.machines().await.expect("machines");
    let [machine] = machines.as_slice() else {
        panic!("{machines:?}")
    };
    assert_eq!(
        (machine.id.as_str(), machine.name.as_str(), machine.state),
        (ID, "web <1>", 3)
    );

    let mut next = play(&server, vec![job("4", "40"), job("7", "100")]);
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

#[tokio::test]
async fn shutdown_of_the_system() {
    let calls = Calls::default();
    let server = server(&calls).await;
    let client = connect(&server).await;
    let repository = server.repository();
    let hyperv = client.hyperv();
    let machine = hyperv.machines().await.expect("machines").remove(0);
    let failure = |result: Result<(), Error>| match result {
        Err(Error::Machine(error)) => error,
        other => panic!("{other:?}"),
    };

    assert_eq!(
        failure(hyperv.shut_down(&machine, false, "0").await),
        MachineError::NotRunning { state: OFF }
    );
    let replace = |instance| repository.lock().expect("lock").replace(NAMESPACE, instance);
    replace(system(ID, "web <1>", "2"));
    assert_eq!(
        failure(hyperv.shut_down(&machine, false, "0").await),
        MachineError::NoIntegrationServices
    );
    repository
        .lock()
        .expect("lock")
        .add(NAMESPACE, shutdown_component("12"));
    assert_eq!(
        failure(hyperv.restart(&machine, false, "0").await),
        MachineError::NoIntegrationServices
    );
    assert!(calls.lock().expect("lock").is_empty());

    replace(shutdown_component("2"));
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
    replace(system(ID, "web <1>", "3"));
    hyperv
        .wait_for_state(&machine, OFF, Duration::from_secs(20))
        .await
        .expect("off");
}

#[tokio::test]
async fn a_server_without_a_restart() {
    let server = server(&Calls::default()).await;
    {
        let repository = server.repository();
        let mut repository = repository.lock().expect("lock");
        let members = [
            key("DeviceID"),
            key("SystemName"),
            method("InitiateShutdown", &[("Force", "boolean"), ("Reason", "string")]),
        ];
        let class = format!(r#"<CLASS NAME="Msvm_ShutdownComponent">{}</CLASS>"#, members.concat());
        repository.add_class(NAMESPACE, &class).expect("class");
        repository.add(NAMESPACE, shutdown_component("2"));
        repository.replace(NAMESPACE, system(ID, "web <1>", "2"));
    }
    let client = connect(&server).await;
    let machine = client.hyperv().machines().await.expect("machines").remove(0);
    let error = client.hyperv().restart(&machine, false, "").await.expect_err("no");
    assert!(matches!(error, Error::Machine(MachineError::NoRestart)), "{error}");
}

#[tokio::test]
async fn failed_and_cancelled_jobs() {
    let calls = Calls::default();
    let server = server(&calls).await;
    let client = connect(&server).await;
    let machine = client.hyperv().machines().await.expect("machines").remove(0);
    let failed = job("10", "50")
        .with("ErrorCode", text("32779"))
        .with("ErrorDescription", text("No memory"));
    let error = client
        .hyperv()
        .request(&machine, MachineAction::Start, play(&server, vec![failed]))
        .await
        .expect_err("failed");
    assert_eq!(error.to_string(), "No memory (state 10, error 32779)");
    assert!(matches!(&error, Error::Job(status) if status.error_code == 32779));

    server
        .repository()
        .lock()
        .expect("lock")
        .replace(NAMESPACE, job("4", "0"));
    let arguments = [("RequestedState", CimValue::Uint16(2))];
    let started = client
        .start_method(&machine.path, "RequestStateChange", arguments)
        .await
        .expect("start");
    let path = started.job.expect("a job");
    assert_eq!(path, JOB);
    client.cancel_job(&path).await.expect("cancel");
    let error = client
        .wait_for_job(&path, play(&server, vec![job("8", "0")]))
        .await
        .expect_err("cancelled");
    assert!(matches!(&error, Error::Job(status) if status.state == 8), "{error}");
    assert_eq!(
        calls.lock().expect("lock").last().expect("a call"),
        "RequestStateChange(4)"
    );
}

#[tokio::test]
async fn checkpoints() {
    let calls = Calls::default();
    let server = server(&calls).await;
    let client = connect(&server).await;
    let hyperv = client.hyperv();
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

    hyperv
        .create_checkpoint(&machine, play(&server, vec![job("7", "100")]))
        .await
        .expect("create");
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
        calls[..4],
        [
            format!("CreateSnapshot(Msvm_ComputerSystem.CreationClassName=\"Msvm_ComputerSystem\",Name=\"{ID}\", , 2)"),
            format!("ApplySnapshot({})", reference(1)),
            format!("DestroySnapshot({})", reference(2)),
            format!("DestroySnapshotTree({})", reference(1)),
        ]
    );
    assert!(calls[4].starts_with("ModifySystemSettings(<INSTANCE CLASSNAME=\"Msvm_VirtualSystemSettingData\">"));
    assert!(calls[4].contains("<PROPERTY NAME=\"ElementName\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY>"));
    assert!(calls[4].contains("<VALUE>Microsoft:2</VALUE>"));
}
