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

#[path = "common/hyperv.rs"]
mod common;

use common::*;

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

/// Compiles: the helper runs in tasks of any thread.
#[expect(dead_code, reason = "only its types matter")]
fn runs_on_any_thread(client: &'static WmiClient, winrm: &'static mut ironwmi_tokio::WinRmClient) {
    tokio::spawn(async {
        let mut hyperv = client.hyperv();
        let machines = hyperv.machines().await?;
        for machine in &machines {
            hyperv.request(machine, MachineAction::Start, |_| {}).await?;
            hyperv.wait_for_state(machine, RUNNING, Duration::from_secs(1)).await?;
        }
        let mut hyperv = winrm.hyperv();
        let mut watch = hyperv.watch().await?;
        hyperv.next_changes(&mut watch, Duration::ZERO).await?;
        hyperv.end_watch(watch).await
    });
}
