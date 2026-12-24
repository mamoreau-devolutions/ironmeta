//! What administers a file server, against ironwmi-server, over DCOM and WinRM.

use std::sync::Arc;

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};
use ironwmi_tokio::{
    DfsChanges, DfsKind, DfsPriority, DfsSettings, DfsTargetChanges, Error, NewDfsFolder, NewDfsNamespace,
    ReplicatedFolderState, ReplicationConnectionState, ReplicationServiceState,
};

use super::classes::*;
use super::transports::*;

/// A class, its properties, and its methods with their inputs.
type Declared<'a> = (&'static str, &'a [&'a str], &'a [(&'static str, &'a [&'a str])]);

const DFSN: &str = "root\\Microsoft\\Windows\\DFSN";
const DFSR: &str = "root\\MicrosoftDFS";
const NAMESPACE: &str = "\\\\contoso.com\\public";
const FOLDER: &str = "\\\\contoso.com\\public\\tools\\new";

fn object(class: &str, properties: &[(&str, &str)]) -> Instance {
    let with = |object: Instance, (name, value): &(&str, &str)| object.with(*name, text(value));
    properties.iter().fold(Instance::new(class, ""), with)
}

fn dfs_namespace() -> Instance {
    let properties = [
        ("NamespacePath", NAMESPACE),
        ("Flags", "44"),
        ("State", "4"),
        ("TimeToLive", "300"),
        ("Type", "2"),
    ];
    let administrators = vec![text("CONTOSO\\Domain Admins"), text("NT AUTHORITY\\SYSTEM")];
    object("MSFT_DFSNamespace", &properties).with("GrantAdminAccess", Value::Array(administrators))
}

fn dfs_folder() -> Instance {
    let properties = [
        ("NamespacePath", FOLDER),
        ("Description", "Tools"),
        ("Flags", "1"),
        ("State", "3"),
        ("TimeToLive", "1800"),
    ];
    object("MSFT_DfsNamespaceFolder", &properties)
}

fn dfs_target(class: &str, path: &str, target: &str, priority: &str) -> Instance {
    let properties = [
        ("NamespacePath", path),
        ("TargetPath", target),
        ("State", "4"),
        ("ReferralPriorityClass", priority),
        ("ReferralPriorityRank", "1"),
    ];
    object(class, &properties)
}

/// Its methods give no `ReturnValue`, as those of Windows.
fn dfs_server(calls: &Calls) -> Repository {
    let mut repository = repository();
    let link = [
        "*NamespacePath:string",
        "Description:string",
        "Flags:uint32",
        "State:uint32",
        "TimeToLive:uint32",
    ];
    let target = [
        "*NamespacePath:string",
        "*TargetPath:string",
        "ReferralPriorityClass:sint32",
        "ReferralPriorityRank:uint32",
        "State:uint32",
    ];
    let root = [&link[..], &["GrantAdminAccess:string[]", "Type:uint32"]].concat();
    let access = ["*AccountName:string", "*NamespacePath:string", "AccessType:uint32"];
    let classes: [Declared<'_>; 5] = [
        (
            "MSFT_DFSNamespace",
            &root,
            &[
                (
                    "GetNamespaces",
                    &["Domain:string", "NamespaceRoot:string", "Server:string"],
                ),
                (
                    "NewNamespace",
                    &[
                        "NamespaceRoot:string",
                        "NamespaceRootTarget:string",
                        "Type:uint32",
                        "Flags:uint32",
                        "Description:string",
                        "State:uint32",
                        "TimeToLive:uint32",
                    ],
                ),
                (
                    "SetNamespace",
                    &[
                        "NamespaceRoot:string",
                        "Flags:uint32",
                        "Description:string",
                        "State:uint32",
                        "TimeToLive:uint32",
                        "GrantAdminAccess:string[]",
                        "RevokeAdminAccess:string[]",
                    ],
                ),
                ("RemoveNamespace", &["NamespaceRoot:string"]),
            ],
        ),
        (
            "MSFT_DfsNamespaceFolder",
            &link,
            &[
                ("GetNamespaceFolder", &["NamespacePath:string"]),
                (
                    "NewNamespaceFolder",
                    &[
                        "NamespacePath:string",
                        "Flags:uint32",
                        "State:uint32",
                        "TimeToLive:uint32",
                        "Description:string",
                        "TargetPath:string",
                        "TargetState:uint32",
                    ],
                ),
                (
                    "SetNamespaceFolder",
                    &[
                        "NamespacePath:string",
                        "Flags:uint32",
                        "State:uint32",
                        "TimeToLive:uint32",
                        "Description:string",
                    ],
                ),
                ("RemoveNamespaceFolder", &["NamespacePath:string"]),
                (
                    "MoveNamespaceFolder",
                    &["NamespacePath:string", "NewNamespacePath:string"],
                ),
            ],
        ),
        (
            "MSFT_DfsNamespaceRootTarget",
            &target,
            &[
                (
                    "GetNamespaceRootTarget",
                    &["NamespaceRoot:string", "RootTargetPath:string"],
                ),
                (
                    "AddNamespaceRootTarget",
                    &[
                        "NamespaceRoot:string",
                        "RootTargetPath:string",
                        "State:uint32",
                        "ReferralPriorityClass:sint32",
                        "ReferralPriorityRank:uint32",
                    ],
                ),
                (
                    "SetNamespaceRootTarget",
                    &[
                        "NamespaceRoot:string",
                        "RootTargetPath:string",
                        "State:uint32",
                        "ReferralPriorityClass:sint32",
                        "ReferralPriorityRank:uint32",
                    ],
                ),
                (
                    "RemoveNamespaceRootTarget",
                    &["NamespaceRoot:string", "RootTargetPath:string"],
                ),
            ],
        ),
        (
            "MSFT_DfsNamespaceFolderTarget",
            &target,
            &[
                (
                    "GetNamespaceFolderTarget",
                    &["NamespacePath:string", "TargetPath:string"],
                ),
                (
                    "AddNamespaceFolderTarget",
                    &[
                        "NamespacePath:string",
                        "TargetPath:string",
                        "State:uint32",
                        "ReferralPriorityClass:sint32",
                        "ReferralPriorityRank:uint32",
                    ],
                ),
                (
                    "SetNamespaceFolderTarget",
                    &[
                        "NamespacePath:string",
                        "TargetPath:string",
                        "State:uint32",
                        "ReferralPriorityClass:sint32",
                        "ReferralPriorityRank:uint32",
                    ],
                ),
                (
                    "RemoveNamespaceFolderTarget",
                    &["NamespacePath:string", "TargetPath:string"],
                ),
            ],
        ),
        (
            "MSFT_DfsNamespaceAccess",
            &access,
            &[
                ("GetNamespaceAccessRights", &["NamespacePath:string"]),
                (
                    "GrantNamespaceAccessRights",
                    &["NamespacePath:string", "AccountName:string[]", "AccessType:uint32"],
                ),
                (
                    "RevokeNamespaceAccessRights",
                    &["NamespacePath:string", "AccountName:string[]", "AccessType:uint32"],
                ),
                (
                    "RemoveNamespaceAccessRights",
                    &["NamespacePath:string", "AccountName:string[]", "AccessType:uint32"],
                ),
            ],
        ),
    ];
    for (class, properties, methods) in classes {
        let output = format!("cmdletOutput:string<{class}>[]");
        let declared: Vec<_> = methods
            .iter()
            .map(|(name, inputs)| method(name, true, inputs, &[&output]))
            .collect();
        add_class(&mut repository, DFSN, class, properties, &declared);
        for (method, _) in methods {
            let calls = Arc::clone(calls);
            let method = *method;
            repository.on_method(
                DFSN,
                class,
                method,
                Box::new(move |target, input| {
                    assert!(target.is_none());
                    record(&calls, class, method, input);
                    let given = match class {
                        "MSFT_DFSNamespace" => vec![dfs_namespace()],
                        "MSFT_DfsNamespaceFolder" => vec![dfs_folder()],
                        "MSFT_DfsNamespaceRootTarget" => vec![dfs_target(class, NAMESPACE, "\\\\dc1\\public", "0")],
                        "MSFT_DfsNamespaceFolderTarget" => vec![
                            dfs_target(class, FOLDER, "\\\\srv1\\tools", "1"),
                            dfs_target(class, FOLDER, "\\\\srv2\\tools", "4"),
                        ],
                        _ => vec![object(class, &[("AccountName", "CONTOSO\\eve"), ("AccessType", "1")])],
                    };
                    let given = given.into_iter().map(Value::Instance).collect();
                    Ok(vec![("cmdletOutput".to_owned(), Value::Array(given))])
                }),
            );
        }
    }
    repository.add(DFSN, dfs_namespace());
    repository
}

#[tokio::test(flavor = "multi_thread")]
async fn dfs_namespaces() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, dfs_server(&calls)).await;
        let mut dfs = client.dfs_namespaces();
        let namespace = dfs.list().await.expect("list").remove(0);
        assert_eq!(
            (namespace.path.as_str(), namespace.kind),
            (NAMESPACE, DfsKind::DomainV2)
        );
        assert!(namespace.is_online && namespace.time_to_live == 300);
        assert_eq!(namespace.administrators.len(), 2);
        let settings = DfsSettings {
            fails_back: true,
            uses_site_cost: true,
            hides_unreadable: true,
            ..DfsSettings::default()
        };
        assert_eq!(namespace.settings, settings);
        assert_eq!(dfs.named(NAMESPACE).await.expect("named").path, NAMESPACE);
        assert_eq!(dfs.of_domain("contoso.com").await.expect("of a domain").len(), 1);

        let folder = dfs.folders(&namespace).await.expect("folders").remove(0);
        assert_eq!((folder.path.as_str(), folder.description.as_str()), (FOLDER, "Tools"));
        assert!(!folder.is_online && folder.settings.is_in_site_only);
        let root = dfs.targets(&namespace).await.expect("targets").remove(0);
        assert_eq!(
            (root.path.as_str(), root.priority),
            ("\\\\dc1\\public", DfsPriority::Normal)
        );
        let targets = dfs.folder_targets(&folder).await.expect("targets");
        let targets: Vec<_> = targets.iter().map(|t| (t.path.as_str(), t.priority, t.rank)).collect();
        assert_eq!(
            targets,
            [
                ("\\\\srv1\\tools", DfsPriority::First, 1),
                ("\\\\srv2\\tools", DfsPriority::Last, 1)
            ]
        );
        assert_eq!(dfs.access(&folder).await.expect("access"), ["CONTOSO\\eve"]);
        assert_eq!(
            *calls.lock().expect("lock"),
            [
                format!("MSFT_DFSNamespace GetNamespaces NamespaceRoot={NAMESPACE}"),
                "MSFT_DFSNamespace GetNamespaces Domain=contoso.com".to_owned(),
                format!("MSFT_DfsNamespaceFolder GetNamespaceFolder NamespacePath={NAMESPACE}\\*"),
                format!("MSFT_DfsNamespaceRootTarget GetNamespaceRootTarget NamespaceRoot={NAMESPACE}"),
                format!("MSFT_DfsNamespaceFolderTarget GetNamespaceFolderTarget NamespacePath={FOLDER}"),
                format!("MSFT_DfsNamespaceAccess GetNamespaceAccessRights NamespacePath={FOLDER}"),
            ]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dfs_namespace_changes() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, dfs_server(&calls)).await;
        let mut dfs = client.dfs_namespaces();
        let mut wanted = NewDfsNamespace::new(NAMESPACE, "\\\\dc1\\public");
        wanted.settings.hides_unreadable = true;
        wanted.time_to_live = Some(600);
        let namespace = dfs.create(&wanted).await.expect("create");
        assert_eq!(namespace.path, NAMESPACE);
        let wanted = NewDfsFolder {
            path: FOLDER.to_owned(),
            target: "\\\\srv1\\tools".to_owned(),
            description: "Tools".to_owned(),
            // A folder has only the first.
            settings: DfsSettings {
                fails_back: true,
                uses_site_cost: true,
                ..DfsSettings::default()
            },
            time_to_live: None,
        };
        let folder = dfs.create_folder(&wanted).await.expect("create a folder");
        assert_eq!(folder.path, FOLDER);
        let root = dfs.targets(&namespace).await.expect("targets").remove(0);
        let target = dfs.folder_targets(&folder).await.expect("targets").remove(0);
        calls.lock().expect("lock").drain(1..2);
        calls.lock().expect("lock").truncate(2);

        let accounts = ["CONTOSO\\eve".to_owned(), "CONTOSO\\bob".to_owned()];
        let changes = DfsChanges {
            description: Some(String::new()),
            is_online: Some(false),
            settings: Some(DfsSettings::default()),
            ..DfsChanges::default()
        };
        dfs.change(&namespace, &changes).await.expect("change");
        dfs.change(&namespace, &DfsChanges::default()).await.expect("nothing");
        dfs.grant_administration(&namespace, &accounts).await.expect("grant");
        dfs.revoke_administration(&namespace, &accounts[..1])
            .await
            .expect("revoke");
        dfs.change_folder(&folder, &changes).await.expect("change a folder");
        dfs.move_folder(&folder, &format!("{NAMESPACE}\\old"))
            .await
            .expect("move");
        let last = DfsTargetChanges {
            is_online: Some(true),
            priority: Some(DfsPriority::Last),
            rank: Some(3),
        };
        let none = DfsTargetChanges::default();
        dfs.add_target(&namespace, "\\\\dc2\\public", &none).await.expect("add");
        dfs.change_target(&root, &last).await.expect("change a target");
        dfs.remove_target(&root).await.expect("remove a target");
        dfs.add_folder_target(&folder, "\\\\srv3\\tools", &last)
            .await
            .expect("add");
        dfs.change_target(&target, &last).await.expect("change a target");
        dfs.change_target(&target, &none).await.expect("nothing");
        dfs.remove_target(&target).await.expect("remove a target");
        dfs.grant_access(&folder, &accounts).await.expect("grant");
        dfs.refuse_access(&folder, &accounts[..1]).await.expect("refuse");
        dfs.remove_access(&folder, &accounts[..1]).await.expect("remove access");
        dfs.remove_folder(&folder).await.expect("remove a folder");
        dfs.remove_with_folders(&namespace).await.expect("remove");
        let calls = calls.lock().expect("lock");
        let calls: Vec<_> = calls
            .iter()
            .map(|call| call.split_once(' ').expect("a class").1)
            .collect();
        assert_eq!(calls, DFS_CHANGES);
    }
}

/// The calls of the test, without their classes.
const DFS_CHANGES: [&str; 18] = [
    r"NewNamespace Description= Flags=32 NamespaceRoot=\\contoso.com\public NamespaceRootTarget=\\dc1\public TimeToLive=600 Type=2",
    r"NewNamespaceFolder Description=Tools Flags=8 NamespacePath=\\contoso.com\public\tools\new TargetPath=\\srv1\tools",
    r"SetNamespace Description= Flags=0 NamespaceRoot=\\contoso.com\public State=3",
    r"SetNamespace GrantAdminAccess=CONTOSO\eve+CONTOSO\bob NamespaceRoot=\\contoso.com\public",
    r"SetNamespace NamespaceRoot=\\contoso.com\public RevokeAdminAccess=CONTOSO\eve",
    r"SetNamespaceFolder Description= Flags=0 NamespacePath=\\contoso.com\public\tools\new State=3",
    r"MoveNamespaceFolder NamespacePath=\\contoso.com\public\tools\new NewNamespacePath=\\contoso.com\public\old",
    r"AddNamespaceRootTarget NamespaceRoot=\\contoso.com\public RootTargetPath=\\dc2\public",
    r"SetNamespaceRootTarget NamespaceRoot=\\contoso.com\public ReferralPriorityClass=4 ReferralPriorityRank=3 RootTargetPath=\\dc1\public State=4",
    r"RemoveNamespaceRootTarget NamespaceRoot=\\contoso.com\public RootTargetPath=\\dc1\public",
    r"AddNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new ReferralPriorityClass=4 ReferralPriorityRank=3 State=4 TargetPath=\\srv3\tools",
    r"SetNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new ReferralPriorityClass=4 ReferralPriorityRank=3 State=4 TargetPath=\\srv1\tools",
    r"RemoveNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new TargetPath=\\srv1\tools",
    r"GrantNamespaceAccessRights AccountName=CONTOSO\eve+CONTOSO\bob NamespacePath=\\contoso.com\public\tools\new",
    r"RevokeNamespaceAccessRights AccountName=CONTOSO\eve NamespacePath=\\contoso.com\public\tools\new",
    r"RemoveNamespaceAccessRights AccountName=CONTOSO\eve NamespacePath=\\contoso.com\public\tools\new",
    r"RemoveNamespaceFolder NamespacePath=\\contoso.com\public\tools\new",
    r"RemoveNamespace NamespaceRoot=\\contoso.com\public",
];

fn replication_server(calls: &Calls) -> Repository {
    let mut repository = repository();
    let vector = ["VersionVector:string"];
    let on_folder = [
        method("GetVersionVector", false, &[], &vector),
        method("CleanupConflictDirectory", false, &[], &[]),
        method(
            "GetOutboundBacklogFileCount",
            false,
            &vector,
            &["BacklogFileCount:uint32", "IdRecordIndex:uint32"],
        ),
        method(
            "GetOutboundBacklogFileIdRecords",
            false,
            &vector,
            &["BacklogIdRecords:string<DfsrIdRecordInfo>[]", "IdRecordIndex:uint32"],
        ),
    ];
    let classes: [(&str, &[&str], &[String]); 9] = [
        (
            "DfsrConfig",
            &["*Name:string"],
            &[method("PollDsNow", true, &["DcDnsName:string"], &[])],
        ),
        (
            "DfsrInfo",
            &["State:uint8", "ServiceStartTime:datetime", "LastErrorCode:uint32"],
            &[],
        ),
        (
            "DfsrReplicationGroupConfig",
            &[
                "*ReplicationGroupGuid:string",
                "ReplicationGroupName:string",
                "Description:string",
                "ReplicationGroupType:uint32",
                "ReplicationGroupDn:string",
            ],
            &[],
        ),
        (
            "DfsrLocalMemberConfig",
            &[
                "*MemberGuid:string",
                "ReplicationGroupGuid:string",
                "MemberName:string",
                "MemberDns:string",
                "MemberDn:string",
            ],
            &[],
        ),
        (
            "DfsrReplicatedFolderConfig",
            &[
                "*ReplicatedFolderGuid:string",
                "ReplicationGroupGuid:string",
                "ReplicatedFolderName:string",
                "RootPath:string",
                "StagingSizeInMb:uint32",
                "FileFilter:string",
                "Enabled:boolean",
                "ReadOnly:boolean",
                "IsPrimary:boolean",
            ],
            &[],
        ),
        (
            "DfsrReplicatedFolderInfo",
            &[
                "*ReplicatedFolderGuid:string",
                "State:uint8",
                "CurrentStageSizeInMb:uint32",
                "LastErrorCode:uint32",
            ],
            &on_folder,
        ),
        (
            "DfsrConnectionConfig",
            &[
                "*ConnectionGuid:string",
                "ReplicationGroupGuid:string",
                "PartnerName:string",
                "PartnerDns:string",
                "Inbound:boolean",
                "Enabled:boolean",
            ],
            &[],
        ),
        (
            "DfsrConnectionInfo",
            &[
                "*ConnectionGuid:string",
                "State:uint32",
                "LastSuccessfulSyncTime:datetime",
                "LastErrorCode:uint32",
            ],
            &[method(
                "ForceReplication",
                false,
                &["Mode:uint32", "DurationInMin:uint32", "Bandwidth:uint32"],
                &[],
            )],
        ),
        (
            "DfsrIdRecordInfo",
            &[
                "*Uid:string",
                "FileName:string",
                "FullPathName:string",
                "UpdateTime:datetime",
            ],
            &[],
        ),
    ];
    for (class, properties, methods) in classes {
        add_class(&mut repository, DFSR, class, properties, methods);
    }
    let time = "20261224120000.000000+000";
    for object in [
        object(
            "DfsrInfo",
            &[("State", "1"), ("ServiceStartTime", time), ("LastErrorCode", "0")],
        ),
        object(
            "DfsrReplicationGroupConfig",
            &[
                ("ReplicationGroupGuid", "G1"),
                ("ReplicationGroupName", "Tools"),
                ("ReplicationGroupType", "0"),
                ("ReplicationGroupDn", "CN=Tools"),
            ],
        ),
        object(
            "DfsrLocalMemberConfig",
            &[
                ("MemberGuid", "M1"),
                ("ReplicationGroupGuid", "G1"),
                ("MemberName", "SRV1"),
            ],
        ),
        object(
            "DfsrReplicatedFolderConfig",
            &[
                ("ReplicatedFolderGuid", "f1"),
                ("ReplicationGroupGuid", "G1"),
                ("ReplicatedFolderName", "tools"),
                ("RootPath", "D:\\Tools"),
                ("StagingSizeInMb", "4096"),
                ("Enabled", "true"),
                ("ReadOnly", "true"),
            ],
        ),
        object(
            "DfsrReplicatedFolderConfig",
            &[
                ("ReplicatedFolderGuid", "F2"),
                ("ReplicatedFolderName", "off"),
                ("Enabled", "false"),
            ],
        ),
        object(
            "DfsrReplicatedFolderInfo",
            &[
                ("ReplicatedFolderGuid", "F1"),
                ("State", "2"),
                ("CurrentStageSizeInMb", "12"),
                ("LastErrorCode", "5"),
            ],
        ),
        object(
            "DfsrConnectionConfig",
            &[
                ("ConnectionGuid", "C1"),
                ("PartnerName", "SRV2"),
                ("Inbound", "true"),
                ("Enabled", "true"),
            ],
        ),
        object(
            "DfsrConnectionInfo",
            &[
                ("ConnectionGuid", "C1"),
                ("State", "1"),
                ("LastSuccessfulSyncTime", time),
            ],
        ),
    ] {
        repository.add(DFSR, object);
    }
    for (class, method, key) in [
        ("DfsrConfig", "PollDsNow", None),
        ("DfsrConnectionInfo", "ForceReplication", Some("ConnectionGuid")),
        (
            "DfsrReplicatedFolderInfo",
            "CleanupConflictDirectory",
            Some("ReplicatedFolderGuid"),
        ),
    ] {
        let calls = Arc::clone(calls);
        repository.on_method(
            DFSR,
            class,
            method,
            Box::new(move |target, input| {
                let id = key.map(|key| target.and_then(|object| object.text(key)).expect("the object"));
                record(&calls, id.unwrap_or(class), method, input);
                Ok(vec![("ReturnValue".to_owned(), text("0"))])
            }),
        );
    }
    for method in [
        "GetVersionVector",
        "GetOutboundBacklogFileCount",
        "GetOutboundBacklogFileIdRecords",
    ] {
        let calls = Arc::clone(calls);
        repository.on_method(
            DFSR,
            "DfsrReplicatedFolderInfo",
            method,
            Box::new(move |target, input| {
                let id = target.and_then(|object| object.text("ReplicatedFolderGuid"));
                record(&calls, id.expect("the object"), method, input);
                let output = match method {
                    "GetVersionVector" => ("VersionVector", text("v1")),
                    "GetOutboundBacklogFileCount" => ("BacklogFileCount", text("250")),
                    _ => {
                        let file = object(
                            "DfsrIdRecordInfo",
                            &[
                                ("FileName", "a.txt"),
                                ("FullPathName", "D:\\Tools\\a.txt"),
                                ("UpdateTime", time),
                            ],
                        );
                        ("BacklogIdRecords", Value::Array(vec![Value::Instance(file)]))
                    }
                };
                let value = ("ReturnValue".to_owned(), text("0"));
                Ok(vec![value, (output.0.to_owned(), output.1)])
            }),
        );
    }
    repository
}

#[tokio::test(flavor = "multi_thread")]
async fn replication() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, replication_server(&calls)).await;
        let mut replication = client.replication();
        let service = replication.service().await.expect("service").expect("running");
        assert_eq!(service.state, ReplicationServiceState::Running);
        assert!(service.started.is_some() && service.last_poll.is_none());
        let group = replication.groups().await.expect("groups").remove(0);
        assert_eq!((group.name.as_str(), group.is_sysvol), ("Tools", false));
        let member = replication.members().await.expect("members").remove(0);
        assert_eq!((member.group_id, member.name), (group.id, "SRV1".to_owned()));
        let connection = replication.connections().await.expect("connections").remove(0);
        assert_eq!(connection.state, Some(ReplicationConnectionState::Online));
        assert!(connection.is_inbound && connection.partner == "SRV2" && connection.last_success.is_some());

        let folders = replication.folders().await.expect("folders");
        let [folder, off] = folders.as_slice() else {
            panic!("{folders:?}");
        };
        assert_eq!(
            (folder.state, folder.staging_use, folder.error),
            (Some(ReplicatedFolderState::InitialSync), 12, 5)
        );
        assert!(folder.is_enabled && folder.is_read_only && !folder.is_primary);
        assert_eq!((off.state, &off.path), (None, &None));
        let vector = replication.version_vector(folder).await.expect("version vector");
        assert_eq!(replication.backlog(folder, &vector).await.expect("backlog"), 250);
        let files = replication.backlog_files(folder, &vector).await.expect("files");
        assert_eq!((files.len(), files[0].path.as_str()), (1, "D:\\Tools\\a.txt"));
        assert!(matches!(replication.version_vector(off).await, Err(Error::Wmi(_))));

        let controller = Some("dc1.contoso.com");
        replication.read_configuration(controller).await.expect("read");
        replication.replicate_now(&connection, 60).await.expect("replicate");
        replication.pause(&connection, 5).await.expect("pause");
        replication.follow_schedule(&connection).await.expect("follow");
        replication.delete_conflict_files(folder).await.expect("clean up");
        assert_eq!(
            *calls.lock().expect("lock"),
            [
                "F1 GetVersionVector",
                "F1 GetOutboundBacklogFileCount VersionVector=v1",
                "F1 GetOutboundBacklogFileIdRecords VersionVector=v1",
                "DfsrConfig PollDsNow DcDnsName=dc1.contoso.com",
                "C1 ForceReplication Bandwidth=15 DurationInMin=60 Mode=2",
                "C1 ForceReplication Bandwidth=15 DurationInMin=5 Mode=3",
                "C1 ForceReplication Bandwidth=15 DurationInMin=0 Mode=1",
                "F1 CleanupConflictDirectory",
            ]
        );
    }
}
