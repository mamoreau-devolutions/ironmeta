//! What administers a server, against ironwmi-server, over DCOM and WinRM. The classes have the members that Windows gives them,
//! of which only those that the client uses are here.

use std::sync::{Arc, Mutex};

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Reference, Value};
use ironwmi_tokio::{
    Error, FeatureKind, FeatureState, FormatOptions, NewLetter, NewPartition, NewShare, PartitionStyle, RestartReason,
    ServerFeature, ShareAccess, ShareChanges, ShareRight, StorageHealth,
};

#[path = "common/transports.rs"]
mod transports;

use transports::*;

const SMB: &str = "root\\Microsoft\\Windows\\SMB";

/// `name` or `*name`, a key, with its type, as `uint32`, `string[]`, `reference`, or `string<Class>` for an embedded object.
fn member(tag: &str, declaration: &str, more: &str) -> String {
    let (name, ty) = declaration.split_once(':').expect("name:type");
    let (name, mut qualifiers) = match name.strip_prefix('*') {
        Some(name) => (
            name,
            r#"<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#.to_owned(),
        ),
        None => (name, String::new()),
    };
    let (ty, array) = ty.strip_suffix("[]").map_or((ty, ""), |ty| (ty, ".ARRAY"));
    let ty = match ty.split_once('<') {
        Some((ty, class)) => {
            let class = class.trim_end_matches('>');
            qualifiers +=
                &format!(r#"<QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>{class}</VALUE></QUALIFIER>"#);
            ty
        }
        None => ty,
    };
    if ty == "reference" {
        return format!(r#"<{tag}.REFERENCE NAME="{name}">{qualifiers}{more}</{tag}.REFERENCE>"#);
    }
    format!(r#"<{tag}{array} NAME="{name}" TYPE="{ty}">{qualifiers}{more}</{tag}{array}>"#)
}

fn method(name: &str, is_static: bool, inputs: &[&str], outputs: &[&str]) -> String {
    let direction =
        |direction| format!(r#"<QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#);
    let inputs = inputs.iter().map(|p| member("PARAMETER", p, &direction("In")));
    let outputs = outputs.iter().map(|p| member("PARAMETER", p, &direction("Out")));
    let parameters: String = inputs.chain(outputs).collect();
    let is_static = if is_static { &direction("static") } else { "" };
    format!(r#"<METHOD NAME="{name}" TYPE="uint32">{is_static}{parameters}</METHOD>"#)
}

fn add_class(repository: &mut Repository, namespace: &str, name: &str, properties: &[&str], methods: &[String]) {
    let properties: String = properties.iter().map(|p| member("PROPERTY", p, "")).collect();
    let xml = format!(r#"<CLASS NAME="{name}">{properties}{}</CLASS>"#, methods.concat());
    repository.add_class(namespace, &xml).expect("class");
    let keys: Vec<_> = properties_keys(&xml);
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    repository.set_keys(namespace, name, &keys);
}

/// The names of the properties with the qualifier `key`.
fn properties_keys(xml: &str) -> Vec<String> {
    let (_, class) = xml.split_once('>').expect("class");
    let keys = class.split("<PROPERTY").filter(|p| p.contains(r#"NAME="key""#));
    let name = |p: &str| Some(p.split_once("NAME=\"")?.1.split_once('"')?.0.to_owned());
    keys.filter_map(name).collect()
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn texts(input: &Instance, name: &str) -> String {
    match input.get(name) {
        Some(Value::Array(items)) => {
            let item = |item: &Value| match item {
                Value::Text(text) => text.clone(),
                other => panic!("{other:?}"),
            };
            items.iter().map(item).collect::<Vec<_>>().join("+")
        }
        // An array of one item.
        Some(Value::Text(text)) => text.clone(),
        None | Some(Value::Null) => "-".to_owned(),
        other => panic!("{other:?}"),
    }
}

type Calls = Arc<Mutex<Vec<String>>>;

fn share(name: &str, folder: &str) -> Instance {
    Instance::new("MSFT_SmbShare", "")
        .with("Name", text(name))
        .with("ScopeName", text("*"))
        .with("Path", text(folder))
        .with("Description", text(""))
        .with("FolderEnumerationMode", text("1"))
        .with("ConcurrentUserLimit", text("0"))
        .with("CurrentUsers", text("2"))
        .with("EncryptData", text("false"))
        .with("Special", text(if name.ends_with('$') { "true" } else { "false" }))
}

/// With the namespace that the client is on.
fn repository() -> Repository {
    let mut repository = Repository::new();
    add_class(&mut repository, "root\\cimv2", "Other", &[], &[]);
    repository
}

fn smb(calls: &Calls) -> Repository {
    let mut repository = repository();
    let access = ["Output:string<MSFT_SmbShareAccessControlEntry>[]"];
    let accounts = ["AccountName:string[]"];
    let methods = [
        method(
            "CreateShare",
            true,
            &[
                "Name:string",
                "Path:string",
                "Description:string",
                "ConcurrentUserLimit:uint32",
                "EncryptData:boolean",
                "FolderEnumerationMode:uint32",
                "Temporary:boolean",
                "FullAccess:string[]",
                "ChangeAccess:string[]",
                "ReadAccess:string[]",
                "NoAccess:string[]",
            ],
            &[],
        ),
        method(
            "GrantAccess",
            false,
            &["AccountName:string[]", "AccessRight:uint32"],
            &access,
        ),
        method("RevokeAccess", false, &accounts, &access),
        method("BlockAccess", false, &accounts, &access),
        method("UnblockAccess", false, &accounts, &access),
        method("GetAccessControlEntries", false, &[], &access),
    ];
    let properties = [
        "*Name:string",
        "*ScopeName:string",
        "Path:string",
        "Description:string",
        "FolderEnumerationMode:uint32",
        "ConcurrentUserLimit:uint32",
        "CurrentUsers:uint32",
        "EncryptData:boolean",
        "Special:boolean",
        "Temporary:boolean",
        "ShareType:uint32",
        "SecurityDescriptor:string",
    ];
    add_class(&mut repository, SMB, "MSFT_SmbShare", &properties, &methods);
    let entry = ["AccountName:string", "AccessRight:uint32", "AccessControlType:uint32"];
    add_class(&mut repository, SMB, "MSFT_SmbShareAccessControlEntry", &entry, &[]);
    let close = [method("ForceClose", false, &[], &[])];
    let session = [
        "*SessionId:uint64",
        "ClientComputerName:string",
        "ClientUserName:string",
        "Dialect:string",
        "NumOpens:uint64",
        "SecondsExists:uint32",
        "SecondsIdle:uint32",
    ];
    add_class(&mut repository, SMB, "MSFT_SmbSession", &session, &close);
    let file = [
        "*FileId:uint64",
        "SessionId:uint64",
        "ClientComputerName:string",
        "ClientUserName:string",
        "Path:string",
        "Locks:uint32",
    ];
    add_class(&mut repository, SMB, "MSFT_SmbOpenFile", &file, &close);

    repository.add(SMB, share("C$", "C:\\"));
    repository.add(SMB, share("it's data", "D:\\Data"));
    repository.add(
        SMB,
        Instance::new("MSFT_SmbSession", "")
            .with("SessionId", text("18014402804449409"))
            .with("ClientComputerName", text("10.0.0.7"))
            .with("ClientUserName", text("CONTOSO\\alice"))
            .with("Dialect", text("3.1.1"))
            .with("NumOpens", text("1"))
            .with("SecondsExists", text("60"))
            .with("SecondsIdle", text("5")),
    );
    repository.add(
        SMB,
        Instance::new("MSFT_SmbOpenFile", "")
            .with("FileId", text("4294967297"))
            .with("SessionId", text("18014402804449409"))
            .with("ClientUserName", text("CONTOSO\\alice"))
            .with("Path", text("D:\\Data\\a.txt")),
    );

    for (class, method) in [
        ("MSFT_SmbShare", "CreateShare"),
        ("MSFT_SmbShare", "GrantAccess"),
        ("MSFT_SmbShare", "RevokeAccess"),
        ("MSFT_SmbShare", "BlockAccess"),
        ("MSFT_SmbShare", "UnblockAccess"),
        ("MSFT_SmbShare", "GetAccessControlEntries"),
        ("MSFT_SmbSession", "ForceClose"),
        ("MSFT_SmbOpenFile", "ForceClose"),
    ] {
        let calls = Arc::clone(calls);
        repository.on_method(
            SMB,
            class,
            method,
            Box::new(move |target, input| {
                assert_eq!(target.is_none(), method == "CreateShare");
                let value = |name| input.text(name).unwrap_or("-").to_owned();
                let arguments = match method {
                    "CreateShare" => [
                        value("Name"),
                        value("Path"),
                        value("FolderEnumerationMode"),
                        value("Temporary"),
                        texts(input, "FullAccess"),
                        texts(input, "ReadAccess"),
                    ]
                    .join(", "),
                    "GrantAccess" => [texts(input, "AccountName"), value("AccessRight")].join(", "),
                    "ForceClose" | "GetAccessControlEntries" => String::new(),
                    _ => texts(input, "AccountName"),
                };
                calls.lock().expect("lock").push(format!("{method}({arguments})"));
                let refused = value("Path") == "D:\\None";
                let mut output = vec![("ReturnValue".to_owned(), text(if refused { "2" } else { "0" }))];
                if class == "MSFT_SmbShare" && method != "CreateShare" {
                    let entry = |account, right, kind| {
                        let entry = Instance::new("MSFT_SmbShareAccessControlEntry", "")
                            .with("AccountName", text(account))
                            .with("AccessRight", text(right))
                            .with("AccessControlType", text(kind));
                        Value::Instance(entry)
                    };
                    let entries = vec![entry("Everyone", "2", "0"), entry("CONTOSO\\eve", "0", "1")];
                    output.push(("Output".to_owned(), Value::Array(entries)));
                }
                Ok(output)
            }),
        );
    }
    repository
}

#[tokio::test]
async fn shares() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (server, mut client) = Server::start(transport, smb(&calls)).await;
        let mut shares = client.shares();
        let list = shares.list().await.expect("shares");
        let [special, data] = list.as_slice() else {
            panic!("{list:?}")
        };
        assert!(special.is_special && !data.is_special && !data.hides_unreadable);
        assert_eq!(
            (data.name.as_str(), data.folder.as_str(), data.current_users),
            ("it's data", "D:\\Data", 2)
        );
        assert_eq!(
            shares.named("it's data").await.expect("named"),
            std::slice::from_ref(data)
        );
        assert!(shares.named("none").await.expect("none").is_empty());

        let entry = |account: &str, right, is_denied| ShareAccess {
            account: account.to_owned(),
            right,
            is_denied,
        };
        let access = [
            entry("Everyone", ShareRight::Read, false),
            entry("CONTOSO\\eve", ShareRight::Full, true),
        ];
        assert_eq!(shares.access(data).await.expect("access"), access);
        let bob = ["CONTOSO\\bob".to_owned()];
        let granted = shares.grant(data, &bob, ShareRight::Change).await;
        assert_eq!(granted.expect("grant"), access);
        shares.revoke(data, &bob).await.expect("revoke");
        shares.block(data, &bob).await.expect("block");
        shares.unblock(data, &bob).await.expect("unblock");
        shares.grant(data, &bob, ShareRight::Custom).await.expect_err("custom");

        // The server of the test makes nothing: the share is there already.
        let mut new = NewShare {
            name: "it's data".to_owned(),
            folder: "D:\\Data".to_owned(),
            full_access: vec!["CONTOSO\\alice".to_owned(), "CONTOSO\\bob".to_owned()],
            hides_unreadable: true,
            is_temporary: true,
            ..NewShare::default()
        };
        assert_eq!(&shares.create(&new).await.expect("create"), data);
        new.folder = "D:\\None".to_owned();
        let refused = shares.create(&new).await;
        assert!(
            matches!(&refused, Err(Error::Method { method, code: 2 }) if method == "CreateShare"),
            "{refused:?}"
        );

        let changes = ShareChanges {
            description: Some("Files".to_owned()),
            user_limit: Some(5),
            is_encrypted: Some(true),
            hides_unreadable: Some(true),
        };
        shares.change(data, &changes).await.expect("change");
        shares.change(data, &ShareChanges::default()).await.expect("nothing");
        let changed = shares.named("it's data").await.expect("changed").remove(0);
        assert!(changed.is_encrypted && changed.hides_unreadable);
        assert_eq!((changed.description.as_str(), changed.user_limit), ("Files", 5));
        assert_eq!(changed.folder, "D:\\Data", "what was not changed");

        let session = shares.sessions().await.expect("sessions").remove(0);
        assert_eq!(
            (session.id, session.user.as_str(), session.open_files),
            (18014402804449409, "CONTOSO\\alice", 1)
        );
        let file = shares.open_files().await.expect("open files").remove(0);
        assert_eq!((file.session_id, file.file.as_str()), (session.id, "D:\\Data\\a.txt"));
        shares.close_file(&file).await.expect("close the file");
        shares.close_session(&session).await.expect("close the session");

        shares.remove(data).await.expect("remove");
        assert_eq!(shares.list().await.expect("shares").len(), 1);
        shares.remove(data).await.expect_err("it is gone");
        assert_eq!(
            *calls.lock().expect("lock"),
            [
                "GetAccessControlEntries()",
                "GrantAccess(CONTOSO\\bob, 1)",
                "RevokeAccess(CONTOSO\\bob)",
                "BlockAccess(CONTOSO\\bob)",
                "UnblockAccess(CONTOSO\\bob)",
                "CreateShare(it's data, D:\\Data, 0, true, CONTOSO\\alice+CONTOSO\\bob, -)",
                "CreateShare(it's data, D:\\None, 0, true, CONTOSO\\alice+CONTOSO\\bob, -)",
                "ForceClose()",
                "ForceClose()",
            ]
        );
        let repository = server.repository.lock().expect("lock");
        assert_eq!(repository.instances(SMB, "MSFT_SmbShare").count(), 1);
    }
}

const CIMV2: &str = "root\\cimv2";

fn overview() -> Repository {
    let mut repository = Repository::new();
    let system = [
        "*Name:string",
        "Caption:string",
        "Version:string",
        "CSName:string",
        "LastBootUpTime:datetime",
        "LocalDateTime:datetime",
        "TotalVisibleMemorySize:uint64",
        "FreePhysicalMemory:uint64",
    ];
    add_class(&mut repository, CIMV2, "Win32_OperatingSystem", &system, &[]);
    repository.add(
        CIMV2,
        Instance::new("Win32_OperatingSystem", "")
            .with("Name", text("Windows"))
            .with("Caption", text("Microsoft Windows Server 2025 Standard "))
            .with("Version", text("10.0.26100"))
            .with("CSName", text("SRV1"))
            .with("LastBootUpTime", Value::DateTime("2026-01-02T03:04:05-05:00".into()))
            .with("LocalDateTime", Value::DateTime("2026-01-03T03:04:06-05:00".into()))
            .with("TotalVisibleMemorySize", text("8388608"))
            .with("FreePhysicalMemory", text("1024")),
    );
    let computer = [
        "*Name:string",
        "Domain:string",
        "PartOfDomain:boolean",
        "Manufacturer:string",
        "Model:string",
        "NumberOfLogicalProcessors:uint32",
    ];
    add_class(&mut repository, CIMV2, "Win32_ComputerSystem", &computer, &[]);
    repository.add(
        CIMV2,
        Instance::new("Win32_ComputerSystem", "")
            .with("Name", text("SRV1"))
            .with("Domain", text("contoso.com"))
            .with("PartOfDomain", text("true"))
            .with("NumberOfLogicalProcessors", text("4")),
    );
    let service = [
        "*Name:string",
        "DisplayName:string",
        "State:string",
        "StartMode:string",
        "DelayedAutoStart:boolean",
        "ExitCode:uint32",
        "ServiceSpecificExitCode:uint32",
    ];
    add_class(&mut repository, CIMV2, "Win32_Service", &service, &[]);
    for (name, state, mode, is_delayed, code) in [
        ("Runs", "Running", "Auto", "false", "0"),
        ("Manual", "Stopped", "Manual", "false", "0"),
        ("Broken", "Stopped", "Auto", "false", "1066"),
        ("Waits", "Stopped", "Auto", "false", "0"),
        ("Updater", "Stopped", "Auto", "true", "0"),
    ] {
        repository.add(
            CIMV2,
            Instance::new("Win32_Service", "")
                .with("Name", text(name))
                .with("DisplayName", text(name))
                .with("State", text(state))
                .with("StartMode", text(mode))
                .with("DelayedAutoStart", text(is_delayed))
                .with("ExitCode", text(code))
                .with("ServiceSpecificExitCode", text("7")),
        );
    }
    let update = [
        "*HotFixID:string",
        "Description:string",
        "InstalledOn:string",
        "InstalledBy:string",
    ];
    add_class(&mut repository, CIMV2, "Win32_QuickFixEngineering", &update, &[]);
    repository.add(
        CIMV2,
        Instance::new("Win32_QuickFixEngineering", "")
            .with("HotFixID", text("KB5122871"))
            .with("Description", text("Security Update"))
            .with("InstalledOn", text("9/5/2026")),
    );

    let key = ["hDefKey:uint32", "sSubKeyName:string"];
    let value = ["hDefKey:uint32", "sSubKeyName:string", "sValueName:string"];
    let methods = [
        method("EnumKey", true, &key, &["sNames:string[]"]),
        method("GetStringValue", true, &value, &["sValue:string"]),
        method("GetMultiStringValue", true, &value, &["sValue:string[]"]),
    ];
    add_class(&mut repository, CIMV2, "StdRegProv", &[], &methods);
    for method in ["EnumKey", "GetStringValue", "GetMultiStringValue"] {
        repository.on_method(
            CIMV2,
            "StdRegProv",
            method,
            Box::new(move |_, input| {
                assert_eq!(input.text("hDefKey"), Some("2147483650"));
                let key = input.text("sSubKeyName").expect("a key");
                let list = |items: &[&str]| Some(Value::Array(items.iter().map(|item| text(item)).collect()));
                let (name, found) = match (method, key.rsplit('\\').next().expect("a name")) {
                    ("EnumKey", "Waits") => ("sNames", list(&["Parameters", "TriggerInfo"])),
                    ("EnumKey", "Component Based Servicing") => ("sNames", list(&["RebootPending", "Packages"])),
                    ("EnumKey", "Broken") => ("sNames", list(&["Parameters"])),
                    ("GetStringValue", "ActiveComputerName") => ("sValue", Some(text("SRV1"))),
                    ("GetStringValue", "ComputerName") => ("sValue", Some(text("SRV2"))),
                    ("GetMultiStringValue", "Session Manager") => {
                        ("sValue", list(&["\\??\\C:\\a", "", "\\??\\C:\\b", "!\\??\\C:\\c"]))
                    }
                    _ => ("sNames", None),
                };
                let result = text(if found.is_some() { "0" } else { "2" });
                let mut output = vec![("ReturnValue".to_owned(), result)];
                output.extend(found.map(|value| (name.to_owned(), value)));
                Ok(output)
            }),
        );
    }
    repository
}

#[tokio::test]
async fn overview_of_a_server() {
    for transport in TRANSPORTS {
        let (_server, mut client) = Server::start(transport, overview()).await;
        let overview = client.overview().await.expect("overview");
        assert_eq!(
            (overview.name.as_str(), overview.domain.as_str(), overview.is_in_domain),
            ("SRV1", "contoso.com", true)
        );
        assert_eq!(
            (overview.system.as_str(), overview.version.as_str()),
            ("Microsoft Windows Server 2025 Standard", "10.0.26100")
        );
        assert_eq!(
            (overview.memory, overview.free_memory, overview.processors),
            (8 << 30, 1 << 20, 4)
        );
        assert_eq!(overview.uptime.as_secs(), 86_401);
        assert_eq!(overview.started.map(|t| t.unix_micros()), Some(1_767_341_045_000_000));
        assert_eq!(
            overview.restart_reasons,
            [RestartReason::Components, RestartReason::NewName]
        );
        assert_eq!(overview.pending_file_changes, 2);
        let services = overview.stopped_services.iter();
        let services: Vec<_> = services
            .map(|s| (s.name.as_str(), s.is_triggered, s.exit_code, s.is_problem()))
            .collect();
        assert_eq!(
            services,
            [
                ("Broken", false, 7, true),
                ("Waits", true, 0, false),
                ("Updater", false, 0, false)
            ]
        );
        assert_eq!(overview.updates.len(), 1);
        assert_eq!(overview.updates[0].installed_on, "9/5/2026");
    }
}

const SERVER_MANAGER: &str = "root\\Microsoft\\Windows\\ServerManager";
const TASKS: &str = "MSFT_ServerManagerDeploymentTasks";

fn feature(name: &str, kind: &str, installed: &str, parent: &str, parts: &[&str], needs: &[&str]) -> Instance {
    let list = |items: &[&str]| Value::Array(items.iter().map(|item| text(item)).collect());
    let descriptor = format!("ServerComponent_{}", name.replace('-', "_"));
    Instance::new("MSFT_ServerManagerServerComponent", "")
        .with("UniqueName", text(name))
        .with("DisplayName", text(&format!("The {name}")))
        .with("FeatureType", text(kind))
        .with("Installed", text(installed))
        .with("ParentName", text(parent))
        .with("SubFeatures", list(parts))
        .with("NonAncestorDependencies", list(needs))
        .with("InstallWithParentByDefault", text("true"))
        .with("ConfigurationStatus", text(if name == "Web" { "1" } else { "3" }))
        .with("Descriptor", Value::Instance(Instance::new(&descriptor, "")))
}

fn request_state(state: &str, done: &str, restart: &str) -> Instance {
    Instance::new("MSFT_ServerManagerRequestState", "")
        .with("RequestState", text(state))
        .with("ProgressTicks", text(done))
        .with("TotalTicks", text("200"))
        .with("RestartRequired", text(restart))
}

/// A server with some features, which writes down the calls that change them. A change takes two questions, and that of
/// `Broken` fails.
fn feature_server(calls: &Calls) -> Repository {
    let mut repository = repository();
    let mut class = |name: &str, properties: &[&str], methods: &[String]| {
        add_class(&mut repository, SERVER_MANAGER, name, properties, methods);
    };
    class(
        "MSFT_ServerManagerRequestGuid",
        &["*HighHalf:uint64", "*LowHalf:uint64"],
        &[],
    );
    class(
        "MSFT_ServerManagerDeploymentError",
        &["ErrorId:string", "ErrorMessage:string"],
        &[],
    );
    let state = [
        "RequestState:uint8",
        "ProgressTicks:uint32",
        "TotalTicks:uint32",
        "RestartRequired:boolean",
        "Warnings:string[]",
        "Error:string<MSFT_ServerManagerDeploymentError>",
    ];
    class("MSFT_ServerManagerRequestState", &state, &[]);
    let component = [
        "UniqueName:string",
        "DisplayName:string",
        "Description:string",
        "FeatureType:uint8",
        "Installed:uint8",
        "ParentName:string",
        "SubFeatures:string[]",
        "NonAncestorDependencies:string[]",
        "InstallWithParentByDefault:boolean",
        "ConfigurationStatus:uint8",
        "Descriptor:string<MSFT_ServerManagerServerComponentDescriptor>",
    ];
    class("MSFT_ServerManagerServerComponent", &component, &[]);
    for name in ["Web", "Web_Pages", "Runtime", "Broken"] {
        class(&format!("ServerComponent_{name}"), &[], &[]);
    }
    let id = "RequestGuid:string<MSFT_ServerManagerRequestGuid>";
    let descriptors = "ServerComponentDescriptors:string<MSFT_ServerManagerServerComponentDescriptor>[]";
    let components = "ServerComponents:string<MSFT_ServerManagerServerComponent>[]";
    let enumeration = "EnumerationState:string<MSFT_ServerManagerRequestState>";
    let alteration = "AlterationState:string<MSFT_ServerManagerRequestState>";
    let methods = [
        method("GetServerComponentsAsync", true, &[id], &[enumeration, components]),
        method("GetEnumerationRequestState", true, &[id], &[enumeration, components]),
        method(
            "AddServerComponentAsync",
            true,
            &[id, "ScanForUpdates:boolean", descriptors, "Source:string[]"],
            &[alteration],
        ),
        method(
            "RemoveServerComponentAsync",
            true,
            &["DeleteComponents:boolean", id, descriptors],
            &[alteration],
        ),
        method(
            "GetAlterationRequestState",
            true,
            &["KeepAlterationStateOnRestartRequired:boolean", id],
            &[alteration, components],
        ),
    ];
    class(TASKS, &[], &methods);

    let number = |input: &Instance| match input.get("RequestGuid") {
        Some(Value::Instance(id)) => format!("{:?}{:?}", id.text("HighHalf"), id.text("LowHalf")),
        other => panic!("{other:?}"),
    };
    // The requests: how often the client asked, and the first feature.
    let requests = Arc::new(Mutex::new(std::collections::HashMap::<String, (u32, String)>::new()));
    for method in [
        "GetServerComponentsAsync",
        "GetEnumerationRequestState",
        "AddServerComponentAsync",
        "RemoveServerComponentAsync",
        "GetAlterationRequestState",
    ] {
        let (requests, calls) = (Arc::clone(&requests), Arc::clone(calls));
        repository.on_method(
            SERVER_MANAGER,
            TASKS,
            method,
            Box::new(move |_, input| {
                let mut requests = requests.lock().expect("lock");
                let id = number(input);
                let mut output = vec![("ReturnValue".to_owned(), text("0"))];
                let mut give = |name: &str, value| output.push((name.to_owned(), value));
                match method {
                    "GetServerComponentsAsync" => {
                        assert!(
                            requests.insert(id, (0, String::new())).is_none(),
                            "the number of another request"
                        );
                        give("EnumerationState", Value::Instance(request_state("0", "47", "false")));
                    }
                    "GetEnumerationRequestState" => {
                        assert!(requests.contains_key(&id));
                        let features = [
                            feature("Web", "0", "1", "", &["Web-Pages"], &[]),
                            feature("Web-Pages", "1", "0", "Web", &[], &["Runtime"]),
                            feature("Runtime", "2", "5", "", &[], &[]),
                            feature("Broken", "2", "1", "", &[], &["Web"]),
                        ];
                        give("EnumerationState", Value::Instance(request_state("1", "200", "false")));
                        give("ServerComponents", Value::Array(features.map(Value::Instance).into()));
                    }
                    "GetAlterationRequestState" => {
                        let request = requests.get_mut(&id).expect("a request");
                        request.0 += 1;
                        let state = match (request.0, request.1.as_str()) {
                            (1, _) => request_state("0", "100", "false"),
                            (_, "ServerComponent_Broken") => request_state("2", "100", "false").with(
                                "Error",
                                Value::Instance(
                                    Instance::new("MSFT_ServerManagerDeploymentError", "")
                                        .with("ErrorId", text("DISMAPI_Error"))
                                        .with("ErrorMessage", text("The source files could not be found.")),
                                ),
                            ),
                            _ => {
                                request_state("1", "200", "true").with("Warnings", Value::Array(vec![text("Restart.")]))
                            }
                        };
                        give("AlterationState", Value::Instance(state));
                    }
                    _ => {
                        let names: Vec<_> = match input.get("ServerComponentDescriptors") {
                            Some(Value::Array(items)) => items.as_slice(),
                            Some(item) => core::slice::from_ref(item),
                            None => &[],
                        }
                        .iter()
                        .map(|item| match item {
                            Value::Instance(item) => item.class_name.clone().expect("class"),
                            other => panic!("{other:?}"),
                        })
                        .collect();
                        let more = [texts(input, "Source"), texts(input, "DeleteComponents")].join(" ");
                        calls
                            .lock()
                            .expect("lock")
                            .push(format!("{method} {} {more}", names.join("+")));
                        requests.insert(id, (0, names[0].clone()));
                        give("AlterationState", Value::Instance(request_state("0", "0", "false")));
                    }
                }
                Ok(output)
            }),
        );
    }
    repository
}

#[tokio::test]
async fn features() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, feature_server(&calls)).await;
        let mut features = client.features();
        let all = features.list().await.expect("features");
        let states: Vec<_> = all.iter().map(|f| (f.name.as_str(), f.kind, f.state)).collect();
        assert_eq!(
            states,
            [
                ("Web", FeatureKind::Role, FeatureState::Installed),
                ("Web-Pages", FeatureKind::RoleService, FeatureState::Available),
                ("Runtime", FeatureKind::Feature, FeatureState::FilesRemoved),
                ("Broken", FeatureKind::Feature, FeatureState::Installed),
            ]
        );
        assert_eq!(
            (all[0].parts.as_slice(), all[0].parent.as_deref()),
            (["Web-Pages".to_owned()].as_slice(), None)
        );
        assert!(all[0].is_configuration_needed && all[0].is_default && all[0].display_name == "The Web");

        let to_add = ServerFeature::to_add(&all, &["web-pages"]).expect("names");
        let mut progress = Vec::new();
        let change = features.add(&to_add, &["D:\\sources"], |status| {
            progress.push(status.percent_complete)
        });
        let change = change.await.expect("add");
        assert_eq!(
            (change.is_restart_needed, change.warnings.as_slice()),
            (true, ["Restart.".to_owned()].as_slice())
        );
        assert_eq!(progress, [50, 100]);

        // "Broken" needs it.
        let to_remove = ServerFeature::to_remove(&all, &["Web"]).expect("names");
        let change = features.remove(&to_remove, true, |_| ()).await.expect("remove");
        assert!(change.is_restart_needed);
        assert_eq!(ServerFeature::to_add(&all, &["Web", "Other"]), Err("Other".to_owned()));

        match features.remove(&[&all[3]], false, |_| ()).await {
            Err(error @ Error::Job(_)) => assert!(error.to_string().contains("could not be found"), "{error}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            *calls.lock().expect("lock"),
            [
                "AddServerComponentAsync ServerComponent_Web_Pages+ServerComponent_Runtime D:\\sources -",
                "RemoveServerComponentAsync ServerComponent_Web+ServerComponent_Broken - true",
                "RemoveServerComponentAsync ServerComponent_Broken - false",
            ]
        );
    }
}

const STORAGE: &str = "root\\Microsoft\\Windows\\Storage";

fn object_id(kind: &str) -> String {
    format!(r#"{{1}}\\SRV1\root/Microsoft/Windows/Storage/Providers_v2\WSP_{kind}.ObjectId="{{a}}:{kind}""#)
}

fn partition(number: &str, letter: &str) -> Instance {
    Instance::new("MSFT_Partition", "")
        .with("ObjectId", text(&object_id(&format!("Partition{number}"))))
        .with("DiskNumber", text("1"))
        .with("PartitionNumber", text(number))
        .with("DriveLetter", text(letter))
        .with("Offset", text(&format!("{number}048576")))
        .with("Size", text("1073741824"))
        .with("GptType", text("{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"))
        .with(
            "AccessPaths",
            Value::Array(vec![
                text(&format!("{letter}:\\")),
                text(&format!("\\\\?\\Volume{{{number}}}\\")),
            ]),
        )
}

/// A server with two disks, which writes down the calls that change them.
fn storage_server(calls: &Calls) -> Repository {
    let mut repository = repository();
    let status = "ExtendedStatus:string<MSFT_StorageExtendedStatus>";
    let mut class = |name: &str, properties: &[&str], methods: &[String]| {
        add_class(&mut repository, STORAGE, name, properties, methods);
    };
    class("MSFT_StorageExtendedStatus", &["Message:string"], &[]);
    let disk = [
        "*ObjectId:string",
        "Number:uint32",
        "FriendlyName:string",
        "SerialNumber:string",
        "Size:uint64",
        "LargestFreeExtent:uint64",
        "PartitionStyle:uint16",
        "NumberOfPartitions:uint32",
        "BusType:uint16",
        "IsOffline:boolean",
        "IsReadOnly:boolean",
        "IsBoot:boolean",
        "IsSystem:boolean",
        "HealthStatus:uint16",
    ];
    let new = [
        "Size:uint64",
        "UseMaximumSize:boolean",
        "DriveLetter:char16",
        "AssignDriveLetter:boolean",
    ];
    let created = "CreatedPartition:string<MSFT_Partition>";
    let methods = [
        method("Online", false, &[], &[status]),
        method("Offline", false, &[], &[status]),
        method("SetAttributes", false, &["IsReadOnly:boolean"], &[status]),
        method("Initialize", false, &["PartitionStyle:uint16"], &[status]),
        method("CreatePartition", false, &new, &[created, status]),
    ];
    class("MSFT_Disk", &disk, &methods);
    let properties = [
        "*ObjectId:string",
        "DiskNumber:uint32",
        "PartitionNumber:uint32",
        "DriveLetter:char16",
        "Offset:uint64",
        "Size:uint64",
        "GptType:string",
        "MbrType:uint16",
        "IsBoot:boolean",
        "IsSystem:boolean",
        "IsHidden:boolean",
        "IsReadOnly:boolean",
        "AccessPaths:string[]",
    ];
    let methods = [
        method(
            "GetSupportedSize",
            false,
            &[],
            &["SizeMin:uint64", "SizeMax:uint64", status],
        ),
        method("Resize", false, &["Size:uint64"], &[status]),
    ];
    class("MSFT_Partition", &properties, &methods);
    let volume = [
        "*ObjectId:string",
        "Path:string",
        "DriveLetter:char16",
        "FileSystemLabel:string",
        "FileSystem:string",
        "Size:uint64",
        "SizeRemaining:uint64",
        "AllocationUnitSize:uint32",
        "DriveType:uint32",
        "HealthStatus:uint16",
    ];
    let options = [
        "FileSystem:string",
        "FileSystemLabel:string",
        "AllocationUnitSize:uint32",
        "Full:boolean",
        "RunAsJob:boolean",
    ];
    let job = "CreatedStorageJob:reference";
    class(
        "MSFT_Volume",
        &volume,
        &[method("Format", false, &options, &[job, status])],
    );
    let job = [
        "*ObjectId:string",
        "JobState:uint16",
        "PercentComplete:uint16",
        "ErrorCode:uint16",
        "ErrorDescription:string",
    ];
    class("MSFT_StorageJob", &job, &[]);
    repository.add(
        STORAGE,
        Instance::new("MSFT_StorageJob", "")
            .with("ObjectId", text("job"))
            .with("JobState", text("7"))
            .with("PercentComplete", text("100")),
    );
    // Not in the order of their numbers.
    for (number, style, offline) in [("1", "2", "false"), ("0", "0", "true")] {
        repository.add(
            STORAGE,
            Instance::new("MSFT_Disk", "")
                .with("ObjectId", text(&object_id(&format!("Disk{number}"))))
                .with("Number", text(number))
                .with("FriendlyName", text("Virtual HD"))
                .with("Size", text("137438953472"))
                .with("PartitionStyle", text(style))
                .with("IsOffline", text(offline))
                .with("HealthStatus", text("0")),
        );
    }
    repository.add(STORAGE, partition("2", "E"));
    repository.add(STORAGE, partition("1", " "));
    repository.add(
        STORAGE,
        Instance::new("MSFT_Volume", "")
            .with("ObjectId", text(&object_id("Volume2")))
            .with("Path", text("\\\\?\\Volume{2}\\"))
            .with("DriveLetter", text("E"))
            .with("FileSystem", text("NTFS"))
            .with("FileSystemLabel", text("Data"))
            .with("Size", text("1073737728"))
            .with("SizeRemaining", text("1000"))
            .with("DriveType", text("3")),
    );
    for (class, method) in [
        ("MSFT_Disk", "Online"),
        ("MSFT_Disk", "Offline"),
        ("MSFT_Disk", "SetAttributes"),
        ("MSFT_Disk", "Initialize"),
        ("MSFT_Disk", "CreatePartition"),
        ("MSFT_Partition", "GetSupportedSize"),
        ("MSFT_Partition", "Resize"),
        ("MSFT_Volume", "Format"),
    ] {
        let calls = Arc::clone(calls);
        repository.on_method(
            STORAGE,
            class,
            method,
            Box::new(move |target, input| {
                let id = target.and_then(|object| object.text("ObjectId")).expect("the object");
                let kind = id.rsplit(':').next().expect("kind").trim_end_matches('"').to_owned();
                let mut inputs: Vec<_> = input
                    .properties
                    .iter()
                    .filter(|(_, value)| *value != Value::Null)
                    .collect();
                inputs.sort_by_key(|(name, _)| name.clone());
                let inputs = inputs.iter().map(|(name, value)| match value {
                    Value::Text(text) => format!(" {name}={text}"),
                    other => panic!("{other:?}"),
                });
                let inputs: String = inputs.collect();
                calls.lock().expect("lock").push(format!("{kind} {method}{inputs}"));
                let mut code = "0";
                let mut output = Vec::new();
                match method {
                    "CreatePartition" => {
                        output.push(("CreatedPartition".to_owned(), Value::Instance(partition("2", "E"))));
                    }
                    "GetSupportedSize" => {
                        output.push(("SizeMin".to_owned(), text("1000")));
                        output.push(("SizeMax".to_owned(), text("5000000000")));
                    }
                    "Resize" if input.text("Size") == Some("1") => {
                        code = "4097";
                        let status =
                            Instance::new("MSFT_StorageExtendedStatus", "").with("Message", text("Size Not Supported"));
                        output.push(("ExtendedStatus".to_owned(), Value::Instance(status)));
                    }
                    "Format" if input.text("RunAsJob") == Some("true") => {
                        code = "4096";
                        let job = Reference::from_path("MSFT_StorageJob.ObjectId=\"job\"", STORAGE).expect("path");
                        output.push(("CreatedStorageJob".to_owned(), Value::Reference(job)));
                    }
                    _ => {}
                }
                output.push(("ReturnValue".to_owned(), text(code)));
                Ok(output)
            }),
        );
    }
    repository
}

#[tokio::test]
async fn disks_partitions_and_volumes() {
    for transport in TRANSPORTS {
        let calls = Calls::default();
        let (_server, mut client) = Server::start(transport, storage_server(&calls)).await;
        let mut storage = client.storage();
        let disks = storage.disks().await.expect("disks");
        let found: Vec<_> = disks
            .iter()
            .map(|d| (d.number, d.partition_style, d.is_offline))
            .collect();
        assert_eq!(
            found,
            [(0, PartitionStyle::None, true), (1, PartitionStyle::Gpt, false)]
        );
        assert_eq!(
            (disks[0].size, disks[0].health),
            (137_438_953_472, StorageHealth::Healthy)
        );
        let partitions = storage.partitions().await.expect("partitions");
        let found: Vec<_> = partitions.iter().map(|p| (p.number, p.drive_letter)).collect();
        assert_eq!(found, [(1, None), (2, Some('E'))]);
        let volumes = storage.volumes().await.expect("volumes");
        assert_eq!(partitions[1].volume.as_ref(), Some(&volumes[0].name));
        assert_eq!(
            (volumes[0].drive_letter, volumes[0].label.as_str()),
            (Some('E'), "Data")
        );

        storage.bring_online(&disks[0]).await.expect("online");
        storage.set_read_only(&disks[0], false).await.expect("read-only");
        storage
            .initialize_empty_disk(&disks[0], PartitionStyle::Gpt)
            .await
            .expect("initialize");
        // It has partitions.
        let refused = storage.initialize_empty_disk(&disks[1], PartitionStyle::Gpt).await;
        assert!(refused.is_err());
        let new = NewPartition {
            size: Some(1 << 30),
            letter: NewLetter::Letter('f'),
        };
        let created = storage.create_partition(&disks[1], &new).await.expect("create");
        assert_eq!((created.number, &created.path), (2, &partitions[1].path));
        let new = NewPartition::default();
        storage.create_partition(&disks[0], &new).await.expect("create");
        // The path of one that a method gave.
        assert_eq!(
            storage.supported_sizes(&created).await.expect("sizes"),
            (1000, 5_000_000_000)
        );
        storage.resize_partition(&created, 5_000_000_000).await.expect("resize");
        match storage.resize_partition(&created, 1).await {
            Err(error @ Error::Job(_)) => assert!(error.to_string().contains("Size Not Supported"), "{error}"),
            other => panic!("{other:?}"),
        }
        let mut options = FormatOptions {
            label: "New".to_owned(),
            ..FormatOptions::default()
        };
        storage
            .format_and_erase_volume(&volumes[0], &options, |_| ())
            .await
            .expect("format");
        options.is_full = true;
        options.allocation_unit = Some(65536);
        let mut percent = 0;
        let on_progress = |job: &ironwmi_tokio::JobStatus| percent = job.percent_complete;
        storage
            .format_and_erase_volume(&volumes[0], &options, on_progress)
            .await
            .expect("format");
        assert_eq!(percent, 100);
        storage.take_offline(&disks[0]).await.expect("offline");
        assert_eq!(
            *calls.lock().expect("lock"),
            [
                "Disk0 Online",
                "Disk0 SetAttributes IsReadOnly=false",
                "Disk0 Initialize PartitionStyle=2",
                "Disk1 CreatePartition DriveLetter=F Size=1073741824",
                "Disk0 CreatePartition UseMaximumSize=true",
                "Partition2 GetSupportedSize",
                "Partition2 Resize Size=5000000000",
                "Partition2 Resize Size=1",
                "Volume2 Format FileSystem=NTFS FileSystemLabel=New Full=false RunAsJob=false",
                "Volume2 Format AllocationUnitSize=65536 FileSystem=NTFS FileSystemLabel=New Full=true RunAsJob=true",
                "Disk0 Offline",
            ]
        );
    }
}
