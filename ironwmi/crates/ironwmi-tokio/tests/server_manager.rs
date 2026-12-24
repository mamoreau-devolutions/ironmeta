//! What administers a server, against ironwmi-server, over DCOM and WinRM. The classes have the members that Windows gives them,
//! of which only those that the client uses are here.

use std::sync::{Arc, Mutex};

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};
use ironwmi_tokio::{Error, NewShare, RestartReason, ShareAccess, ShareChanges, ShareRight};

#[path = "common/transports.rs"]
mod transports;

use transports::*;

const SMB: &str = "root\\Microsoft\\Windows\\SMB";

/// `name` or `*name`, a key, with its type, as `uint32`, `string[]` or `string<Class>` for an embedded object.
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
