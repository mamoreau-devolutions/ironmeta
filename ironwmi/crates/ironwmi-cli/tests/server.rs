//! What a server is and has: the commands `overview` to `machines` against ironwmi-server, over DCOM and WinRM. The C# tool prints
//! the same `server.txt` for the same objects.

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};

#[expect(dead_code, reason = "shared with the tests of ironwmi-tokio")]
#[path = "../../ironwmi-tokio/tests/common/classes.rs"]
mod classes;

use classes::{add_class, method, object, text};

const MACHINE: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

fn objects(items: Vec<Instance>) -> Value {
    Value::Array(items.into_iter().map(Value::Instance).collect())
}

fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|item| text(item)).collect())
}

fn date(value: &str) -> Value {
    Value::DateTime(value.to_owned())
}

/// A method that succeeds, with one output.
fn on(repository: &mut Repository, namespace: &str, class: &str, name: &str, output: &str, value: Value) {
    let output = output.to_owned();
    let run = move |_: Option<&Instance>, _: &Instance| {
        Ok(vec![
            ("ReturnValue".to_owned(), text("0")),
            (output.clone(), value.clone()),
        ])
    };
    repository.on_method(namespace, class, name, Box::new(run));
}

/// A class of an object that has only texts, with a key.
fn add(repository: &mut Repository, namespace: &str, class: &str, types: &[&str], values: Vec<Value>) {
    add_class(repository, namespace, class, types, &[]);
    let names = types
        .iter()
        .map(|t| t.trim_start_matches('*').split(':').next().expect("name"));
    let instance = names
        .zip(values)
        .fold(Instance::new(class, ""), |i, (n, v)| i.with(n, v));
    repository.add(namespace, instance);
}

fn repository() -> Repository {
    let mut repository = Repository::new();
    let r = &mut repository;

    let ns = "root\\cimv2";
    let system = [
        "Caption:string",
        "Version:string",
        "*CSName:string",
        "LastBootUpTime:datetime",
        "LocalDateTime:datetime",
        "TotalVisibleMemorySize:uint64",
        "FreePhysicalMemory:uint64",
    ];
    let values = vec![
        text("Windows Server"),
        text("10.0.26100"),
        text("FS01"),
        date("2026-12-24T10:00:00+01:00"),
        date("2026-12-24T11:30:00+01:00"),
        text("4194304"),
        text("1024"),
    ];
    add(r, ns, "Win32_OperatingSystem", &system, values);
    let computer = [
        "*Domain:string",
        "PartOfDomain:boolean",
        "Manufacturer:string",
        "Model:string",
        "NumberOfLogicalProcessors:uint32",
    ];
    let values = vec![
        text("contoso.com"),
        text("true"),
        text("Contoso"),
        text("Model \"9\""),
        text("8"),
    ];
    add(r, ns, "Win32_ComputerSystem", &computer, values);
    let service = [
        "*Name:string",
        "DisplayName:string",
        "State:string",
        "DelayedAutoStart:boolean",
        "ExitCode:uint32",
        "ServiceSpecificExitCode:uint32",
        "StartMode:string",
    ];
    let values = ["Spooler", "Print Spooler", "Stopped", "false", "1066", "5", "Auto"];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "Win32_Service", &service, values);
    let update = [
        "*HotFixID:string",
        "Description:string",
        "InstalledOn:string",
        "InstalledBy:string",
    ];
    let values = vec![text("KB1"), text("Update"), text("9/5/2026"), text("CONTOSO\\bob")];
    add(r, ns, "Win32_QuickFixEngineering", &update, values);
    let value = ["hDefKey:uint32", "sSubKeyName:string", "sValueName:string"];
    let registry = [
        method("EnumKey", true, &value[..2], &["sNames:string[]"]),
        method("GetStringValue", true, &value, &["sValue:string"]),
        method("GetMultiStringValue", true, &value, &["sValue:string[]"]),
    ];
    add_class(r, ns, "StdRegProv", &[], &registry);
    on(r, ns, "StdRegProv", "EnumKey", "sNames", texts(&["RebootPending"]));
    on(r, ns, "StdRegProv", "GetStringValue", "sValue", text("FS01"));
    let files = texts(&["\\??\\C:\\a", ""]);
    on(r, ns, "StdRegProv", "GetMultiStringValue", "sValue", files);

    let ns = "root\\Microsoft\\Windows\\SMB";
    let share = [
        "*Name:string",
        "ScopeName:string",
        "Path:string",
        "Description:string",
        "FolderEnumerationMode:uint32",
        "ConcurrentUserLimit:uint32",
        "CurrentUsers:uint32",
        "EncryptData:boolean",
        "Special:boolean",
        "Temporary:boolean",
    ];
    let values = [
        "Données", "*", "D:\\Data", "All", "0", "10", "2", "true", "false", "false",
    ];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "MSFT_SmbShare", &share, values);

    let ns = "root\\Microsoft\\Windows\\ServerManager";
    let guid = ["HighHalf:uint64", "LowHalf:uint64"];
    add_class(r, ns, "MSFT_ServerManagerRequestGuid", &guid, &[]);
    add_class(
        r,
        ns,
        "MSFT_ServerManagerServerComponentDescriptor_Web_Server",
        &[],
        &[],
    );
    let state = ["RequestState:uint8"];
    add_class(r, ns, "MSFT_ServerManagerRequestState", &state, &[]);
    let component = [
        "UniqueName:string",
        "DisplayName:string",
        "FeatureType:uint8",
        "Installed:uint8",
        "ParentName:string",
        "Description:string",
        "ConfigurationStatus:uint8",
        "Descriptor:string<MSFT_ServerManagerServerComponentDescriptor_Web_Server>",
    ];
    add_class(r, ns, "MSFT_ServerManagerServerComponent", &component, &[]);
    let outputs = [
        "ServerComponents:string<MSFT_ServerManagerServerComponent>[]",
        "EnumerationState:string<MSFT_ServerManagerRequestState>",
    ];
    let input = ["RequestGuid:string<MSFT_ServerManagerRequestGuid>"];
    let list = [method("GetServerComponentsAsync", true, &input, &outputs)];
    add_class(r, ns, "MSFT_ServerManagerDeploymentTasks", &[], &list);
    let feature = |name, display, kind, installed, parent| {
        object(
            "MSFT_ServerManagerServerComponent",
            &[
                ("UniqueName", name),
                ("DisplayName", display),
                ("FeatureType", kind),
                ("Installed", installed),
                ("ParentName", parent),
                ("ConfigurationStatus", "1"),
            ],
        )
        .with(
            "Descriptor",
            Value::Instance(object("MSFT_ServerManagerServerComponentDescriptor_Web_Server", &[])),
        )
    };
    let features = vec![
        feature("Web-Server", "Web Server (IIS)", "0", "1", ""),
        // More than the 512,000 octets that an answer over WinRM has by default, as on Windows.
        feature("Web-Ftp", "FTP Server", "1", "5", "Web-Server").with("Description", text(&"x".repeat(600_000))),
    ];
    let run = move |_: Option<&Instance>, _: &Instance| {
        let state = object("MSFT_ServerManagerRequestState", &[("RequestState", "1")]);
        Ok(vec![
            ("ReturnValue".to_owned(), text("0")),
            ("ServerComponents".to_owned(), objects(features.clone())),
            ("EnumerationState".to_owned(), Value::Instance(state)),
        ])
    };
    r.on_method(
        ns,
        "MSFT_ServerManagerDeploymentTasks",
        "GetServerComponentsAsync",
        Box::new(run),
    );

    let ns = "root\\Microsoft\\Windows\\Storage";
    let disk = [
        "*ObjectId:string",
        "Number:uint32",
        "FriendlyName:string",
        "SerialNumber:string",
        "Size:uint64",
        "LargestFreeExtent:uint64",
        "PartitionStyle:uint16",
        "IsBoot:boolean",
        "HealthStatus:uint16",
    ];
    let values = [
        "d0",
        "0",
        "Virtual HD",
        "S1",
        "137438953472",
        "1048576",
        "2",
        "true",
        "0",
    ];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "MSFT_Disk", &disk, values);
    let partition = [
        "*ObjectId:string",
        "DiskNumber:uint32",
        "PartitionNumber:uint32",
        "DriveLetter:char16",
        "Offset:uint64",
        "Size:uint64",
        "IsHidden:boolean",
        "AccessPaths:string[]",
    ];
    let mut values: Vec<Value> = ["p1", "0", "1", "C", "1048576", "137436856320", "false"]
        .iter()
        .map(|value| text(value))
        .collect();
    values.push(texts(&["C:\\", "\\\\?\\Volume{1}\\"]));
    add(r, ns, "MSFT_Partition", &partition, values);
    let volume = [
        "*ObjectId:string",
        "Path:string",
        "FileSystemLabel:string",
        "FileSystem:string",
        "Size:uint64",
        "SizeRemaining:uint64",
        "HealthStatus:uint16",
    ];
    let values = ["v1", "\\\\?\\Volume{1}\\", "", "NTFS", "137436852224", "1000", "1"];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "MSFT_Volume", &volume, values);

    let ns = "root\\Microsoft\\Windows\\DFSN";
    let folder = [
        "*NamespacePath:string",
        "Type:uint32",
        "Description:string",
        "State:uint32",
        "Flags:uint32",
    ];
    let target = [
        "*NamespacePath:string",
        "*TargetPath:string",
        "State:uint32",
        "ReferralPriorityClass:uint32",
        "ReferralPriorityRank:uint32",
    ];
    let values = [r"\\contoso.com\files", "2", "Files", "1", "0"];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "MSFT_DFSNamespace", &folder, values);
    let found = |class: &str, path: &str, target: Option<&str>| {
        let mut properties = vec![("State", "1")];
        match target {
            Some(target) => properties.extend([("NamespacePath", path), ("TargetPath", target)]),
            None => properties.push(("NamespacePath", path)),
        }
        objects(vec![object(class, &properties)])
    };
    let (root, bob) = (r"\\contoso.com\files", r"\\contoso.com\files\bob");
    for (class, properties, input, name, value) in [
        (
            "MSFT_DFSNamespaceRootTarget",
            &target,
            "NamespaceRoot:string",
            "GetNamespaceRootTarget",
            found("MSFT_DFSNamespaceRootTarget", root, Some(r"\\FS01\files")),
        ),
        (
            "MSFT_DFSNamespaceFolder",
            &folder,
            "NamespacePath:string",
            "GetNamespaceFolder",
            found("MSFT_DFSNamespaceFolder", bob, None),
        ),
        (
            "MSFT_DFSNamespaceFolderTarget",
            &target,
            "NamespacePath:string",
            "GetNamespaceFolderTarget",
            found("MSFT_DFSNamespaceFolderTarget", bob, Some(r"\\FS02\bob")),
        ),
    ] {
        let output = format!("Output:string<{class}>[]");
        let get = [method(name, true, &[input], &[&output])];
        add_class(r, ns, class, properties, &get);
        on(r, ns, class, name, "Output", value);
    }

    let ns = "root\\MicrosoftDFS";
    let state = [
        "*Id:uint32",
        "State:uint32",
        "ServiceStartTime:datetime",
        "LastErrorCode:uint32",
    ];
    let values = vec![text("1"), text("1"), date("2026-12-24T10:00:00Z"), text("0")];
    add(r, ns, "DfsrInfo", &state, values);
    let folder = [
        "*ReplicatedFolderGuid:string",
        "ReplicationGroupGuid:string",
        "ReplicatedFolderName:string",
        "RootPath:string",
        "StagingSizeInMb:uint32",
        "Enabled:boolean",
        "ReadOnly:boolean",
        "IsPrimary:boolean",
    ];
    let values = ["F1", "G1", "Data", "D:\\Data", "4096", "true", "false", "true"];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "DfsrReplicatedFolderConfig", &folder, values);
    let state = [
        "*ReplicatedFolderGuid:string",
        "ReplicationGroupGuid:string",
        "State:uint32",
        "CurrentStageSizeInMb:uint32",
        "LastErrorCode:uint32",
    ];
    let values = ["F1", "G1", "4", "12", "0"].iter().map(|value| text(value)).collect();
    add(r, ns, "DfsrReplicatedFolderInfo", &state, values);
    let connection = [
        "*ConnectionGuid:string",
        "ReplicationGroupGuid:string",
        "PartnerName:string",
        "PartnerDn:string",
        "Inbound:boolean",
        "Enabled:boolean",
    ];
    let values = ["C1", "G1", "FS02", "", "true", "true"];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "DfsrConnectionConfig", &connection, values);
    add_class(
        r,
        ns,
        "DfsrConnectionInfo",
        &["*ConnectionGuid:string", "State:uint32"],
        &[],
    );

    let ns = "root\\Microsoft\\Windows\\FSRM";
    let quota = [
        "*Path:string",
        "Description:string",
        "Size:uint64",
        "Usage:uint64",
        "PeakUsage:uint64",
        "SoftLimit:boolean",
        "Disabled:boolean",
        "Template:string",
        "MatchesTemplate:boolean",
    ];
    let values = [
        "D:\\Home",
        "",
        "5368709120",
        "1024",
        "2048",
        "false",
        "false",
        "Home",
        "true",
    ];
    let values = values.iter().map(|value| text(value)).collect();
    add(r, ns, "MSFT_FSRMQuota", &quota, values);
    let screen = [
        "*Path:string",
        "Description:string",
        "Active:boolean",
        "IncludeGroup:string[]",
        "Template:string",
        "MatchesTemplate:boolean",
    ];
    let groups = texts(&["Audio", "Video"]);
    let values = vec![
        text("D:\\Home"),
        text(""),
        text("true"),
        groups,
        text(""),
        text("false"),
    ];
    add(r, ns, "MSFT_FSRMFileScreen", &screen, values);
    let group = [
        "*Name:string",
        "Description:string",
        "IncludePattern:string[]",
        "ExcludePattern:string[]",
    ];
    let values = vec![text("Audio"), text(""), texts(&["*.mp3", "*.wav"]), Value::Null];
    add(r, ns, "MSFT_FSRMFileGroup", &group, values);
    let report = [
        "*Name:string",
        "Namespace:string[]",
        "Status:uint32",
        "LastRun:datetime",
        "LastError:string",
    ];
    let last_run = date("2026-12-01T00:00:00Z");
    let values = vec![text("Large"), texts(&["D:\\", "E:\\"]), text("1"), last_run, text("")];
    add(r, ns, "MSFT_FSRMStorageReport", &report, values);

    let ns = "root\\virtualization\\v2";
    let summary = [
        "Name:string",
        "ElementName:string",
        "EnabledState:uint16",
        "NumberOfProcessors:uint16",
        "ProcessorLoad:uint16",
        "MemoryUsage:uint64",
        "UpTime:uint64",
        "GuestOperatingSystem:string",
        "StatusDescriptions:string[]",
    ];
    add_class(r, ns, "Msvm_SummaryInformation", &summary, &[]);
    let output = ["SummaryInformation:string<Msvm_SummaryInformation>[]"];
    let get = [method(
        "GetSummaryInformation",
        false,
        &["RequestedInformation:uint32[]"],
        &output,
    )];
    let service = "Msvm_VirtualSystemManagementService";
    add_class(r, ns, service, &["*Name:string"], &get);
    r.add(ns, object(service, &[("Name", "vmms")]));
    let machine = object(
        "Msvm_SummaryInformation",
        &[
            ("Name", MACHINE),
            ("ElementName", "web"),
            ("EnabledState", "2"),
            ("NumberOfProcessors", "4"),
            ("ProcessorLoad", "7"),
            ("MemoryUsage", "2048"),
            ("UpTime", "90500"),
            ("GuestOperatingSystem", "Linux"),
        ],
    )
    // As many machines have.
    .with("StatusDescriptions", texts(&[&"x".repeat(600_000)]));
    let output = "SummaryInformation";
    on(r, ns, service, "GetSummaryInformation", output, objects(vec![machine]));
    let adapter = ["*InstanceID:string", "IPAddresses:string[]"];
    let id = format!("Microsoft:GuestNetwork\\{MACHINE}\\A");
    let values = vec![text(&id), texts(&["10.0.0.5", "fe80::1"])];
    add(r, ns, "Msvm_GuestNetworkAdapterConfiguration", &adapter, values);
    repository
}

/// Runs the tool: its output, or its errors when it failed.
async fn run(address: std::net::SocketAddr, transport: &str, command: &[&str]) -> Result<String, String> {
    let mut tool = std::process::Command::new(env!("CARGO_BIN_EXE_ironwmi"));
    tool.arg(command[0]).arg(address.to_string()).args(&command[1..]);
    tool.args(["-t", transport, "--auth", "ntlm", "-u", "alice"])
        .env("IRONWMI_PASSWORD", "s3cret!");
    let output = tokio::task::spawn_blocking(move || tool.output()).await;
    let output = output.expect("the tool").expect("the tool");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    if output.status.success() {
        Ok(text(&output.stdout))
    } else {
        Err(text(&output.stderr))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn all_commands() {
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("server");
    let expected = include_str!("server.txt").replace("\r\n", "\n");
    for (transport, address) in [("winrm", winrm.address()), ("dcom", dcom.address())] {
        let mut transcript = String::new();
        for command in [
            "overview",
            "shares",
            "features",
            "disks",
            "dfs",
            "replication",
            "resources",
            "machines",
        ] {
            for command in [&[command][..], &[command, "--json"]] {
                let output = run(address, transport, command).await;
                transcript += &format!("$ {}\n{}", command.join(" "), output.expect("success"));
            }
        }
        if std::env::var_os("IRONWMI_WRITE_EXPECTED").is_some() {
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/server.txt"), &transcript).expect("write");
        } else {
            assert_eq!(transcript, expected, "{transport}");
        }
        let elsewhere = run(address, transport, &["shares", "-n", "root\\cimv2"]).await;
        elsewhere.expect_err("another namespace");
    }
}
