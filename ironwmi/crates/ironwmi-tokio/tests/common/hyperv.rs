//! A Hyper-V of [`ironwmi_server`]: the classes have the members that Windows gives them, of which only those that the clients
//! use are here.

use std::sync::{Arc, Mutex};

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};

pub(crate) const NAMESPACE: &str = "root\\virtualization\\v2";
pub(crate) const ID: &str = "5E8D3A5C-2B8F-4D8E-9A41-3C6D0A7B1F20";
pub(crate) const OTHER: &str = "0B3F6D77-6C1E-4B57-8B6A-F2A9C1D4E8AA";
pub(crate) const JOB: &str = "root\\virtualization\\v2:Msvm_ConcreteJob.InstanceID=\"J1\"";

pub(crate) fn property(name: &str, ty: &str) -> String {
    format!(r#"<PROPERTY NAME="{name}" TYPE="{ty}"></PROPERTY>"#)
}

pub(crate) fn key(name: &str) -> String {
    format!(
        r#"<PROPERTY NAME="{name}" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>"#
    )
}

pub(crate) fn method(name: &str, inputs: &[(&str, &str)]) -> String {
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

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.into())
}

pub(crate) const SUMMARY_METHOD: &str = r#"<METHOD NAME="GetSummaryInformation" TYPE="uint32">
<PARAMETER.REFARRAY NAME="SettingData"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFARRAY>
<PARAMETER.ARRAY NAME="RequestedInformation" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
<PARAMETER.ARRAY NAME="SummaryInformation" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Msvm_SummaryInformation</VALUE></QUALIFIER></PARAMETER.ARRAY>
</METHOD>"#;

pub(crate) const THUMBNAIL_METHOD: &str = r#"<METHOD NAME="GetVirtualSystemThumbnailImage" TYPE="uint32">
<PARAMETER.REFERENCE NAME="TargetSystem"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.REFERENCE>
<PARAMETER NAME="WidthPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="HeightPixels" TYPE="uint16"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER.ARRAY NAME="ImageData" TYPE="uint8"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
</METHOD>"#;

pub(crate) fn array(values: &[&str]) -> Value {
    Value::Array(values.iter().map(|value| text(value)).collect())
}

pub(crate) const REALIZED: &str = "Microsoft:Hyper-V:System:Realized";
pub(crate) const SNAPSHOT: &str = "Microsoft:Hyper-V:Snapshot:Realized";

/// The settings of the machine or of a checkpoint of it.
pub(crate) fn settings(id: &str, label: &str, kind: &str, parent: Option<&str>) -> Instance {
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

pub(crate) fn job(state: &str, percent: &str) -> Instance {
    Instance::new("Msvm_ConcreteJob", "")
        .with("InstanceID", text("J1"))
        .with("JobState", text(state))
        .with("PercentComplete", text(percent))
        .with("JobStatus", text("Working"))
}

pub(crate) fn system(name: &str, label: &str, state: &str) -> Instance {
    Instance::new("Msvm_ComputerSystem", "")
        .with("CreationClassName", text("Msvm_ComputerSystem"))
        .with("Name", text(name))
        .with("ElementName", text(label))
        .with("EnabledState", text(state))
}

/// The integration service of the machine for the shutdown; `status` is 2 while its system answers.
pub(crate) fn shutdown_component(status: &str) -> Instance {
    Instance::new("Msvm_ShutdownComponent", "")
        .with("CreationClassName", text("Msvm_ShutdownComponent"))
        .with("DeviceID", text("Microsoft:1"))
        .with("SystemCreationClassName", text("Msvm_ComputerSystem"))
        .with("SystemName", text(ID))
        .with("OperationalStatus", Value::Array(vec![text(status)]))
}

/// The calls that the server got.
pub(crate) type Calls = Arc<Mutex<Vec<String>>>;

pub(crate) fn repository(calls: &Calls) -> Repository {
    let mut repository = Repository::new();
    add_to(&mut repository, calls);
    repository
}

/// Adds the machines and their classes to `repository`, and what the clients call to `calls`.
pub(crate) fn add_to(repository: &mut Repository, calls: &Calls) {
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
            let off = summary(OTHER, "db", "3")
                .with("MemoryAvailable", text("2147483647"))
                .with("MemoryUsage", text("18446744073709551615"));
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
        // Of a machine without any address.
        (format!("Microsoft:GuestNetwork\\{OTHER}\\A"), ["", ""]),
    ] {
        repository.add(
            NAMESPACE,
            Instance::new("Msvm_GuestNetworkAdapterConfiguration", "")
                .with("InstanceID", text(&adapter))
                .with("IPAddresses", array(&addresses)),
        );
    }
    repository.add(NAMESPACE, job("3", "0"));
}
