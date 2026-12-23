//! The configuration of SQL Server over WinRM and DCOM, from ironwmi-server.

use core::time::Duration;
use std::sync::{Arc, Mutex};

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
use ironwmi_sqlserver::{
    Alias, Credentials, DcomClient, Error, FilestreamLevel, ManagedComputer, PropertyValue, ServiceState, ServiceType,
    StartMode, WinRmConnector, WmiTransport,
};
use ironwmi_tokio::AuthPackage;

const ROOT: &str = "root\\Microsoft\\SQLServer";
const NAMESPACE: &str = "root\\Microsoft\\SQLServer\\ComputerManagement16";

/// Over DCOM the server makes the instances itself.
const NAMESPACE_CLASS: &str = r#"<CLASS NAME="__NAMESPACE"><PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY></CLASS>"#;

/// The classes: `name:type`, with `*` for a key and `[]` for an array, then the methods.
const CLASSES: &[(&str, &str, &str)] = &[
    (
        "SqlService",
        "ServiceName:string* SQLServiceType:uint32* DisplayName:string Description:string BinaryPath:string \
         StartName:string StartMode:uint32 State:uint32 ProcessId:uint32 ExitCode:uint32 AcceptPause:boolean \
         AcceptStop:boolean Dependencies:string[] HostName:string",
        "StartService() StopService() PauseService() ResumeService() SetStartMode(StartMode:uint32) \
         SetServiceAccount(ServiceStartName:string,ServiceStartPassword:string) \
         SetServiceAccountPassword(AccountOldPassword:string,AccountNewPassword:string)",
    ),
    (
        "SqlServiceAdvancedProperty",
        "ServiceName:string* SqlServiceType:uint32* PropertyIndex:uint32* PropertyName:string* IsReadOnly:boolean \
         PropertyNumValue:uint32 PropertyStrValue:string PropertyValueType:uint32",
        "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string)",
    ),
    (
        "ServerSettings",
        "InstanceName:string*",
        "GetCurrentCertificate(>SHA:string) SetCurrentCertificate(SHA:string) RemoveCertificate()",
    ),
    (
        "ServerNetworkProtocol",
        "InstanceName:string* ProtocolName:string* ProtocolDisplayName:string Enabled:boolean",
        "SetEnable() SetDisable()",
    ),
    (
        "ServerNetworkProtocolIPAddress",
        "InstanceName:string* ProtocolName:string* IpAddressName:string* Enabled:boolean",
        "SetEnable() SetDisable()",
    ),
    (
        "ServerNetworkProtocolProperty",
        "InstanceName:string* ProtocolName:string* IPAddressName:string* PropertyName:string* PropertyType:uint32* \
         PropertyNumVal:uint32 PropertyStrVal:string PropertyValType:uint32",
        "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string) SetFlag(BoolValue:boolean)",
    ),
    (
        "ClientNetworkProtocol",
        "ProtocolName:string* ProtocolDisplayName:string ProtocolDLL:string ProtocolOrder:uint32",
        "SetEnable() SetDisable() SetOrderValue(OrderValue:uint32)",
    ),
    (
        "ClientNetworkProtocolProperty",
        "ProtocolName:string* PropertyIdx:uint32* PropertyType:uint32* PropertyName:string PropertyNumVal:uint32 \
         PropertyStrVal:string PropertyValType:uint32",
        "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string) SetFlag(BoolValue:boolean)",
    ),
    (
        "SqlServerAlias",
        "AliasName:string* ServerName:string ProtocolName:string ConnectionString:string",
        "",
    ),
    (
        "HADRServiceSettings",
        "InstanceName:string* CanSetHADRService:boolean* HADRServiceEnabled:boolean IsClusterRequired:boolean \
         WindowsFailoverClusterName:string",
        "ChangeHADRService(HADRServiceEnabled:uint32)",
    ),
    (
        "FilestreamSettings",
        "InstanceName:string* AccessLevel:uint32 ShareName:string IsClustered:boolean IncompleteOperation:boolean \
         RsFxVersion:string",
        "EnableFilestream(AccessLevel:uint32,ShareName:string)",
    ),
];

/// The methods called, as `Class{keys}.Method(arguments)`, and what they return.
#[derive(Clone, Default)]
struct Calls {
    log: Arc<Mutex<Vec<String>>>,
    code: Arc<Mutex<u32>>,
}

impl Calls {
    fn take(&self) -> Vec<String> {
        core::mem::take(&mut *self.log.lock().expect("log"))
    }

    fn return_code(&self, code: u32) {
        *self.code.lock().expect("code") = code;
    }
}

fn class_xml(name: &str, properties: &str, methods: &str) -> String {
    let mut xml = format!(r#"<CLASS NAME="{name}">"#);
    for property in properties.split_whitespace() {
        let (name, kind) = property.split_once(':').expect("a type");
        let key = if kind.ends_with('*') {
            r#"<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#
        } else {
            ""
        };
        let element = if kind.ends_with("[]") {
            "PROPERTY.ARRAY"
        } else {
            "PROPERTY"
        };
        let kind = kind.trim_end_matches(['*', '[', ']']);
        xml += &format!(r#"<{element} NAME="{name}" TYPE="{kind}">{key}</{element}>"#);
    }
    for method in methods.split_whitespace() {
        let (name, parameters) = method.trim_end_matches(')').split_once('(').expect("parameters");
        xml += &format!(r#"<METHOD NAME="{name}" TYPE="uint32">"#);
        for parameter in parameters.split(',').filter(|p| !p.is_empty()) {
            let (name, kind) = parameter.split_once(':').expect("a type");
            let direction = if name.starts_with('>') { "Out" } else { "In" };
            let name = name.trim_start_matches('>');
            xml += &format!(
                r#"<PARAMETER NAME="{name}" TYPE="{kind}"><QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>"#
            );
        }
        xml += "</METHOD>";
    }
    xml.push_str("</CLASS>");
    xml
}

fn keys_of(properties: &str) -> Vec<String> {
    let keys = properties.split_whitespace().filter_map(|p| p.strip_suffix('*'));
    keys.map(|k| k.split(':').next().unwrap_or_default().to_owned())
        .collect()
}

fn describe(instance: &Instance, keys: Option<&[String]>) -> String {
    let mut parts: Vec<_> = instance
        .properties
        .iter()
        .filter(|(name, _)| keys.is_none_or(|keys| keys.contains(name)))
        .map(|(name, value)| match value {
            Value::Text(text) => format!("{name}={text}"),
            value => format!("{name}={value:?}"),
        })
        .collect();
    parts.sort();
    parts.join(",")
}

/// An instance of `class` from `name=value` parts; a name alone has no value.
fn add(repository: &mut Repository, class: &str, properties: &[&str]) {
    let instance = properties.iter().fold(Instance::new(class, ""), |instance, property| {
        match property.split_once('=') {
            Some((name, value)) => instance.with(name, Value::Text(value.into())),
            None => instance.with(*property, Value::Null),
        }
    });
    repository.add(NAMESPACE, instance);
}

fn repository(calls: &Calls) -> Repository {
    let mut repository = Repository::new();
    repository.add_class(ROOT, NAMESPACE_CLASS).expect("class definition");
    // A version that was uninstalled, without classes, and one that is older.
    for name in [
        "ServerEvents",
        "ComputerManagement9",
        "ComputerManagement17",
        "ComputerManagement16",
    ] {
        repository.add(
            ROOT,
            Instance::new("__NAMESPACE", "").with("Name", Value::Text(name.into())),
        );
        repository.add(&format!("{ROOT}\\{name}"), Instance::new("Other", ""));
    }
    for (class, properties, methods) in CLASSES {
        repository
            .add_class(NAMESPACE, &class_xml(class, properties, methods))
            .expect("class definition");
        for method in methods.split_whitespace() {
            let method = method.split('(').next().expect("a name");
            let (calls, keys) = (calls.clone(), keys_of(properties));
            let name = format!("{class}.{method}");
            repository.on_method(
                NAMESPACE,
                class,
                method,
                Box::new(move |target, input| {
                    let target = target.map(|t| describe(t, Some(&keys))).unwrap_or_default();
                    let call = format!("{name}{{{target}}}({})", describe(input, None));
                    calls.log.lock().expect("log").push(call);
                    let code = calls.code.lock().expect("code").to_string();
                    let mut output = vec![("ReturnValue".to_owned(), Value::Text(code))];
                    if name.ends_with("GetCurrentCertificate") {
                        output.push(("SHA".to_owned(), Value::Text("AB".repeat(20))));
                    }
                    Ok(output)
                }),
            );
        }
    }

    for service in [
        ["MSSQLSERVER", "1", "4", "2"],
        ["MSSQL$TWO", "1", "1", "3"],
        ["SQLBrowser", "7", "1", "4"],
    ] {
        let [name, kind, state, mode] = service;
        let mut parts: Vec<String> = [
            ("ServiceName", name),
            ("SQLServiceType", kind),
            ("State", state),
            ("StartMode", mode),
        ]
        .map(|(name, value)| format!("{name}={value}"))
        .into();
        parts.push(format!("StartName=NT Service\\{name}"));
        parts.push("AcceptStop=true".to_owned());
        let parts: Vec<_> = parts.iter().map(String::as_str).collect();
        add(&mut repository, "SqlService", &parts);
    }
    for (index, property) in [
        ["VERSION", "0", "PropertyStrValue=16.0.1000.6", "true"],
        ["CLUSTERED", "1", "PropertyNumValue=0", "true"],
        ["VSNAME", "0", "PropertyStrValue", "true"],
        ["SKU", "2", "PropertyNumValue=2702571241", "true"],
        [
            "STARTUPPARAMETERS",
            "0",
            "PropertyStrValue=-dC:\\master.mdf;-eC:\\ERRORLOG",
            "false",
        ],
        ["ERRORREPORTING", "1", "PropertyNumValue=1", "false"],
    ]
    .iter()
    .enumerate()
    {
        let [name, kind, value, read_only] = property;
        for service in ["MSSQLSERVER", "MSSQL$TWO"] {
            add(
                &mut repository,
                "SqlServiceAdvancedProperty",
                &[
                    &format!("ServiceName={service}"),
                    "SqlServiceType=1",
                    &format!("PropertyIndex={index}"),
                    &format!("PropertyName={name}"),
                    &format!("PropertyValueType={kind}"),
                    &format!("IsReadOnly={read_only}"),
                    value,
                ],
            );
        }
    }
    for instance in ["MSSQLSERVER", "TWO"] {
        let instance = &format!("InstanceName={instance}");
        add(&mut repository, "ServerSettings", &[instance]);
        add(
            &mut repository,
            "FilestreamSettings",
            &[
                instance,
                "AccessLevel=2",
                "ShareName=FILES",
                "IsClustered=false",
                "IncompleteOperation=false",
            ],
        );
        for (protocol, enabled) in [("Sm", "true"), ("Np", "false"), ("Tcp", "true")] {
            let protocol = &format!("ProtocolName={protocol}");
            add(
                &mut repository,
                "ServerNetworkProtocol",
                &[
                    instance,
                    protocol,
                    &format!("Enabled={enabled}"),
                    "ProtocolDisplayName=Shown",
                ],
            );
        }
        add(
            &mut repository,
            "ServerNetworkProtocolIPAddress",
            &[instance, "ProtocolName=Tcp", "IpAddressName=IP1", "Enabled=true"],
        );
        add(
            &mut repository,
            "ServerNetworkProtocolIPAddress",
            &[instance, "ProtocolName=Tcp", "IpAddressName=IPAll", "Enabled"],
        );
        for (address, name, kind, value) in [
            ("", "ListenOnAllIPs", ("0", "4"), "PropertyNumVal=1"),
            ("", "KeepAlive", ("1", "4"), "PropertyNumVal=30000"),
            ("IP1", "IpAddress", ("1", "1"), "PropertyStrVal=10.0.0.1"),
            ("IP1", "TcpPort", ("1", "1"), "PropertyStrVal="),
            ("IPAll", "TcpPort", ("1", "1"), "PropertyStrVal=1433"),
            ("IPAll", "TcpDynamicPorts", ("1", "1"), "PropertyStrVal"),
        ] {
            add(
                &mut repository,
                "ServerNetworkProtocolProperty",
                &[
                    instance,
                    "ProtocolName=Tcp",
                    &format!("IPAddressName={address}"),
                    &format!("PropertyName={name}"),
                    &format!("PropertyType={}", kind.0),
                    &format!("PropertyValType={}", kind.1),
                    value,
                ],
            );
        }
    }
    for (name, order) in [("np", "0"), ("tcp", "2"), ("sm", "1")] {
        add(
            &mut repository,
            "ClientNetworkProtocol",
            &[
                &format!("ProtocolName={name}"),
                &format!("ProtocolOrder={order}"),
                "ProtocolDLL=SQLNCLI",
            ],
        );
    }
    add(
        &mut repository,
        "ClientNetworkProtocolProperty",
        &[
            "ProtocolName=tcp",
            "PropertyIdx=3",
            "PropertyType=1",
            "PropertyName=Default Port",
            "PropertyValType=4",
            "PropertyNumVal=1433",
        ],
    );
    add(
        &mut repository,
        "SqlServerAlias",
        &[
            "AliasName=it's\\old",
            "ServerName=db",
            "ProtocolName=tcp",
            "ConnectionString=1433",
        ],
    );
    add(
        &mut repository,
        "HADRServiceSettings",
        &[
            "InstanceName=MSSQLSERVER",
            "CanSetHADRService=true",
            "HADRServiceEnabled=false",
            "IsClusterRequired=true",
            "WindowsFailoverClusterName=wsfc",
        ],
    );
    repository
}

fn credentials() -> Credentials {
    Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm)
}

fn config() -> ServerConfig {
    ServerConfig::with_user("alice", "s3cret!")
}

/// Runs `test` over WinRM, then over DCOM, each with its server.
async fn over_both(test: impl AsyncFn(&mut ManagedComputer, &Calls)) {
    let calls = Calls::default();
    let server = WinRmServer::start(config(), repository(&calls)).await.expect("server");
    let connector = WinRmConnector::http(&server.address().to_string(), credentials());
    let mut computer = ManagedComputer::connect_winrm(connector).await.expect("WinRM");
    assert_eq!((computer.transport(), computer.version()), (WmiTransport::WinRm, 16));
    test(&mut computer, &calls).await;
    computer.close().await.expect("close");

    let calls = Calls::default();
    let server = WmiDcomServer::start(config(), repository(&calls))
        .await
        .expect("server");
    let dcom = DcomClient::new("127.0.0.1", credentials()).with_connector(server.connector());
    let mut computer = ManagedComputer::connect_dcom(dcom).await.expect("DCOM");
    assert_eq!((computer.transport(), computer.version()), (WmiTransport::Dcom, 16));
    test(&mut computer, &calls).await;
    computer.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn services_and_their_properties() {
    over_both(async |computer, calls| {
        let services = computer.services().await.expect("services");
        assert_eq!(services.len(), 3);
        let instances: Vec<_> = services.iter().map(|s| s.instance_name()).collect();
        assert_eq!(instances, [Some("MSSQLSERVER"), Some("TWO"), None]);

        let service = computer.service("MSSQL$TWO").await.expect("service");
        assert_eq!(
            (service.kind, service.state),
            (ServiceType::SqlServer, ServiceState::Stopped)
        );
        assert_eq!((service.start_mode, service.accepts_stop), (StartMode::Manual, true));
        assert_eq!(service.account, "NT Service\\MSSQL$TWO");
        assert!(matches!(computer.service("no").await, Err(Error::NotFound(_))));

        let properties = computer.advanced_properties(&service).await.expect("properties");
        assert_eq!(properties.iter().count(), 6);
        assert_eq!(properties.text("version"), Some("16.0.1000.6"));
        assert_eq!(properties.flag("CLUSTERED"), Some(false));
        assert_eq!(properties.get("VSNAME").map(|p| p.value.is_none()), Some(true));
        let sku = properties.get("SKU").and_then(|p| p.value.clone());
        assert_eq!(sku, Some(PropertyValue::Number(2_702_571_241)));

        computer
            .set_startup_parameters(&service, "-dA;-lB;-T1118")
            .await
            .expect("parameters");
        let reporting = properties.get("ERRORREPORTING").expect("a flag");
        computer.set_advanced_property(reporting, false).await.expect("flag");
        let refused = computer.set_advanced_property(reporting, "no").await;
        assert!(matches!(refused, Err(Error::Invalid(_))));
        let version = properties.get("VERSION").expect("a text");
        let refused = computer.set_advanced_property(version, "17").await;
        assert!(matches!(refused, Err(Error::Invalid(_))));
        assert_eq!(
            calls.take(),
            [
                "SqlServiceAdvancedProperty.SetStringValue{PropertyIndex=4,PropertyName=STARTUPPARAMETERS,\
                 ServiceName=MSSQL$TWO,SqlServiceType=1}(StrValue=-dA;-lB;-T1118)",
                "SqlServiceAdvancedProperty.SetNumericalValue{PropertyIndex=5,PropertyName=ERRORREPORTING,\
                 ServiceName=MSSQL$TWO,SqlServiceType=1}(NumValue=0)",
            ]
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn services_are_changed() {
    over_both(async |computer, calls| {
        let service = computer.service("MSSQL$TWO").await.expect("service");
        computer.start_service(&service).await.expect("start");
        computer.stop_service(&service).await.expect("stop");
        computer.pause_service(&service).await.expect("pause");
        computer.resume_service(&service).await.expect("resume");
        computer
            .set_start_mode(&service, StartMode::Automatic)
            .await
            .expect("start mode");
        computer
            .set_service_account(&service, "D\\sql", "p<w>&\"d")
            .await
            .expect("account");
        computer
            .set_service_password(&service, "old", "new")
            .await
            .expect("password");
        let target = "{SQLServiceType=1,ServiceName=MSSQL$TWO}";
        assert_eq!(
            calls.take(),
            [
                "StartService()",
                "StopService()",
                "PauseService()",
                "ResumeService()",
                "SetStartMode(StartMode=2)",
                "SetServiceAccount(ServiceStartName=D\\sql,ServiceStartPassword=p<w>&\"d)",
                "SetServiceAccountPassword(AccountNewPassword=new,AccountOldPassword=old)",
            ]
            .map(|call| format!("SqlService.{}", call.replacen('(', &format!("{target}("), 1)))
        );
        let refused = computer.set_service_account(&service, "", "x").await;
        assert!(matches!(refused, Err(Error::Invalid(_))));

        calls.return_code(22);
        let error = computer
            .set_service_account(&service, "nobody", "secret")
            .await
            .expect_err("22");
        assert!(matches!(error, Error::Method { code: 22, .. }), "{error}");
        assert_eq!(
            error.to_string(),
            "SqlService.SetServiceAccount returned 22: the account is invalid or may not run the service"
        );

        let state = ServiceState::Stopped;
        computer
            .wait_for_state("MSSQL$TWO", state, Duration::ZERO)
            .await
            .expect("stopped");
        let late = computer
            .wait_for_state("MSSQL$TWO", ServiceState::Running, Duration::ZERO)
            .await;
        assert!(matches!(late, Err(Error::Timeout(_))));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn instances_and_their_protocols() {
    over_both(async |computer, calls| {
        let instances = computer.instances().await.expect("instances");
        assert_eq!(
            instances.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["MSSQLSERVER", "TWO"]
        );
        let instance = computer.instance("TWO").await.expect("instance");
        assert_eq!(instance, instances[1]);
        assert!(matches!(computer.instance("no").await, Err(Error::NotFound(_))));

        let enabled: Vec<_> = instance
            .protocols
            .iter()
            .map(|p| (p.name.as_str(), p.is_enabled))
            .collect();
        assert_eq!(enabled, [("Sm", true), ("Np", false), ("Tcp", true)]);
        let tcp = instance.protocol("tcp").expect("TCP");
        assert_eq!((tcp.properties.len(), tcp.ip_addresses.len()), (2, 2));
        let (first, all) = (&tcp.ip_addresses[0], tcp.ip_address("ipall").expect("IPAll"));
        assert_eq!((first.is_enabled, all.is_enabled), (Some(true), None));
        assert_eq!((first.address(), first.tcp_port()), (Some("10.0.0.1"), None));
        assert_eq!(
            (all.address(), all.tcp_port(), all.tcp_dynamic_ports()),
            (None, Some("1433"), None)
        );

        computer.set_protocol_enabled("TWO", "Np", true).await.expect("enable");
        computer
            .set_protocol_enabled("TWO", "Np", false)
            .await
            .expect("disable");
        computer
            .set_ip_address_enabled("TWO", "IP1", false)
            .await
            .expect("address");
        let listen = tcp.property("ListenOnAllIPs").expect("a flag");
        assert_eq!(listen.value, Some(PropertyValue::Flag(true)));
        computer.set_protocol_property(listen, false).await.expect("flag");
        let keep_alive = tcp.property("KeepAlive").expect("a number");
        assert_eq!(keep_alive.value, Some(PropertyValue::Number(30_000)));
        computer
            .set_protocol_property(keep_alive, 60_000)
            .await
            .expect("number");
        let port = all.property("TcpPort").expect("a text");
        computer.set_protocol_property(port, "").await.expect("text");
        let refused = computer.set_protocol_property(port, 1433).await;
        assert!(matches!(refused, Err(Error::Invalid(_))));
        assert_eq!(
            calls.take(),
            [
                "ServerNetworkProtocol.SetEnable{InstanceName=TWO,ProtocolName=Np}()",
                "ServerNetworkProtocol.SetDisable{InstanceName=TWO,ProtocolName=Np}()",
                "ServerNetworkProtocolIPAddress.SetDisable{InstanceName=TWO,IpAddressName=IP1,ProtocolName=Tcp}()",
                "ServerNetworkProtocolProperty.SetFlag{IPAddressName=,InstanceName=TWO,PropertyName=ListenOnAllIPs,\
                 PropertyType=0,ProtocolName=Tcp}(BoolValue=false)",
                "ServerNetworkProtocolProperty.SetNumericalValue{IPAddressName=,InstanceName=TWO,\
                 PropertyName=KeepAlive,PropertyType=1,ProtocolName=Tcp}(NumValue=60000)",
                "ServerNetworkProtocolProperty.SetStringValue{IPAddressName=IPAll,InstanceName=TWO,\
                 PropertyName=TcpPort,PropertyType=1,ProtocolName=Tcp}(StrValue=)",
            ]
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_hadr_and_filestream() {
    over_both(async |computer, calls| {
        let thumbprint = "AB".repeat(20);
        assert_eq!(
            computer.certificate("TWO").await.expect("read"),
            Some(thumbprint.clone())
        );
        computer.set_certificate("TWO", &thumbprint).await.expect("set");
        computer.remove_certificate("TWO").await.expect("remove");
        let refused = computer.set_certificate("TWO", "AB CD").await;
        assert!(matches!(refused, Err(Error::Invalid(_))));

        let hadr = computer.hadr("MSSQLSERVER").await.expect("HADR").expect("settings");
        assert_eq!((hadr.is_enabled, hadr.can_change), (false, true));
        assert_eq!(hadr.cluster_name.as_deref(), Some("wsfc"));
        assert_eq!(computer.hadr("TWO").await.expect("HADR"), None);
        computer.set_hadr("MSSQLSERVER", true).await.expect("on");
        computer.set_hadr("MSSQLSERVER", false).await.expect("off");
        assert!(matches!(computer.set_hadr("TWO", true).await, Err(Error::NotFound(_))));

        let filestream = computer.filestream("TWO").await.expect("FILESTREAM");
        assert_eq!(
            (filestream.level, filestream.share_name.as_str()),
            (FilestreamLevel::LocalFiles, "FILES")
        );
        let level = FilestreamLevel::RemoteFiles;
        assert!(!computer.set_filestream("TWO", level, "NEW").await.expect("set"));
        assert_eq!(
            calls.take(),
            [
                "ServerSettings.GetCurrentCertificate{InstanceName=TWO}()".to_owned(),
                format!("ServerSettings.SetCurrentCertificate{{InstanceName=TWO}}(SHA={thumbprint})"),
                "ServerSettings.RemoveCertificate{InstanceName=TWO}()".to_owned(),
                "HADRServiceSettings.ChangeHADRService{CanSetHADRService=true,InstanceName=MSSQLSERVER}\
                 (HADRServiceEnabled=1)"
                    .to_owned(),
                "HADRServiceSettings.ChangeHADRService{CanSetHADRService=true,InstanceName=MSSQLSERVER}\
                 (HADRServiceEnabled=0)"
                    .to_owned(),
                "FilestreamSettings.EnableFilestream{InstanceName=TWO}(AccessLevel=3,ShareName=NEW)".to_owned(),
            ]
        );
        calls.return_code(0x8007_0BC3);
        assert!(computer.set_filestream("TWO", level, "NEW").await.expect("restart"));
        calls.return_code(0x8004_100C);
        let error = computer.set_filestream("TWO", level, "NEW").await.expect_err("refused");
        assert_eq!(
            error.to_string(),
            "FilestreamSettings.EnableFilestream returned 0x8004100C"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_protocols_and_aliases() {
    over_both(async |computer, calls| {
        let protocols = computer.client_protocols().await.expect("protocols");
        let order: Vec<_> = protocols
            .iter()
            .map(|p| (p.name.as_str(), p.order, p.is_enabled()))
            .collect();
        assert_eq!(order, [("sm", 1, true), ("tcp", 2, true), ("np", 0, false)]);
        let port = protocols[1].property("Default Port").expect("port");
        assert_eq!(port.value, Some(PropertyValue::Number(1433)));
        computer.set_protocol_property(port, 1434).await.expect("port");
        computer.set_client_protocol_enabled("np", true).await.expect("enable");
        computer.set_client_protocol_order("np", 1).await.expect("order");
        assert_eq!(
            calls.take(),
            [
                "ClientNetworkProtocolProperty.SetNumericalValue{PropertyIdx=3,PropertyType=1,ProtocolName=tcp}\
                 (NumValue=1434)",
                "ClientNetworkProtocol.SetEnable{ProtocolName=np}()",
                "ClientNetworkProtocol.SetOrderValue{ProtocolName=np}(OrderValue=1)",
            ]
        );

        let old = computer.aliases().await.expect("aliases");
        assert_eq!(
            (old.len(), old[0].name.as_str(), old[0].server.as_str()),
            (1, "it's\\old", "db")
        );
        let new = Alias {
            name: "new \"one\"".to_owned(),
            server: "db2".to_owned(),
            protocol: "np".to_owned(),
            connection_string: "\\\\db2\\pipe\\sql\\query".to_owned(),
        };
        computer.create_alias(&new).await.expect("create");
        assert!(matches!(
            computer.create_alias(&new).await,
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(
            computer.aliases().await.expect("aliases"),
            [old[0].clone(), new.clone()]
        );
        computer.delete_alias(&old[0].name).await.expect("delete");
        assert_eq!(computer.aliases().await.expect("aliases"), [new]);
        assert!(matches!(computer.delete_alias("no").await, Err(Error::NotFound(_))));
    })
    .await;
}

/// A server with WMI but without SQL Server, or with what an uninstalled one left.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_sql_server() {
    let empty = || {
        let mut repository = Repository::new();
        repository.add("root\\cimv2", Instance::new("Other", ""));
        repository
    };
    let left = || {
        let mut repository = empty();
        repository.add_class(ROOT, NAMESPACE_CLASS).expect("class definition");
        repository.add(
            ROOT,
            Instance::new("__NAMESPACE", "").with("Name", Value::Text("ComputerManagement15".into())),
        );
        repository.add(&format!("{ROOT}\\ComputerManagement15"), Instance::new("Other", ""));
        repository
    };
    for repository in [empty(), left()] {
        let server = WinRmServer::start(config(), repository).await.expect("server");
        let connector = WinRmConnector::http(&server.address().to_string(), credentials());
        let result = ManagedComputer::connect_winrm(connector).await;
        assert!(matches!(result, Err(Error::NotInstalled)), "{result:?}");
    }
    for repository in [empty(), left()] {
        let server = WmiDcomServer::start(config(), repository).await.expect("server");
        let dcom = DcomClient::new("127.0.0.1", credentials()).with_connector(server.connector());
        let result = ManagedComputer::connect_dcom(dcom).await;
        assert!(matches!(result, Err(Error::NotInstalled)), "{result:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dcom_stands_in_for_winrm() {
    let calls = Calls::default();
    let server = WmiDcomServer::start(config(), repository(&calls))
        .await
        .expect("server");
    let dcom = DcomClient::new("127.0.0.1", credentials()).with_connector(server.connector());
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").to_string()
    };
    let computer = ManagedComputer::connect(WinRmConnector::http(&closed, credentials()), dcom.clone())
        .await
        .expect("connect");
    assert_eq!(computer.transport(), WmiTransport::Dcom);

    // Not after a refused password.
    let winrm = WinRmServer::start(config(), repository(&calls)).await.expect("server");
    let wrong = Credentials::new("alice", "wrong").with_package(AuthPackage::Ntlm);
    let connector = WinRmConnector::http(&winrm.address().to_string(), wrong);
    let result = ManagedComputer::connect(connector, dcom).await;
    assert!(matches!(result, Err(Error::Wmi(_))), "{result:?}");
}
