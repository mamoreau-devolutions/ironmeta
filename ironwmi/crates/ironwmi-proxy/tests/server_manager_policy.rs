//! A sample policy for those who may look at a server but not change it, over WinRM and DCOM, to start from. It is
//! [`ReadOnly`] with the methods that only read: those of the roles and features, the disks, the shares, DFS and the overview of
//! `ironwmi-tokio`. All other methods are refused, those too that add a feature or format a volume. What the resources of a file
//! server have (quotas, file screens, reports) is read without any.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_proxy::{Decision, Policy, ReadOnly, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::wsman::Value;
use ironwmi_tokio::wsman::inspect::{Operation, RequestInfo};
use ironwmi_tokio::{Credentials, Error, WinRmClient, WinRmConnector};

struct Viewer;

impl Viewer {
    /// Whether a method only reads, although WMI has it as a call. `keys` are the values of its argument `sSubKeyName`.
    fn is_reading(class: &str, method: &str, keys: &[&str]) -> bool {
        const READING: [(&str, &str); 13] = [
            ("MSFT_ServerManagerDeploymentTasks", "GetServerComponentsAsync"),
            ("MSFT_ServerManagerDeploymentTasks", "GetEnumerationRequestState"),
            ("MSFT_ServerManagerDeploymentTasks", "GetAlterationRequestState"),
            ("MSFT_Partition", "GetSupportedSize"),
            ("MSFT_SmbShare", "GetAccessControlEntries"),
            ("MSFT_DFSNamespace", "GetNamespaces"),
            ("MSFT_DfsNamespaceFolder", "GetNamespaceFolder"),
            ("MSFT_DfsNamespaceRootTarget", "GetNamespaceRootTarget"),
            ("MSFT_DfsNamespaceFolderTarget", "GetNamespaceFolderTarget"),
            ("MSFT_DfsNamespaceAccess", "GetNamespaceAccessRights"),
            ("DfsrReplicatedFolderInfo", "GetVersionVector"),
            ("DfsrReplicatedFolderInfo", "GetOutboundBacklogFileCount"),
            ("DfsrReplicatedFolderInfo", "GetOutboundBacklogFileIdRecords"),
        ];
        let is = |one: &str, other: &str| one.eq_ignore_ascii_case(other);
        if is(class, "StdRegProv") {
            return matches!(keys, [key] if Self::is_public(method, key));
        }
        READING.iter().any(|(c, m)| is(class, c) && is(method, m))
    }

    /// The registry has secrets too: only the names and the values that the overview of a server asks for.
    fn is_public(method: &str, key: &str) -> bool {
        const NAMES: [&str; 2] = [
            r"software\microsoft\windows\currentversion\component based servicing",
            r"software\microsoft\windows\currentversion\windowsupdate\auto update",
        ];
        const VALUES: [&str; 3] = [
            r"system\currentcontrolset\control\computername\activecomputername",
            r"system\currentcontrolset\control\computername\computername",
            r"system\currentcontrolset\control\session manager",
        ];
        let key = key.to_ascii_lowercase();
        match method.to_ascii_lowercase().as_str() {
            "enumkey" => NAMES.contains(&key.as_str()) || key.starts_with(r"system\currentcontrolset\services\"),
            "getstringvalue" | "getmultistringvalue" => VALUES.contains(&key.as_str()),
            _ => false,
        }
    }
}

impl Policy for Viewer {
    fn request(&self, user: &str, request: &RequestInfo, envelope: &str) -> Decision {
        if let Operation::Invoke(method) = &request.operation {
            let arguments = request.arguments.iter();
            let keys = arguments.filter(|(name, _)| name.eq_ignore_ascii_case("sSubKeyName"));
            let keys: Vec<_> = keys.map(|(_, key)| key.as_str()).collect();
            if Self::is_reading(request.class.as_deref().unwrap_or_default(), method, &keys) {
                return Decision::Allow;
            }
        }
        ReadOnly.request(user, request, envelope)
    }
}

#[cfg(feature = "dcom")]
impl ironwmi_proxy::dcom::WmiPolicy for Viewer {
    fn call(&mut self, call: &ironwmi_pdu::inspect::WmiCall) -> Result<(), u32> {
        use ironwmi_pdu::inspect::WmiCall;

        if let WmiCall::ExecMethod {
            path,
            method,
            arguments: Some(arguments),
        } = call
        {
            let keys = arguments
                .iter()
                .filter(|argument| argument.name.eq_ignore_ascii_case("sSubKeyName"));
            let keys: Vec<_> = keys.map(|key| key.value.as_str().unwrap_or_default()).collect();
            if Self::is_reading(ironwmi_tokio::wmio::path_class(path).unwrap_or_default(), method, &keys) {
                return Ok(());
            }
        }
        ReadOnly.call(call)
    }
}

const SERVER_MANAGER: &str = "root\\Microsoft\\Windows\\ServerManager";
const STORAGE: &str = "root\\Microsoft\\Windows\\Storage";
const SMB: &str = "root\\Microsoft\\Windows\\SMB";
const DFSN: &str = "root\\Microsoft\\Windows\\DFSN";
const DFSR: &str = "root\\MicrosoftDFS";
const FSRM: &str = "root\\Microsoft\\Windows\\FSRM";
const CIMV2: &str = "root\\cimv2";
const TASKS: &str = "MSFT_ServerManagerDeploymentTasks";

/// The methods, the key of the registry that they are about, and whether they go through.
const CALLS: [(&str, &str, &str, &str, bool); 63] = [
    (SERVER_MANAGER, TASKS, "GetServerComponentsAsync", "", true),
    (SERVER_MANAGER, TASKS, "GetEnumerationRequestState", "", true),
    (SERVER_MANAGER, TASKS, "GetAlterationRequestState", "", true),
    (SERVER_MANAGER, TASKS, "AddServerComponentAsync", "", false),
    (SERVER_MANAGER, TASKS, "RemoveServerComponentAsync", "", false),
    (STORAGE, "MSFT_Partition", "GetSupportedSize", "", true),
    (STORAGE, "MSFT_Partition", "Resize", "", false),
    (STORAGE, "MSFT_Partition", "DeleteObject", "", false),
    (STORAGE, "MSFT_Disk", "Online", "", false),
    (STORAGE, "MSFT_Disk", "Offline", "", false),
    (STORAGE, "MSFT_Disk", "SetAttributes", "", false),
    (STORAGE, "MSFT_Disk", "Initialize", "", false),
    (STORAGE, "MSFT_Disk", "Clear", "", false),
    (STORAGE, "MSFT_Disk", "CreatePartition", "", false),
    (STORAGE, "MSFT_Volume", "Format", "", false),
    (SMB, "MSFT_SmbShare", "GetAccessControlEntries", "", true),
    (SMB, "MSFT_SmbShare", "CreateShare", "", false),
    (SMB, "MSFT_SmbShare", "GrantAccess", "", false),
    (SMB, "MSFT_SmbShare", "RevokeAccess", "", false),
    (SMB, "MSFT_SmbShare", "BlockAccess", "", false),
    (SMB, "MSFT_SmbShare", "UnblockAccess", "", false),
    (SMB, "MSFT_SmbSession", "ForceClose", "", false),
    (SMB, "MSFT_SmbOpenFile", "ForceClose", "", false),
    (DFSN, "MSFT_DFSNamespace", "GetNamespaces", "", true),
    (DFSN, "MSFT_DfsNamespaceFolder", "GetNamespaceFolder", "", true),
    (DFSN, "MSFT_DfsNamespaceRootTarget", "GetNamespaceRootTarget", "", true),
    (
        DFSN,
        "MSFT_DfsNamespaceFolderTarget",
        "GetNamespaceFolderTarget",
        "",
        true,
    ),
    (DFSN, "MSFT_DfsNamespaceAccess", "GetNamespaceAccessRights", "", true),
    (DFSN, "MSFT_DFSNamespace", "NewNamespace", "", false),
    (DFSN, "MSFT_DFSNamespace", "SetNamespace", "", false),
    (DFSN, "MSFT_DFSNamespace", "RemoveNamespace", "", false),
    (DFSN, "MSFT_DfsNamespaceFolder", "NewNamespaceFolder", "", false),
    (DFSN, "MSFT_DfsNamespaceFolder", "SetNamespaceFolder", "", false),
    (DFSN, "MSFT_DfsNamespaceFolder", "MoveNamespaceFolder", "", false),
    (DFSN, "MSFT_DfsNamespaceFolder", "RemoveNamespaceFolder", "", false),
    (DFSN, "MSFT_DfsNamespaceRootTarget", "AddNamespaceRootTarget", "", false),
    (DFSN, "MSFT_DfsNamespaceRootTarget", "SetNamespaceRootTarget", "", false),
    (
        DFSN,
        "MSFT_DfsNamespaceRootTarget",
        "RemoveNamespaceRootTarget",
        "",
        false,
    ),
    (
        DFSN,
        "MSFT_DfsNamespaceFolderTarget",
        "AddNamespaceFolderTarget",
        "",
        false,
    ),
    (
        DFSN,
        "MSFT_DfsNamespaceFolderTarget",
        "SetNamespaceFolderTarget",
        "",
        false,
    ),
    (
        DFSN,
        "MSFT_DfsNamespaceFolderTarget",
        "RemoveNamespaceFolderTarget",
        "",
        false,
    ),
    (DFSN, "MSFT_DfsNamespaceAccess", "GrantNamespaceAccessRights", "", false),
    (
        DFSN,
        "MSFT_DfsNamespaceAccess",
        "RevokeNamespaceAccessRights",
        "",
        false,
    ),
    (
        DFSN,
        "MSFT_DfsNamespaceAccess",
        "RemoveNamespaceAccessRights",
        "",
        false,
    ),
    (DFSR, "DfsrReplicatedFolderInfo", "GetVersionVector", "", true),
    (
        DFSR,
        "DfsrReplicatedFolderInfo",
        "GetOutboundBacklogFileCount",
        "",
        true,
    ),
    (
        DFSR,
        "DfsrReplicatedFolderInfo",
        "GetOutboundBacklogFileIdRecords",
        "",
        true,
    ),
    (DFSR, "DfsrReplicatedFolderInfo", "CleanupConflictDirectory", "", false),
    (DFSR, "DfsrConnectionInfo", "ForceReplication", "", false),
    (DFSR, "DfsrConfig", "PollDsNow", "", false),
    (FSRM, "MSFT_FSRMQuota", "Update", "", false),
    (FSRM, "MSFT_FSRMQuota", "Reset", "", false),
    (FSRM, "MSFT_FSRMFileScreen", "Reset", "", false),
    (FSRM, "MSFT_FSRMStorageReport", "Start", "", false),
    (FSRM, "MSFT_FSRMStorageReport", "Stop", "", false),
    (FSRM, "MSFT_FSRMSettings", "SendTestEmail", "", false),
    (CIMV2, "Win32_OperatingSystem", "Reboot", "", false),
    (
        CIMV2,
        "StdRegProv",
        "EnumKey",
        r"SYSTEM\CurrentControlSet\Services\W32Time",
        true,
    ),
    (
        CIMV2,
        "StdRegProv",
        "GetMultiStringValue",
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        true,
    ),
    (
        CIMV2,
        "StdRegProv",
        "GetStringValue",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        false,
    ),
    (CIMV2, "StdRegProv", "EnumKey", "SAM", false),
    (CIMV2, "StdRegProv", "EnumKey", "", false),
    (
        CIMV2,
        "StdRegProv",
        "SetStringValue",
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        false,
    ),
];

fn arguments(key: &str) -> Vec<(&'static str, CimValue)> {
    let key = Some(key).filter(|key| !key.is_empty());
    key.map(|key| ("sSubKeyName", CimValue::String(key.to_owned())))
        .into_iter()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn viewers_look_and_change_nothing() {
    let mut repository = Repository::new();
    let mut classes = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    for (namespace, class, method, _, _) in CALLS {
        classes.entry((namespace, class)).or_default().insert(method);
    }
    for ((namespace, class), methods) in classes {
        let flag = |name| format!(r#"<QUALIFIER NAME="{name}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#);
        let methods_xml = methods.iter().map(|method| {
            format!(
                r#"<METHOD NAME="{method}" TYPE="uint32">{}<PARAMETER NAME="sSubKeyName" TYPE="string">{}</PARAMETER></METHOD>"#,
                flag("static"),
                flag("In")
            )
        });
        let xml = format!(
            r#"<CLASS NAME="{class}"><PROPERTY NAME="Name" TYPE="string">{}</PROPERTY>{}</CLASS>"#,
            flag("key"),
            methods_xml.collect::<String>()
        );
        repository.add_class(namespace, &xml).unwrap();
        for method in methods {
            let done = || vec![("ReturnValue".to_owned(), Value::Text("0".to_owned()))];
            repository.on_method(namespace, class, method, Box::new(move |_, _| Ok(done())));
        }
    }
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let upstream = WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service", "server secret"),
    );
    let proxy = WinRmProxy::start(ServerConfig::with_user("alice", "proxy secret"), upstream, Viewer)
        .await
        .unwrap();
    let address = proxy.address().to_string();
    for namespace in [SERVER_MANAGER, STORAGE, SMB, DFSN, DFSR, FSRM, CIMV2] {
        let credentials = Credentials::new("alice", "proxy secret");
        let mut client = WinRmClient::connect_ntlm(&address, credentials, namespace)
            .await
            .unwrap();
        for (_, class, method, key, is_allowed) in CALLS.into_iter().filter(|call| call.0 == namespace) {
            let result = client.invoke_row(class, method, &arguments(key)).await;
            let is_refused = matches!(&result, Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault)))
                if fault.reason == "alice may only read");
            assert!(
                is_refused != is_allowed && (is_refused || result.is_ok()),
                "{class}.{method} {key}: {result:?}"
            );
        }
        if namespace == SMB {
            assert!(client.query("SELECT * FROM MSFT_SmbShare").await.is_ok());
            assert!(client.delete_row("MSFT_SmbShare.Name=\"a\"").await.is_err());
            let name = [("Name", CimValue::String("a".to_owned()))];
            let changed = client.update_row("MSFT_SmbShare.Name=\"a\"", &name).await;
            assert!(
                matches!(&changed, Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault)))
                if fault.reason == "alice may only read"),
                "{changed:?}"
            );
        }
        if namespace == FSRM {
            let name = [("Name", CimValue::String("a".to_owned()))];
            assert!(client.query("SELECT * FROM MSFT_FSRMQuota").await.is_ok());
            assert!(client.create_row("MSFT_FSRMQuota", &name).await.is_err());
            assert!(client.delete_row("MSFT_FSRMQuota.Name=\"a\"").await.is_err());
        }
    }
}

#[cfg(feature = "dcom")]
#[test]
fn viewers_look_and_change_nothing_over_dcom() {
    use ironwmi_pdu::inspect::WmiCall;
    use ironwmi_proxy::dcom::{ACCESS_DENIED, WmiPolicy as _};

    for (_, class, method, key, is_allowed) in CALLS {
        let path = if key.is_empty() {
            format!("{class}.Name=\"a\"")
        } else {
            class.to_owned()
        };
        let arguments = arguments(key).into_iter();
        let mut call = WmiCall::ExecMethod {
            path,
            method: method.to_owned(),
            arguments: Some(
                arguments
                    .map(|(name, value)| ironwmi_pdu::inspect::MethodArgument {
                        name: name.to_owned(),
                        value,
                    })
                    .collect(),
            ),
        };
        let expected = if is_allowed { Ok(()) } else { Err(ACCESS_DENIED) };
        assert_eq!(Viewer.call(&call), expected, "{class}.{method} {key}");
        // Those that cannot be read.
        if let WmiCall::ExecMethod { arguments, .. } = &mut call {
            *arguments = None;
        }
        assert_eq!(Viewer.call(&call), Err(ACCESS_DENIED), "{class}.{method}");
    }
    assert_eq!(
        Viewer.call(&WmiCall::DeleteInstance {
            path: "MSFT_SmbShare.Name=\"a\"".to_owned()
        }),
        Err(ACCESS_DENIED)
    );
    assert_eq!(
        Viewer.call(&WmiCall::GetObject {
            path: "MSFT_Disk".to_owned()
        }),
        Ok(())
    );
}
