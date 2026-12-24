//! Jobs and Hyper-V over the runtime-agnostic client, against ironwmi-server's DCOM side, in memory.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_proxy::Relay;
use ironwmi_async::connector::Login;
use ironwmi_async::ironmsrpc_async::connector::{
    AuthPackage, BindConfig, Binder, Credentials, KdcClient, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::ironmsrpc_async::pdu::AuthLevel;
use ironwmi_async::pdu::inspect::{MethodArgument, WmiCall};
use ironwmi_async::wmio::{CimValue, ObjectPath, PathParts, path_class};
use ironwmi_async::{
    Checkpoint, Clock, Connect, DcomClient, Error, FileGroupSettings, MachineAction, MachineError, RowError, WmiClient,
};
use ironwmi_proxy::dcom::{ACCESS_DENIED, WmiFilter, WmiPolicy};
use ironwmi_server::compat::TokioIo;
use ironwmi_server::{ServerConfig, WmiDcomServer};

#[path = "../../ironwmi-tokio/tests/common/hyperv.rs"]
#[expect(dead_code, reason = "the tests of ironwmi-tokio use the rest")]
mod common;

use common::*;

struct LocalConnect(WmiDcomServer);

impl Connect for LocalConnect {
    type Stream = TokioIo<tokio::io::DuplexStream>;

    fn connect(&self, _port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move { Ok(TokioIo(self.0.connect_in_memory())) })
    }
}

async fn server(calls: &Calls) -> WmiDcomServer {
    let config = ServerConfig::with_user("alice", "s3cret!");
    WmiDcomServer::start(config, repository(calls)).await.expect("server")
}

async fn connect<C: Connect>(connect: C, level: AuthLevel, namespace: &str) -> Result<WmiClient<C>, Error> {
    let mut credentials = Credentials::new("TEST\\alice", "s3cret!");
    credentials.package = AuthPackage::Ntlm;
    let make_binder = Box::new(move |interfaces| {
        let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
        let provider = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient))?;
        Binder::with_security(config, Box::new(provider))
    });
    WmiClient::connect_with(DcomClient::new(connect, make_binder, None), Login::new(namespace)).await
}

struct TokioClock;

impl Clock for TokioClock {
    fn now() -> Duration {
        std::time::UNIX_EPOCH.elapsed().unwrap_or_default()
    }

    fn sleep(time: Duration) -> impl Future<Output = ()> {
        tokio::time::sleep(time)
    }
}

#[tokio::test]
async fn machines_and_checkpoints() {
    let calls = Calls::default();
    let server = server(&calls).await;
    let objects = server.repository();
    let client = connect(LocalConnect(server), AuthLevel::PKT_PRIVACY, NAMESPACE).await;
    let client = client.expect("connect");
    let mut hyperv = client.hyperv::<TokioClock>();

    let machine = hyperv.machines().await.expect("machines").remove(0);
    assert_eq!(
        (machine.id.as_str(), machine.name.as_str(), machine.state),
        (ID, "web <1>", 3)
    );
    let error = hyperv.shut_down(&machine, false, "").await.expect_err("it is off");
    assert!(
        matches!(
            error,
            Error::Row(RowError::Machine(MachineError::NotRunning { state: 3 }))
        ),
        "{error}"
    );
    let summaries = hyperv.summaries().await.expect("summaries");
    assert_eq!(summaries.first().map(|summary| summary.id.as_str()), Some(ID));

    let mut states = vec![job("4", "40"), job("7", "100")].into_iter();
    let mut seen = Vec::new();
    hyperv
        .request(&machine, MachineAction::Start, |status| {
            seen.push((status.state, status.percent_complete));
            if let Some(next) = states.next() {
                objects.lock().expect("lock").replace(NAMESPACE, next);
            }
        })
        .await
        .expect("start");
    assert_eq!(seen, [(3, 0), (4, 40), (7, 100)]);
    assert_eq!(calls.lock().expect("lock").as_slice(), ["RequestStateChange(2)"]);

    let checkpoints = hyperv.checkpoints(&machine).await.expect("checkpoints");
    let tree = Checkpoint::tree(&checkpoints);
    assert_eq!(tree.len(), checkpoints.len());
    let (_, first) = tree.first().expect("a checkpoint");
    // The text of its settings, with another name.
    hyperv.rename_checkpoint(first, "b & c", |_| {}).await.expect("rename");
    let last = calls.lock().expect("lock").last().cloned().unwrap_or_default();
    assert!(last.contains("b &amp; c") || last.contains("b & c"), "{last}");

    objects.lock().expect("lock").replace(NAMESPACE, job("10", "40"));
    let error = client
        .jobs::<TokioClock>()
        .run(
            &machine.path,
            "RequestStateChange",
            &[("RequestedState", CimValue::Uint16(3))],
            |_| {},
        )
        .await
        .expect_err("a job that fails");
    assert!(matches!(error, Error::Row(RowError::Job(_))), "{error}");
    client.close().await.expect("close");
}

/// An object that is no argument, but one of the namespace.
#[tokio::test]
async fn a_file_group() {
    const FSRM: &str = "root\\Microsoft\\Windows\\FSRM";
    let mut repository = ironwmi_server::Repository::new();
    let class = r#"<CLASS NAME="MSFT_FSRMFileGroup">
        <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY.ARRAY NAME="IncludePattern" TYPE="string"></PROPERTY.ARRAY></CLASS>"#;
    repository.add_class(FSRM, class).expect("class");
    repository.set_keys(FSRM, "MSFT_FSRMFileGroup", &["Name"]);
    let config = ServerConfig::with_user("alice", "s3cret!");
    let server = WmiDcomServer::start(config, repository).await.expect("server");
    let client = connect(LocalConnect(server), AuthLevel::PKT_PRIVACY, FSRM).await;
    let client = client.expect("connect");
    let mut resources = client.file_resources::<TokioClock>();
    let settings = FileGroupSettings {
        included: Some(vec!["*.jpg".to_owned()]),
        ..FileGroupSettings::default()
    };
    let group = resources.create_file_group("Images", &settings).await.expect("create");
    assert_eq!((group.name.as_str(), group.included.len()), ("Images", 1));
    resources.delete_file_group(&group).await.expect("delete");
    assert!(resources.file_groups().await.expect("groups").is_empty());
    client.close().await.expect("close");
}

/// A sample policy for Hyper-V over DCOM, to start from, as that of ironwmi-proxy over WinRM: users see the virtual machines,
/// and those who may, also start and stop them. Nothing else goes through, on Hyper-V or on the rest of the server.
#[derive(Clone, Copy)]
struct HyperVPolicy {
    /// Whether the user of the connection may also start and stop machines.
    is_operator: bool,
}

impl HyperVPolicy {
    /// Whether a path stays in the namespace of Hyper-V: a call may name an object of another one.
    fn is_here(path: &str) -> bool {
        let parts = PathParts::parse(path);
        parts.is_some_and(|parts| parts.namespace.is_none_or(|n| n.eq_ignore_ascii_case(NAMESPACE)))
    }

    /// The namespace of a login: `//./root/virtualization/v2`, with a server or without.
    fn is_login(namespace: &str) -> bool {
        let namespace = namespace.replace('/', "\\");
        let namespace = match namespace.strip_prefix("\\\\") {
            Some(rest) => rest.split_once('\\').map_or("", |(_, namespace)| namespace),
            None => &namespace,
        };
        namespace.eq_ignore_ascii_case(NAMESPACE)
    }

    /// The object of a query for its associations is a path too.
    fn is_query(query: &str) -> bool {
        let object = query.split_once('{').and_then(|(_, rest)| rest.rsplit_once('}'));
        ObjectPath::classes_of_query(query).is_some() && object.is_none_or(|(path, _)| Self::is_here(path))
    }

    /// Whether a method only reads, although WMI has it as a call.
    fn is_reading(class: &str, method: &str) -> bool {
        class.eq_ignore_ascii_case("Msvm_VirtualSystemManagementService")
            && ["GetSummaryInformation", "GetVirtualSystemThumbnailImage"]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(method))
    }

    /// Whether a method starts a machine or stops it, by its system or by its power.
    fn is_power(class: &str, method: &str, arguments: Option<&[MethodArgument]>) -> bool {
        if class.eq_ignore_ascii_case("Msvm_ShutdownComponent") {
            return method.eq_ignore_ascii_case("InitiateShutdown");
        }
        // Start and turn off; without the others, such as save, pause and reset. Hyper-V does not need the other argument, a
        // time limit.
        class.eq_ignore_ascii_case("Msvm_ComputerSystem")
            && method.eq_ignore_ascii_case("RequestStateChange")
            && matches!(arguments, Some([MethodArgument { name, value: CimValue::Uint16(2 | 3) }]) if name == "RequestedState")
    }
}

impl WmiPolicy for HyperVPolicy {
    fn call(&mut self, call: &WmiCall) -> Result<(), u32> {
        let is_allowed = match call {
            WmiCall::Login { namespace } => Self::is_login(namespace),
            WmiCall::GetObject { path } => path.is_empty() || Self::is_here(path),
            WmiCall::CreateInstanceEnum { class } => Self::is_here(class),
            WmiCall::ExecQuery {
                query,
                notification: false,
                ..
            } => Self::is_query(query),
            WmiCall::ExecMethod {
                path,
                method,
                arguments,
            } => {
                let class = path_class(path).unwrap_or_default();
                Self::is_here(path)
                    && (Self::is_reading(class, method)
                        || self.is_operator && Self::is_power(class, method, arguments.as_deref()))
            }
            // They continue a call already judged.
            WmiCall::Other { .. } => true,
            _ => false,
        };
        if is_allowed { Ok(()) } else { Err(ACCESS_DENIED) }
    }
}

/// Each connection through a relay that sees the calls: they are signed, not sealed.
#[derive(Clone)]
struct FilteredConnect(Arc<WmiDcomServer>, HyperVPolicy);

impl Connect for FilteredConnect {
    type Stream = TokioIo<tokio::io::DuplexStream>;

    fn connect(&self, _port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move {
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let relay = Relay::new(WmiFilter::new(self.1));
            tokio::spawn(ironmsrpc_proxy::relay_streams(
                gateway,
                self.0.connect_in_memory(),
                relay,
            ));
            Ok(TokioIo(client))
        })
    }
}

#[tokio::test]
async fn users_see_machines_and_operators_start_them() {
    for is_operator in [false, true] {
        let calls = Calls::default();
        let server = server(&calls).await;
        let done = job("7", "100");
        server.repository().lock().expect("lock").replace(NAMESPACE, done);
        let proxy = FilteredConnect(Arc::new(server), HyperVPolicy { is_operator });
        // A refusal ends the connection.
        let connect = async |namespace| connect(proxy.clone(), AuthLevel::PKT_INTEGRITY, namespace).await;

        let client = connect(NAMESPACE).await.expect("connect");
        let mut hyperv = client.hyperv::<TokioClock>();
        let machine = hyperv.machines().await.expect("machines").remove(0);
        assert!(!hyperv.summaries().await.expect("summaries").is_empty());
        for (action, is_power) in [
            (MachineAction::Start, true),
            (MachineAction::TurnOff, true),
            (MachineAction::Reset, false),
            (MachineAction::Save, false),
        ] {
            let client = connect(NAMESPACE).await.expect("connect");
            let result = client.hyperv::<TokioClock>().request(&machine, action, |_| {}).await;
            if is_operator && is_power {
                result.expect("an operator");
            } else {
                assert!(matches!(result, Err(Error::Rpc(_))), "{action:?} {result:?}");
            }
        }
        let states = calls.lock().expect("lock").clone();
        let expected: &[&str] = if is_operator {
            &["RequestStateChange(2)", "RequestStateChange(3)"]
        } else {
            &[]
        };
        assert_eq!(states, expected);

        assert!(matches!(connect("root\\cimv2").await, Err(Error::Rpc(_))));
        let elsewhere = "\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\"";
        let client = connect(NAMESPACE).await.expect("connect");
        assert!(matches!(client.get_instance(elsewhere).await, Err(Error::Rpc(_))));
        let client = connect(NAMESPACE).await.expect("connect");
        let query = format!("ASSOCIATORS OF {{{elsewhere}}}");
        assert!(matches!(client.query(&query).await, Err(Error::Rpc(_))));
    }
}
