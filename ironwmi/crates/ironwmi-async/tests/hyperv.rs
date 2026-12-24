//! Jobs and Hyper-V over the runtime-agnostic client, against ironwmi-server's DCOM side, in memory.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ironwmi_async::connector::Login;
use ironwmi_async::ironmsrpc_async::connector::{
    AuthPackage, BindConfig, Binder, Credentials, KdcClient, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::wmio::CimValue;
use ironwmi_async::{Checkpoint, Clock, Connect, DcomClient, Error, MachineAction, MachineError, RowError, WmiClient};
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
    let config = ServerConfig::with_user("alice", "s3cret!");
    let server = WmiDcomServer::start(config, repository(&calls)).await.expect("server");
    let objects = server.repository();
    let mut credentials = Credentials::new("TEST\\alice", "s3cret!");
    credentials.package = AuthPackage::Ntlm;
    let make_binder = Box::new(move |interfaces| {
        let config = BindConfig::new(interfaces).with_ndr64(false);
        let provider = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient))?;
        Binder::with_security(config, Box::new(provider))
    });
    let dcom = DcomClient::new(LocalConnect(server), make_binder, None);
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("connect");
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
