//! The client against the three interfaces implemented on the test server of ironmsrpc-server. No test asks a real
//! server to shut down.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_rsp::{
    INIT_SHUTDOWN, REGISTRY_SHUTDOWN, RegUnicodeString, ShutdownClient, ShutdownOptions, WINDOWS_SHUTDOWN,
    WINDOWS_SHUTDOWN_OBJECT, error, reason,
};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

/// `RPC_X_BAD_STUB_DATA`.
const BAD_STUB_DATA: u32 = 1783;

/// The message, the delay, whether applications are forced to close, whether it restarts, the reason and the hint.
type Shutdown = (Option<String>, u32, bool, bool, u32, Option<String>);

struct Computer {
    interface: SyntaxId,
    pending: Mutex<Option<Shutdown>>,
}

impl Service for Computer {
    fn interface(&self) -> SyntaxId {
        self.interface
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let malformed = |_| BAD_STUB_DATA;
        let mut d = NdrDecoder::new(call.syntax, stub);
        let text = |s: Option<RegUnicodeString>| s.map(|s| s.to_string_lossy());
        let is_windows = self.interface == WINDOWS_SHUTDOWN;
        assert_eq!(call.object, is_windows.then_some(WINDOWS_SHUTDOWN_OBJECT));
        let mut pending = self.pending.lock().unwrap();
        let result = match (is_windows, opnum) {
            (true, 0) => {
                let message = text(d.read_value().map_err(malformed)?);
                let delay = d.read_value().map_err(malformed)?;
                let flags: u32 = d.read_value().map_err(malformed)?;
                let reason = d.read_value().map_err(malformed)?;
                let hint = text(d.read_value().map_err(malformed)?);
                assert_ne!(flags & 4 == 0, flags & 8 == 0, "restart or power off");
                *pending = Some((message, delay, flags & 1 != 0, flags & 4 != 0, reason, hint));
                error_or_success(true)
            }
            (false, 2 | 30) => {
                let _server: Option<u16> = d.read_value().map_err(malformed)?;
                *pending = Some((
                    text(d.read_value().map_err(malformed)?),
                    d.read_value().map_err(malformed)?,
                    d.read_value().map_err(malformed)?,
                    d.read_value().map_err(malformed)?,
                    d.read_value().map_err(malformed)?,
                    None,
                ));
                error_or_success(true)
            }
            (true | false, 1) | (false, 25) => error_or_success(pending.take().is_some()),
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        let mut e = NdrEncoder::new(call.syntax);
        e.write_value(&result).unwrap();
        Ok(e.into_inner())
    }
}

fn error_or_success(succeeded: bool) -> u32 {
    if succeeded { 0 } else { error::NO_SHUTDOWN_IN_PROGRESS }
}

#[tokio::test]
async fn shut_down_and_abort() {
    for interface in [WINDOWS_SHUTDOWN, INIT_SHUTDOWN, REGISTRY_SHUTDOWN] {
        for ndr64 in [false, true] {
            let computer = Arc::new(Computer {
                interface,
                pending: Mutex::new(None),
            });
            let services = Services::new(vec![Arc::clone(&computer) as Arc<dyn Service>]);
            let (address, _task) = Server::new(services, ConnectionConfig::new(Vec::new()))
                .spawn_local()
                .await
                .unwrap();
            let binder = Binder::new(BindConfig::new(vec![interface]).with_ndr64(ndr64)).unwrap();
            let rpc = RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
                .await
                .unwrap();
            let client = ShutdownClient::new(rpc).with_client_hint("app.exe");
            let options = ShutdownOptions {
                message: Some("H\u{e9}"),
                delay: 30,
                force_apps_closed: true,
                restart: true,
                reason: reason::PLANNED,
            };
            client.initiate(&options).await.unwrap();
            let hint = (interface == WINDOWS_SHUTDOWN).then(|| "app.exe".to_owned());
            assert_eq!(
                *computer.pending.lock().unwrap(),
                Some((
                    Some("H\u{e9}".to_owned()),
                    30,
                    true,
                    true,
                    reason::PLANNED,
                    hint.clone()
                ))
            );
            client.abort().await.unwrap();
            match client.abort().await {
                Err(Error::Status { status, .. }) => assert_eq!(status, error::NO_SHUTDOWN_IN_PROGRESS),
                other => panic!("{other:?}"),
            }
            client.initiate(&ShutdownOptions::default()).await.unwrap();
            assert_eq!(
                *computer.pending.lock().unwrap(),
                Some((None, 0, false, false, 0, hint))
            );
        }
    }
}
