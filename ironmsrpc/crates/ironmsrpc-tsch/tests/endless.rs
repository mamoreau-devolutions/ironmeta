//! A task scheduler that moves on at each page and never comes to an end: the client asked for ever, and kept every page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient, Transport};
use ironmsrpc_tsch::{OPNUM_ENUM_FOLDERS, SystemTime, TASK_SCHEDULER, TaskSchedulerClient, hresult};

/// So that a few pages get to the limit.
const PAGE: u32 = 1 << 17;

struct Endless {
    /// The folder that each folder has, if it is not an enumeration without an end.
    folder: Option<&'static str>,
}

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        TASK_SCHEDULER
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let _path: WideString = d.read_value().unwrap();
        let _flags: u32 = d.read_value().unwrap();
        let start: u32 = d.read_value().unwrap();
        let (next, names, status) = match self.folder {
            None => (
                start + 1,
                vec![Some(WideString::from("")); PAGE as usize],
                hresult::S_FALSE,
            ),
            Some(folder) if opnum == OPNUM_ENUM_FOLDERS => (1, vec![Some(WideString::from(folder))], hresult::S_OK),
            Some(_) => (0, Vec::new(), hresult::S_OK),
        };
        e.write_value(&next).unwrap();
        e.write_value(&u32::try_from(names.len()).unwrap()).unwrap();
        e.write_value(&Some(names)).unwrap();
        e.write_value(&status).unwrap();
        Ok(e.into_inner())
    }
}

async fn client(folder: Option<&'static str>) -> TaskSchedulerClient<impl Transport> {
    let services = Services::new(vec![Arc::new(Endless { folder }) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![TASK_SCHEDULER])).unwrap();
    TaskSchedulerClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enumeration_without_an_end() {
    let client = client(None).await;
    let result = tokio::time::timeout(Duration::from_secs(60), client.tasks("\\", 0)).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}

/// A folder in each folder, or one that leads elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_without_an_end() {
    for folder in ["A", "", "..\\A"] {
        let client = client(Some(folder)).await;
        let walk = client.all_tasks("\\", 0, SystemTime::default());
        let result = tokio::time::timeout(Duration::from_secs(20), walk).await;
        assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
    }
}
