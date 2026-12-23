//! An LSA that moves on at each page and never comes to an end: the client asked for ever, and kept every page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_lsa::{AccountEnumBuffer, AccountInformation, LSARPC, LsaClient, status};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, RpcSid};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

/// So that a few pages get to the limit.
const PAGE: u32 = 1 << 17;

struct Endless;

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        LSARPC
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let _policy: ContextHandle = d.read_value().unwrap();
        let context: u32 = d.read_value().unwrap();
        let account = AccountInformation {
            sid: Some(RpcSid::new(1, vec![0])),
        };
        e.write_value(&(context + 1)).unwrap();
        e.write_value(&AccountEnumBuffer {
            entries_read: PAGE,
            information: Some(vec![account; PAGE as usize]),
        })
        .unwrap();
        e.write_value(&status::SUCCESS).unwrap();
        Ok(e.into_inner())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enumeration_without_an_end() {
    let services = Services::new(vec![Arc::new(Endless) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![LSARPC])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    let client = LsaClient::new(rpc);
    let policy = ContextHandle::default();
    let result = tokio::time::timeout(Duration::from_secs(60), client.accounts(&policy)).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}
