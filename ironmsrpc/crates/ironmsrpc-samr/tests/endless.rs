//! A SAM server that moves on at each page and never comes to an end: the client asked for ever, and kept every page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_samr::{EnumerationBuffer, RidEnumeration, SAMR, SamClient, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

/// So that a few pages get to the limit.
const PAGE: u32 = 1 << 17;

struct Endless;

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let _server: ContextHandle = d.read_value().unwrap();
        let context: u32 = d.read_value().unwrap();
        e.write_value(&(context + 1)).unwrap();
        e.write_value(&Some(EnumerationBuffer {
            entries_read: PAGE,
            buffer: Some(vec![RidEnumeration::default(); PAGE as usize]),
        }))
        .unwrap();
        e.write_value(&PAGE).unwrap();
        e.write_value(&status::MORE_ENTRIES).unwrap();
        Ok(e.into_inner())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enumeration_without_an_end() {
    let services = Services::new(vec![Arc::new(Endless) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![SAMR])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    let client = SamClient::new(rpc);
    let server = ContextHandle::default();
    let result = tokio::time::timeout(Duration::from_secs(60), client.enumerate_domains(&server)).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}
