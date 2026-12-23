//! A workstation that moves on at each page and never comes to an end: the client asked for ever, and kept every page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};
use ironmsrpc_wkst::{
    WKSSVC, WkstClient, WkstaUserEnumStruct, WkstaUserEnumUnion, WkstaUserInfo1, WkstaUserInfo1Container, error,
};

/// So that a few pages get to the limit.
const PAGE: u32 = 1 << 17;

struct Endless;

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        WKSSVC
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let _server: Option<WideString> = d.read_value().unwrap();
        let _request: WkstaUserEnumStruct = d.read_value().unwrap();
        let _max_length: u32 = d.read_value().unwrap();
        let resume: Option<u32> = d.read_value().unwrap();
        e.write_value(&WkstaUserEnumStruct {
            level: 1,
            user_info: WkstaUserEnumUnion::Level1(Some(WkstaUserInfo1Container {
                entries_read: PAGE,
                buffer: Some(vec![WkstaUserInfo1::default(); PAGE as usize]),
            })),
        })
        .unwrap();
        e.write_value(&PAGE).unwrap();
        e.write_value(&Some(resume.unwrap_or(0) + 1)).unwrap();
        e.write_value(&error::MORE_DATA).unwrap();
        Ok(e.into_inner())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enumeration_without_an_end() {
    let services = Services::new(vec![Arc::new(Endless) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![WKSSVC])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    let client = WkstClient::new(rpc);
    let result = tokio::time::timeout(Duration::from_secs(60), client.logged_on_users()).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}
