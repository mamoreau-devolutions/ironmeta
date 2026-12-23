//! A service control manager that moves on at each page and never comes to an end: the client asked for ever, and kept every page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_scmr::{SVCCTL, ScmClient, error, service_state, service_type};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

struct Endless;

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        SVCCTL
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        /// The size of an entry.
        const ENTRY: u32 = 36;
        let _manager: ContextHandle = d.read_value().unwrap();
        let _service_type: u32 = d.read_value().unwrap();
        let _service_state: u32 = d.read_value().unwrap();
        let size: u32 = d.read_value().unwrap();
        let resume: Option<u32> = d.read_value().unwrap();
        // The entries share an empty name, after them.
        let count = size / ENTRY - 1;
        let mut entry = [0; ENTRY as usize];
        entry[..4].copy_from_slice(&(count * ENTRY).to_le_bytes());
        entry[4..8].copy_from_slice(&(count * ENTRY).to_le_bytes());
        let mut buffer = entry.repeat(count as usize);
        buffer.resize(size as usize, 0);
        e.write_value(&buffer).unwrap();
        e.write_value(&size).unwrap();
        e.write_value(&count).unwrap();
        e.write_value(&Some(resume.unwrap_or(0) + 1)).unwrap();
        e.write_value(&error::MORE_DATA).unwrap();
        Ok(e.into_inner())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enumeration_without_an_end() {
    let services = Services::new(vec![Arc::new(Endless) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    let client = ScmClient::new(rpc);
    let manager = ContextHandle::default();
    let services = client.enum_services(&manager, service_type::WIN32, service_state::ALL);
    let result = tokio::time::timeout(Duration::from_secs(60), services).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}
