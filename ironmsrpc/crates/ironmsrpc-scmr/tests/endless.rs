//! Service control managers that never come to an end: one that moves on at each page, where the client asked for ever
//! and kept every page, and one that stops answering.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_scmr::{OPNUM_OPEN_SERVICE_W, SVCCTL, ScmClient, error, service_state, service_type};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// Opens services, and is silent from the first other call.
#[derive(Default)]
struct Silent(AtomicBool);

impl Service for Silent {
    fn interface(&self) -> SyntaxId {
        SVCCTL
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, _stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.0.fetch_or(opnum != OPNUM_OPEN_SERVICE_W, Ordering::SeqCst);
        let mut e = NdrEncoder::new(call.syntax);
        e.write_value(&ContextHandle::default()).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
        Ok(e.into_inner())
    }
}

/// The time of a restart is a limit for closing the services too, which takes calls as well.
#[tokio::test(start_paused = true)]
async fn a_restart_with_a_server_that_goes_silent() {
    let silent = Arc::new(Silent::default());
    let services = Services::new(vec![Arc::clone(&silent) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let (mut answers, mut requests) = tokio::io::split(server.connect_in_memory().into_inner());
    let (client, near) = tokio::io::duplex(0x1_0000);
    let (mut from_client, mut to_client) = tokio::io::split(near);
    tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut requests).await });
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok(size @ 1..) = answers.read(&mut buffer).await {
            if !silent.0.load(Ordering::SeqCst) {
                to_client.write_all(&buffer[..size]).await.unwrap();
            }
        }
    });
    let binder = Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let rpc = RpcClient::bind(StreamTransport::new(client), binder).await.unwrap();
    let client = ScmClient::new(rpc);
    let manager = ContextHandle::default();
    let restart = client.restart_service(&manager, "Spooler", Duration::from_secs(5));
    let result = tokio::time::timeout(Duration::from_secs(60), restart).await;
    assert!(matches!(result.expect("the client gives up"), Err(Error::Protocol(_))));
}
