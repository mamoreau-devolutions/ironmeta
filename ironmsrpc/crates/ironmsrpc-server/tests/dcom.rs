//! The DCOM server, called without a transport.

#![allow(clippy::unwrap_used, clippy::expect_used, unused_crate_dependencies)]

use std::sync::{Arc, Weak, mpsc};
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::activation::{ActivationRequest, OPNUM_REMOTE_CREATE_INSTANCE};
use ironmsrpc_dcom::{IREMOTE_SCM_ACTIVATOR, OrpcThis};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax};
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer};
use ironmsrpc_server::{CallInfo, Services};

const CLSID: Uuid = Uuid::new(0x1061_0001, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID: Uuid = Uuid::new(0x1061_0002, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);

struct Nothing;

impl ComObject for Nothing {
    fn call(&self, _: &CallInfo<'_>, _: Uuid, _: u16, _: &mut NdrDecoder<'_>, _: &mut NdrEncoder) -> Result<(), u32> {
        Ok(())
    }
}

/// A class that used its server to make an object hung the server.
#[test]
fn a_class_may_use_its_server() {
    let server = DcomServer::new_cyclic(vec![IID], |server| {
        let server = Weak::clone(server);
        vec![ComClass::new(CLSID, vec![IID], move || {
            let server = server.upgrade().unwrap();
            server.export(Arc::new(Nothing), vec![IID], IID).unwrap();
            Arc::new(Nothing)
        })]
    });
    let services = Services::new(server.services());
    let stub = ActivationRequest::new(CLSID, vec![IID])
        .to_stub(&OrpcThis::new(Uuid::new(7, 0, 0, [0; 8])), OPNUM_REMOTE_CREATE_INSTANCE)
        .unwrap();
    let (answered, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let call = CallInfo {
            call_id: 2,
            syntax: NdrSyntax::Ndr20,
            object: None,
            client: None,
            auth_level: AuthLevel::NONE,
            verified: false,
        };
        let service = services.find(&IREMOTE_SCM_ACTIVATOR).unwrap();
        let _ = answered.send(service.call(&call, OPNUM_REMOTE_CREATE_INSTANCE, &stub));
    });
    answer
        .recv_timeout(Duration::from_secs(10))
        .expect("the activation ends")
        .unwrap();
    assert_eq!(server.live_objects(), 2);
}
