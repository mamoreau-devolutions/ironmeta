//! The Tokio DCOM client against the DCOM test server of ironmsrpc-server, with NTLM at packet privacy:
//! activation, ORPC calls, `QueryInterface`, the background pinger, `ResolveOxid2` and release.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{DualStringArray, IID_IUNKNOWN, ObjRef, ObjRefKind, OrpcResponse, hresult, orpc_request};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::status;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer, REGDB_E_CLASSNOTREG};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::Error;
use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironmsrpc_tokio::dcom::{DcomClient, orpc_this};

const CLSID_ADDER: Uuid = Uuid::new(0xADD0_0001, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IADDER: Uuid = Uuid::new(0xADD0_0002, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const OPNUM_ADD: u16 = 3;

struct Adder;

impl ComObject for Adder {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if (iid, opnum) != (IID_IADDER, OPNUM_ADD) {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let a: u32 = params.read_value().map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let b: u32 = params.read_value().map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        results.write_value(&(a + b)).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        results.write_value(&0u32).map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

fn add(stub: &[u8]) -> u32 {
    let mut response = OrpcResponse::decode(stub).unwrap();
    let sum = response.decoder.read_value().unwrap();
    let hresult: u32 = response.decoder.read_value().unwrap();
    assert_eq!(hresult, 0);
    sum
}

fn add_stub(a: u32, b: u32) -> Vec<u8> {
    orpc_request(&orpc_this(), |e| {
        e.write_value(&a)?;
        e.write_value(&b)
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn dcom_against_the_test_server() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let (address, _task) = Server::new(Services::new(server.services()), config)
        .spawn_local()
        .await
        .unwrap();
    server.set_endpoint("testserver", address.port());

    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let dcom = DcomClient::new("127.0.0.1", credentials)
        .with_spn("host/testserver")
        .with_resolver_port(address.port())
        .with_ping_period(Duration::from_millis(50));

    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&adder.call(OPNUM_ADD, &add_stub(40, 2)).await.unwrap()), 42);
    let unknown = adder.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
    assert_eq!(unknown.oid(), adder.oid());

    // The pinger runs on its own: a ComplexPing with the OID, then SimplePings.
    tokio::time::timeout(Duration::from_secs(10), async {
        while server.stats().simple_pings < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the background pings");
    assert!(dcom.pings() >= 3);
    assert_eq!(server.stats().complex_pings, 1);
    assert_eq!(server.pinged_oids().into_iter().collect::<Vec<_>>(), [adder.oid()]);

    // ResolveOxid2, then the same object over a second exporter connection.
    let objref = ObjRef {
        iid: IID_IADDER,
        kind: ObjRefKind::Standard {
            std: *adder.std_objref(),
            resolver_address: DualStringArray::default(),
        },
    };
    let again = dcom.unmarshal(&objref).await.expect("unmarshal");
    assert_eq!(add(&again.call(OPNUM_ADD, &add_stub(1, 2)).await.unwrap()), 3);
    drop(again);

    match dcom.activate(Uuid::new(0xBAD, 0, 0, [0; 8]), IID_IUNKNOWN).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, REGDB_E_CLASSNOTREG),
        other => panic!("activation of an unknown class: {other:?}"),
    }
    match adder.query_interface(Uuid::new(0xBAD, 0, 0, [0; 8])).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, hresult::E_NOINTERFACE),
        other => panic!("QueryInterface of a missing interface: {other:?}"),
    }

    unknown.release().await.unwrap();
    adder.release().await.unwrap();
    assert_eq!(server.live_objects(), 0);
    // The next ComplexPing takes the OID out of the set.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.pinged_oids().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the OID leaves the ping set");
}
