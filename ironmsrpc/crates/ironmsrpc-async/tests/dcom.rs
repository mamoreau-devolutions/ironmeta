//! The runtime-agnostic DCOM client against the DCOM test server of ironmsrpc-server, with NTLM: activation,
//! ORPC calls, `QueryInterface`, pings, unmarshaling through `ResolveOxid2` and release; and through the
//! proxy's `Policy`, as a gateway filtering DCOM would.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Compat, memory};
use ironmsrpc_async::Error;
use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, LocalBoxFuture, SspiProvider};
use ironmsrpc_async::dcom::{Connect, DcomClient, orpc_this};
use ironmsrpc_async::dcom_pdu::{
    DualStringArray, IID_IUNKNOWN, ObjRef, ObjRefKind, OrpcResponse, StdObjRef, orpc_request,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer, REGDB_E_CLASSNOTREG};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Services, SspiAuthenticator, User};

const CLSID_ADDER: Uuid = Uuid::new(0xADD0_0001, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IADDER: Uuid = Uuid::new(0xADD0_0002, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_INAME: Uuid = Uuid::new(0xADD0_0003, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
/// `IAdder::Add(a, b, [out] sum)`, after the three `IUnknown` methods.
const OPNUM_ADD: u16 = 3;
/// `IName::Caller([out] length)`: the length of the authenticated client's name.
const OPNUM_CALLER: u16 = 3;

/// An object with two interfaces, which keeps a running total.
#[derive(Default)]
struct Adder {
    total: AtomicUsize,
}

impl ComObject for Adder {
    fn call(
        &self,
        call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        let bad = |_| status::RPC_X_BAD_STUB_DATA;
        match (iid, opnum) {
            (IID_IADDER, OPNUM_ADD) => {
                let a: u32 = params.read_value().map_err(bad)?;
                let b: u32 = params.read_value().map_err(bad)?;
                self.total.fetch_add(1, Ordering::SeqCst);
                results.write_value(&(a + b)).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
            }
            (IID_INAME, OPNUM_CALLER) => {
                let length = u32::try_from(call.client.unwrap_or_default().len()).unwrap();
                results.write_value(&length).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        results.write_value(&0u32).map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

fn start_server() -> (SocketAddr, Arc<DcomServer>) {
    let dcom = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER, IID_INAME], || {
        Arc::new(Adder::default())
    })]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let address = memory::start(Server::new(Services::new(dcom.services()), config));
    // The bindings name the exporter "testserver[port]"; the connector maps every port to the test server.
    dcom.set_endpoint("testserver", address.port());
    (address, dcom)
}

/// The ports connected to, in order.
type Ports = Arc<std::sync::Mutex<Vec<u16>>>;

/// Every port is the test server, directly or through a policy relay.
struct TestConnect {
    address: SocketAddr,
    policy: Option<ironmsrpc_proxy::Policy>,
    ports: Ports,
    denied: Arc<AtomicUsize>,
    /// Ends the connections open when told.
    end: Arc<tokio::sync::Notify>,
}

impl Connect for TestConnect {
    type Stream = Compat<tokio::io::DuplexStream>;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, std::io::Result<Self::Stream>> {
        Box::pin(async move {
            self.ports.lock().unwrap().push(port);
            let server = memory::connect(self.address)?;
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            match self.policy.clone() {
                Some(policy) => {
                    let denied = Arc::clone(&self.denied);
                    tokio::spawn(async move {
                        let relay = ironmsrpc_proxy::Relay::new(policy);
                        if let Ok(relay) = ironmsrpc_proxy::relay_streams(gateway, server, relay).await {
                            denied.fetch_add(relay.filter().denied(), Ordering::SeqCst);
                        }
                    });
                }
                None => {
                    let end = Arc::clone(&self.end);
                    tokio::spawn(async move {
                        let (mut a, mut b) = (gateway, server);
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                            () = end.notified() => {}
                        }
                    });
                }
            }
            Ok(Compat(client))
        })
    }
}

fn client(
    address: SocketAddr,
    level: AuthLevel,
    policy: Option<ironmsrpc_proxy::Policy>,
) -> (DcomClient<TestConnect>, Ports, Arc<AtomicUsize>) {
    let (dcom, ports, denied, _) = client_with_end(address, level, policy);
    (dcom, ports, denied)
}

fn client_with_end(
    address: SocketAddr,
    level: AuthLevel,
    policy: Option<ironmsrpc_proxy::Policy>,
) -> (
    DcomClient<TestConnect>,
    Ports,
    Arc<AtomicUsize>,
    Arc<tokio::sync::Notify>,
) {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let make_binder = Box::new(move |interfaces| {
        let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
        let provider = SspiProvider::new(
            &credentials,
            "host/testserver",
            Arc::new(ironmsrpc_async::connector::KdcClient),
        )?;
        Binder::with_security(config, Box::new(provider))
    });
    let ports = Arc::default();
    let denied = Arc::default();
    let end = Arc::default();
    let connect = TestConnect {
        address,
        policy,
        ports: Arc::clone(&ports),
        denied: Arc::clone(&denied),
        end: Arc::clone(&end),
    };
    (DcomClient::new(connect, make_binder, None), ports, denied, end)
}

/// The server closes the connections that are idle: the next activation and the next ping open others, instead of
/// failing, and a new object does not get the connection of one that is gone.
#[tokio::test(flavor = "multi_thread")]
async fn connections_closed_while_idle() {
    let (address, _server) = start_server();
    let (dcom, ports, _, end) = client_with_end(address, AuthLevel::PKT_PRIVACY, None);
    let first = dcom.activate(CLSID_ADDER, IID_IADDER).await.unwrap();
    assert_eq!(ports.lock().unwrap().len(), 2);
    end.notify_waiters();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(dcom.ping().await.expect("the ping takes another connection"));
    let second = dcom
        .activate(CLSID_ADDER, IID_IADDER)
        .await
        .expect("the activation takes another connection");
    second.release().await.expect("the object has a connection of its own");
    assert_eq!(ports.lock().unwrap().len(), 4);
    drop(first);
}

fn add_stub(a: u32, b: u32) -> Vec<u8> {
    orpc_request(&orpc_this().unwrap(), |e| {
        e.write_value(&a)?;
        e.write_value(&b)
    })
    .unwrap()
}

fn read_u32_and_hresult(stub: &[u8]) -> (u32, u32) {
    let mut response = OrpcResponse::decode(stub).unwrap();
    (
        response.decoder.read_value().unwrap(),
        response.decoder.read_value().unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn dcom_against_the_test_server() {
    let (address, server) = start_server();
    let (dcom, ports, _) = client(address, AuthLevel::PKT_PRIVACY, None);

    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(
        *ports.lock().unwrap(),
        [135, address.port()],
        "the resolver, then the exporter of the binding"
    );
    let (sum, hresult) = read_u32_and_hresult(&adder.call(OPNUM_ADD, &add_stub(40, 2)).await.unwrap());
    assert_eq!((sum, hresult), (42, 0));

    // QueryInterface: the same object, another interface, on the same exporter connection.
    let name = adder.query_interface(IID_INAME).await.expect("QueryInterface");
    assert_eq!((name.oid(), name.oxid()), (adder.oid(), adder.oxid()));
    let stub = orpc_request(&orpc_this().unwrap(), |_| Ok(())).unwrap();
    let (length, _) = read_u32_and_hresult(&name.call(OPNUM_CALLER, &stub).await.unwrap());
    assert_eq!(
        length as usize,
        "EXAMPLE\\alice".len(),
        "the object sees the authenticated client"
    );
    assert_eq!(ports.lock().unwrap().len(), 2);
    // An interface the class does not have.
    match adder.query_interface(Uuid::new(0xBAD, 0, 0, [0; 8])).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, ironmsrpc_async::dcom_pdu::hresult::E_NOINTERFACE),
        other => panic!("QueryInterface of a missing interface: {other:?}"),
    }

    // Pings: a ComplexPing creates the set with the OID, then SimplePings.
    assert!(dcom.ping().await.unwrap());
    assert!(dcom.ping().await.unwrap());
    assert_eq!(server.pinged_oids().into_iter().collect::<Vec<_>>(), [adder.oid()]);
    let stats = server.stats();
    assert_eq!((stats.complex_pings, stats.simple_pings), (1, 1));

    // ResolveOxid2 and a new exporter connection.
    let objref = ObjRef {
        iid: IID_IADDER,
        kind: ObjRefKind::Standard {
            std: *adder.std_objref(),
            resolver_address: DualStringArray::default(),
        },
    };
    let again = dcom.unmarshal(&objref).await.expect("unmarshal");
    let (sum, _) = read_u32_and_hresult(&again.call(OPNUM_ADD, &add_stub(1, 2)).await.unwrap());
    assert_eq!(sum, 3);
    drop(again);

    // An unknown class.
    match dcom.activate(Uuid::new(0xBAD, 0, 0, [0; 8]), IID_IUNKNOWN).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, REGDB_E_CLASSNOTREG),
        other => panic!("activation of an unknown class: {other:?}"),
    }

    // Releasing every reference destroys the object; the last ComplexPing takes it out of the set.
    name.release().await.unwrap();
    assert_eq!(server.live_objects(), 1);
    adder.release().await.unwrap();
    assert_eq!(server.live_objects(), 0);
    assert_eq!(server.stats().destroyed, 1);
    assert!(dcom.ping().await.unwrap());
    assert!(server.pinged_oids().is_empty());
    assert!(!dcom.ping().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn dcom_through_a_policy() {
    let (address, server) = start_server();
    let policy = ironmsrpc_proxy::Policy::new()
        .allow_dcom_runtime()
        .allow_interface(SyntaxId::new(IID_IADDER, 0, 0))
        .allow_activation(CLSID_ADDER)
        .require_auth_level(AuthLevel::PKT_INTEGRITY);

    // Signed: the class is visible and allowed, and so are IAdder's calls and the pings.
    let (dcom, _, denied) = client(address, AuthLevel::PKT_INTEGRITY, Some(policy.clone()));
    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("an allowed class");
    let (sum, _) = read_u32_and_hresult(&adder.call(OPNUM_ADD, &add_stub(2, 3)).await.unwrap());
    assert_eq!(sum, 5);
    assert!(dcom.ping().await.unwrap());
    adder.release().await.unwrap();
    assert_eq!(server.stats().activations, 1);

    // Another class: denied before the server sees it.
    let other = Uuid::new(0xBAD, 0, 0, [0; 8]);
    match dcom.activate(other, IID_IUNKNOWN).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::ERROR_ACCESS_DENIED),
        other => panic!("activation of a denied class: {other:?}"),
    }
    assert_eq!(server.stats().activations, 1);

    // Sealed, the class cannot be read: denied. Below packet integrity: the bind is refused.
    let (sealed, _, sealed_denied) = client(address, AuthLevel::PKT_PRIVACY, Some(policy.clone()));
    assert!(sealed.activate(CLSID_ADDER, IID_IADDER).await.is_err());
    let (weak, _, weak_denied) = client(address, AuthLevel::CONNECT, Some(policy));
    assert!(weak.activate(CLSID_ADDER, IID_IADDER).await.is_err());
    assert_eq!(server.stats().activations, 1);
    drop((dcom, sealed, weak));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let total =
        denied.load(Ordering::SeqCst) + sealed_denied.load(Ordering::SeqCst) + weak_denied.load(Ordering::SeqCst);
    assert_eq!(total, 3, "the other class, the sealed activation, the weak bind");
}

/// Connections are shared as a Windows client shares them: one object resolver connection for the activations,
/// OXID resolutions and pings, one connection per object exporter for all its objects. In a browser each connection
/// is a JMUX channel and, with Kerberos, a logon through the KDC proxy.
/// An object that is gone does not cost the others a ping.
#[tokio::test(flavor = "multi_thread")]
async fn an_object_that_is_gone_costs_no_ping() {
    let (address, server) = start_server();
    let (dcom, ..) = client(address, AuthLevel::PKT_PRIVACY, None);
    let kept = dcom.activate(CLSID_ADDER, IID_IADDER).await.unwrap();
    assert!(dcom.ping().await.unwrap());

    // The set exists when a second object joins it, whose references another client gave back.
    let gone = dcom.activate(CLSID_ADDER, IID_IADDER).await.unwrap();
    let (other, ..) = client(address, AuthLevel::PKT_PRIVACY, None);
    other
        .unmarshal(&objref_of(&gone, 0))
        .await
        .unwrap()
        .release()
        .await
        .unwrap();
    assert_eq!(server.live_objects(), 1);
    assert!(dcom.ping().await.expect("a ping of the objects that remain"));
    assert!(server.pinged_oids().contains(&kept.oid()));
    drop(gone);
}

fn objref_of(object: &ironmsrpc_async::dcom::ComObject<TestConnect>, flags: u32) -> ObjRef {
    ObjRef {
        iid: IID_IADDER,
        kind: ObjRefKind::Standard {
            std: StdObjRef {
                flags,
                ..*object.std_objref()
            },
            resolver_address: DualStringArray::default(),
        },
    }
}

/// An object marked `SORF_NOPING` is not pinged.
#[tokio::test(flavor = "multi_thread")]
async fn an_object_may_ask_for_no_ping() {
    let (address, _server) = start_server();
    let (dcom, ..) = client(address, AuthLevel::PKT_PRIVACY, None);
    let object = dcom.activate(CLSID_ADDER, IID_IADDER).await.unwrap();
    let (quiet, ..) = client(address, AuthLevel::PKT_PRIVACY, None);
    let unpinged = quiet
        .unmarshal(&objref_of(&object, StdObjRef::SORF_NOPING))
        .await
        .unwrap();
    assert_eq!(quiet.live_oids(), 0);
    assert!(!quiet.ping().await.unwrap());
    drop(unpinged);
    drop(object);
}

/// Connections to the test server that the test can cut.
struct Cuttable {
    address: SocketAddr,
    forwards: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Connect for Cuttable {
    type Stream = Compat<tokio::io::DuplexStream>;

    fn connect(&self, _port: u16) -> LocalBoxFuture<'_, std::io::Result<Self::Stream>> {
        Box::pin(async move {
            let mut server = memory::connect(self.address)?;
            let (client, mut gateway) = tokio::io::duplex(64 * 1024);
            let forward = tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut gateway, &mut server).await;
            });
            self.forwards.lock().unwrap().push(forward.abort_handle());
            Ok(Compat(client))
        })
    }
}

/// An object of an exporter whose connection failed gets a new one, though older objects still hold the failed one.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_exporter_connection_is_not_reused() {
    let (address, _server) = start_server();
    let forwards = Arc::default();
    let connect = Cuttable {
        address,
        forwards: Arc::clone(&forwards),
    };
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let make_binder = Box::new(move |interfaces| {
        let provider = SspiProvider::new(
            &credentials,
            "host/testserver",
            Arc::new(ironmsrpc_async::connector::KdcClient),
        )?;
        Binder::with_security(BindConfig::new(interfaces), Box::new(provider))
    });
    let dcom = DcomClient::new(connect, make_binder, None);
    let old = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    // The resolver's connection is the first, the exporter's the second.
    forwards.lock().unwrap()[1].abort();
    assert!(old.call(OPNUM_ADD, &add_stub(1, 1)).await.is_err());
    let new = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    let (sum, _) = read_u32_and_hresult(&new.call(OPNUM_ADD, &add_stub(1, 2)).await.unwrap());
    assert_eq!(sum, 3);
    drop(old);
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_are_shared() {
    let (address, server) = start_server();
    let (dcom, ports, _) = client(address, AuthLevel::PKT_PRIVACY, None);

    let mut adders = Vec::new();
    for i in 0..5 {
        let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
        let (sum, _) = read_u32_and_hresult(&adder.call(OPNUM_ADD, &add_stub(i, 1)).await.unwrap());
        assert_eq!(sum, i + 1);
        adders.push(adder);
    }
    let first = &adders[0];
    let name = first.query_interface(IID_INAME).await.expect("QueryInterface");
    let objref = ObjRef {
        iid: IID_IADDER,
        kind: ObjRefKind::Standard {
            std: *adders[1].std_objref(),
            resolver_address: DualStringArray::default(),
        },
    };
    let unmarshaled = dcom.unmarshal(&objref).await.expect("unmarshal");
    assert_eq!(unmarshaled.oid(), adders[1].oid());
    assert!(dcom.ping().await.unwrap());
    assert!(dcom.ping().await.unwrap());
    assert_eq!(server.stats().activations, 5);
    assert_eq!(dcom.exporter_connections(), 1);
    assert_eq!(
        *ports.lock().unwrap(),
        [135, address.port()],
        "five activations, an unmarshal and pings: one resolver connection, one exporter connection"
    );

    // When no object holds the exporter connection any more, the next object opens a new one.
    name.release().await.unwrap();
    // A copy of adders[1]'s OBJREF, whose references are adders[1]'s: dropped, not released.
    drop(unmarshaled);
    for adder in adders {
        adder.release().await.unwrap();
    }
    assert_eq!(dcom.exporter_connections(), 0);
    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(*ports.lock().unwrap(), [135, address.port(), address.port()]);
    adder.release().await.unwrap();
}

/// A server of which the first connection binds, and then stops answering.
struct SilentFirst {
    address: SocketAddr,
    connections: AtomicUsize,
}

impl Connect for SilentFirst {
    type Stream = Compat<tokio::io::DuplexStream>;

    fn connect(&self, _port: u16) -> LocalBoxFuture<'_, std::io::Result<Self::Stream>> {
        Box::pin(async move {
            let is_first = self.connections.fetch_add(1, Ordering::SeqCst) == 0;
            let (mut from_server, mut to_server) = tokio::io::split(memory::connect(self.address)?);
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (mut from_client, mut to_client) = tokio::io::split(gateway);
            tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
            tokio::spawn(async move {
                if is_first {
                    let mut bind_ack = [0; 1024];
                    let len = tokio::io::AsyncReadExt::read(&mut from_server, &mut bind_ack)
                        .await
                        .unwrap();
                    tokio::io::AsyncWriteExt::write_all(&mut to_client, &bind_ack[..len])
                        .await
                        .unwrap();
                    std::future::pending::<()>().await;
                }
                tokio::io::copy(&mut from_server, &mut to_client).await
            });
            Ok(Compat(client))
        })
    }
}

/// A caller gives up an activation that the resolver does not answer: every later one waited on the same connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_activation_given_up() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || {
        Arc::new(Adder::default())
    })]);
    let address = memory::start(Server::new(
        Services::new(server.services()),
        ConnectionConfig::new(Vec::new()),
    ));
    server.set_endpoint("testserver", address.port());
    let connect = SilentFirst {
        address,
        connections: AtomicUsize::new(0),
    };
    let make_binder = Box::new(|interfaces| Binder::new(BindConfig::new(interfaces).with_ndr64(false)));
    let dcom = DcomClient::new(connect, make_binder, None);
    let limit = std::time::Duration::from_secs(20);
    let given_up = tokio::time::timeout(limit / 20, dcom.activate(CLSID_ADDER, IID_IADDER)).await;
    assert!(given_up.is_err());
    let adder = tokio::time::timeout(limit, dcom.activate(CLSID_ADDER, IID_IADDER))
        .await
        .expect("another connection")
        .expect("activation");
    adder.release().await.unwrap();
}
