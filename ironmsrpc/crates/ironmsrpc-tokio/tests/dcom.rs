//! The Tokio DCOM client against the DCOM test server of ironmsrpc-server, with NTLM at packet privacy:
//! activation, ORPC calls, `QueryInterface`, the background pinger, `ResolveOxid2` and release.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod memory;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{
    DualStringArray, IID_IUNKNOWN, MInterfacePointer, ObjRef, ObjRefKind, OrpcResponse, hresult, orpc_request,
};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::status;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer, REGDB_E_CLASSNOTREG};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironmsrpc_tokio::dcom::{DcomClient, orpc_this};
use ironmsrpc_tokio::{ByteStream, Connecting, Connector, Error};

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

/// The clock is that of the test, which stands still while anything runs: the pings come when they should.
#[tokio::test(start_paused = true)]
async fn dcom_against_the_test_server() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let address = export(&server, config);

    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let dcom = in_memory(DcomClient::new(HOST, credentials), address.port())
        .with_spn("host/testserver")
        .with_ping_period(Duration::from_millis(50));

    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&adder.call(OPNUM_ADD, &add_stub(40, 2)).await.unwrap()), 42);
    let unknown = adder.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
    assert_eq!(unknown.oid(), adder.oid());

    // The pinger runs on its own: a ComplexPing with the OID, then SimplePings. The client counts a ping once
    // its answer is back, after the server counted it: wait for both.
    tokio::time::timeout(Duration::from_secs(10), async {
        while server.stats().simple_pings < 2 || dcom.pings() < 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the background pings");
    assert!(dcom.pings() >= 3);
    assert_eq!(server.stats().complex_pings, 1);
    assert_eq!(server.pinged_oids().into_iter().collect::<Vec<_>>(), [adder.oid()]);

    // The same object from its OBJREF: its exporter is connected already, so the connection is shared.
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

/// Serves `server` in memory at the address that its objects are said to be exported at.
fn export(server: &Arc<DcomServer>, config: ConnectionConfig) -> SocketAddr {
    let address = memory::start(Server::new(Services::new(server.services()), config));
    server.set_endpoint("testserver", address.port());
    address
}

/// The connections of [`memory`], to `HOST`.
struct InMemoryPorts;

impl Connector for InMemoryPorts {
    fn connect<'a>(&'a self, _host: &'a str, port: u16) -> Connecting<'a> {
        let stream = memory::connect(SocketAddr::new(memory::HOST, port));
        Box::pin(async move { Ok(Box::new(stream?) as Box<dyn ByteStream>) })
    }
}

const HOST: &str = "testserver.invalid";

/// The object resolver at `port`, in memory.
fn in_memory(dcom: DcomClient, port: u16) -> DcomClient {
    dcom.with_connector(Arc::new(InMemoryPorts)).with_resolver_port(port)
}

/// A server in memory, and the ports that its client asked for.
struct InMemory {
    server: Server,
    connected: std::sync::Mutex<Vec<(String, u16)>>,
}

impl Connector for InMemory {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> Connecting<'a> {
        self.connected.lock().unwrap().push((host.to_owned(), port));
        let (client, stream) = tokio::io::duplex(0x1_0000);
        let server = self.server.clone();
        tokio::spawn(async move { server.serve_stream(stream).await });
        Box::pin(async move { Ok(Box::new(client) as Box<dyn ByteStream>) })
    }
}

/// The connections to the resolver, the exporter and those of the pinger all come from the connector, whichever
/// `with_` method follows it.
#[tokio::test(start_paused = true)]
async fn every_connection_comes_from_the_connector() {
    const EXPORTER_PORT: u16 = 49_999;
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    server.set_endpoint("testserver", EXPORTER_PORT);
    let connector = Arc::new(InMemory {
        server: Server::new(Services::new(server.services()), config),
        connected: std::sync::Mutex::default(),
    });

    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    // The name does not exist: nothing may look it up.
    let dcom = DcomClient::new("testserver.invalid", credentials)
        .with_connector(Arc::clone(&connector) as Arc<dyn Connector>)
        .with_spn("host/testserver")
        .with_ping_period(Duration::from_millis(50));

    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&adder.call(OPNUM_ADD, &add_stub(40, 2)).await.unwrap()), 42);
    tokio::time::timeout(Duration::from_secs(10), async {
        while dcom.pings() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the background pings");
    adder.release().await.unwrap();

    let mut connected = connector.connected.lock().unwrap().clone();
    connected.sort();
    let host = "testserver.invalid".to_owned();
    assert_eq!(
        connected,
        [(host.clone(), 135), (host.clone(), 135), (host, EXPORTER_PORT)]
    );
}

/// Objects whose client stops pinging are reclaimed after the ping time-out ([MS-DCOM] 3.1.2.6); those still
/// pinged live on.
#[tokio::test(start_paused = true)]
async fn unpinged_objects_are_reclaimed() {
    const PING_TIMEOUT: Duration = Duration::from_secs(5);
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    server.set_ping_timeout(PING_TIMEOUT);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    let client = |period| in_memory(DcomClient::unauthenticated(HOST), address.port()).with_ping_period(period);
    let pinging = client(Duration::from_millis(50));
    let silent = client(Duration::from_secs(3600));
    let kept = pinging.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    // No ping set holds the object until the first ping.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !server.pinged_oids().contains(&kept.oid()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the pinged object joins a ping set");
    let lost = silent.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&lost.call(OPNUM_ADD, &add_stub(1, 1)).await.unwrap()), 2);

    // The pings of the other client run the collection.
    tokio::time::timeout(Duration::from_secs(10), async {
        while server.stats().reclaimed == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the unpinged object is reclaimed");
    assert_eq!(server.live_objects(), 1);
    assert!(lost.call(OPNUM_ADD, &add_stub(1, 1)).await.is_err());
    // Well past the time-out, the pinged object is still there.
    tokio::time::sleep(PING_TIMEOUT * 3 / 2).await;
    server.collect_unpinged();
    assert_eq!(add(&kept.call(OPNUM_ADD, &add_stub(40, 2)).await.unwrap()), 42);
    assert_eq!(server.pinged_oids().into_iter().collect::<Vec<_>>(), [kept.oid()]);
    assert_eq!(server.stats().reclaimed, 1);
    kept.release().await.unwrap();
    assert_eq!(server.live_objects(), 0);
}

const CLSID_LOGIN: Uuid = Uuid::new(0x1061_0001, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_ILOGIN: Uuid = Uuid::new(0x1061_0002, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
/// An interface only exported objects implement: no class lists it.
const IID_ICOUNTER: Uuid = Uuid::new(0x1061_0003, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const OPNUM_LOGIN: u16 = 3;
const OPNUM_NEXT: u16 = 3;
/// `E_ACCESSDENIED`.
const E_ACCESSDENIED: u32 = 0x8007_0005;

/// Like `IWbemLevel1Login`: logging in returns a new object.
struct Login(std::sync::Weak<DcomServer>);

/// The object a login returns: a counter that also adds, so that `QueryInterface` finds an interface of the
/// object rather than of a class.
struct Counter(std::sync::atomic::AtomicU32);

impl ComObject for Login {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if (iid, opnum) != (IID_ILOGIN, OPNUM_LOGIN) {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let start: u32 = params.read_value().map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let bad = |_| status::RPC_X_BAD_STUB_DATA;
        if start == 0 {
            results.write_value(&None::<MInterfacePointer>).map_err(bad)?;
            return results.write_value(&E_ACCESSDENIED).map_err(bad);
        }
        let server = self.0.upgrade().ok_or(status::RPC_X_BAD_STUB_DATA)?;
        let counter = Arc::new(Counter(std::sync::atomic::AtomicU32::new(start)));
        let objref = server
            .export(counter, vec![IID_ICOUNTER, IID_IADDER], IID_ICOUNTER)
            .expect("ICounter is listed");
        results
            .write_value(&Some(MInterfacePointer::from_objref(&objref)))
            .map_err(bad)?;
        results.write_value(&0u32).map_err(bad)
    }
}

impl ComObject for Counter {
    fn call(
        &self,
        call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        match (iid, opnum) {
            (IID_ICOUNTER, OPNUM_NEXT) => {
                let value = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                results.write_value(&value).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
                results.write_value(&0u32).map_err(|_| status::RPC_X_BAD_STUB_DATA)
            }
            (IID_IADDER, _) => Adder.call(call, iid, opnum, params, results),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

fn login_stub(start: u32) -> Vec<u8> {
    orpc_request(&orpc_this(), |e| e.write_value(&start)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn objects_that_return_objects() {
    // Only exported counters implement ICounter and IAdder here: the server must be told, to bind them.
    let server = DcomServer::new_cyclic(vec![IID_ICOUNTER, IID_IADDER], |server| {
        let server = std::sync::Weak::clone(server);
        vec![ComClass::new(CLSID_LOGIN, vec![IID_ILOGIN], move || {
            Arc::new(Login(std::sync::Weak::clone(&server)))
        })]
    });
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let address = export(&server, config);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let dcom = in_memory(DcomClient::new(HOST, credentials), address.port()).with_spn("host/testserver");

    let login = dcom.activate(CLSID_LOGIN, IID_ILOGIN).await.expect("activation");
    let mut counters = Vec::new();
    for start in [10, 100] {
        let stub = login.call(OPNUM_LOGIN, &login_stub(start)).await.unwrap();
        let mut response = OrpcResponse::decode(&stub).unwrap();
        let pointer: Option<MInterfacePointer> = response.decoder.read_value().unwrap();
        let hresult: u32 = response.decoder.read_value().unwrap();
        assert_eq!(hresult, 0);
        let counter = login
            .unmarshal(&pointer.unwrap().objref().unwrap())
            .await
            .expect("the new object");
        assert_eq!(counter.iid(), IID_ICOUNTER);
        assert_ne!(counter.oid(), login.oid());
        counters.push(counter);
    }
    assert_eq!(server.stats().exports, 2);
    assert_eq!(server.live_objects(), 3);

    // Each object has its own state.
    let next = |stub: Vec<u8>| {
        let mut response = OrpcResponse::decode(&stub).unwrap();
        let value: u32 = response.decoder.read_value().unwrap();
        assert_eq!(response.decoder.read_value::<u32>().unwrap(), 0);
        value
    };
    let no_params = orpc_request(&orpc_this(), |_| Ok(())).unwrap();
    assert_eq!(next(counters[0].call(OPNUM_NEXT, &no_params).await.unwrap()), 10);
    assert_eq!(next(counters[0].call(OPNUM_NEXT, &no_params).await.unwrap()), 11);
    assert_eq!(next(counters[1].call(OPNUM_NEXT, &no_params).await.unwrap()), 100);

    // QueryInterface follows the interfaces of the exported object, not of a class.
    let adder = counters[0]
        .query_interface(IID_IADDER)
        .await
        .expect("IAdder of the counter");
    assert_eq!(add(&adder.call(OPNUM_ADD, &add_stub(2, 3)).await.unwrap()), 5);
    match counters[0].query_interface(IID_ILOGIN).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, hresult::E_NOINTERFACE),
        other => panic!("QueryInterface of the login's interface: {other:?}"),
    }

    // A refused login returns a null pointer and the HRESULT.
    let stub = login.call(OPNUM_LOGIN, &login_stub(0)).await.unwrap();
    let mut response = OrpcResponse::decode(&stub).unwrap();
    let pointer: Option<MInterfacePointer> = response.decoder.read_value().unwrap();
    assert!(pointer.is_none());
    assert_eq!(response.decoder.read_value::<u32>().unwrap(), E_ACCESSDENIED);

    adder.release().await.unwrap();
    for counter in counters {
        counter.release().await.unwrap();
    }
    assert_eq!(server.live_objects(), 1);
    login.release().await.unwrap();
    assert_eq!(server.live_objects(), 0);
}

/// A server that does not authenticate: the client activates, calls and releases without authentication, both
/// as `DcomClient::unauthenticated` and with credentials at `AuthLevel::NONE`.
#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_client() {
    let server = DcomServer::new_cyclic(vec![IID_ICOUNTER, IID_IADDER], |server| {
        let server = std::sync::Weak::clone(server);
        vec![ComClass::new(CLSID_LOGIN, vec![IID_ILOGIN], move || {
            Arc::new(Login(std::sync::Weak::clone(&server)))
        })]
    });
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    let clients = [
        DcomClient::unauthenticated(HOST),
        DcomClient::new(HOST, Credentials::new("EXAMPLE\\alice", "unused"))
            .with_auth_level(ironmsrpc_pdu::AuthLevel::NONE),
    ];
    for dcom in clients {
        let dcom = in_memory(dcom, address.port());
        let login = dcom.activate(CLSID_LOGIN, IID_ILOGIN).await.expect("activation");
        let stub = login.call(OPNUM_LOGIN, &login_stub(7)).await.unwrap();
        let mut response = OrpcResponse::decode(&stub).unwrap();
        let pointer: Option<MInterfacePointer> = response.decoder.read_value().unwrap();
        assert_eq!(response.decoder.read_value::<u32>().unwrap(), 0);
        let counter = login
            .unmarshal(&pointer.unwrap().objref().unwrap())
            .await
            .expect("the new object");
        let no_params = orpc_request(&orpc_this(), |_| Ok(())).unwrap();
        let next = counter.call(OPNUM_NEXT, &no_params).await.unwrap();
        let mut response = OrpcResponse::decode(&next).unwrap();
        assert_eq!(response.decoder.read_value::<u32>().unwrap(), 7);
        drop(counter);
        drop(login);
    }
}

/// Activations share the object resolver connection and the exporter connection of their OXID, as long as one of
/// its objects lives; then the next object opens a new one.
#[tokio::test(flavor = "multi_thread")]
async fn connections_are_shared() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let address = export(&server, config);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let dcom = in_memory(DcomClient::new(HOST, credentials), address.port()).with_spn("host/testserver");

    let mut adders = Vec::new();
    for i in 0..4 {
        let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
        assert_eq!(add(&adder.call(OPNUM_ADD, &add_stub(i, 1)).await.unwrap()), i + 1);
        adders.push(adder);
    }
    assert_eq!(server.stats().activations, 4);
    assert_eq!(dcom.exporter_connections(), 1);
    for adder in adders {
        adder.release().await.unwrap();
    }
    assert_eq!(dcom.exporter_connections(), 0);
    let adder = dcom
        .activate(CLSID_ADDER, IID_IADDER)
        .await
        .expect("activation on a new connection");
    assert_eq!(dcom.exporter_connections(), 1);
    adder.release().await.unwrap();
}

/// An object of an exporter whose connection failed gets a new one, though older objects still hold the failed one:
/// they used to share it, and every call on them failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_exporter_connection_is_not_reused() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    // The exporter is behind a forwarder that the test can cut.
    let (cut, _) = tokio::sync::broadcast::channel::<()>(1);
    let exporter = memory::serve({
        let cut = cut.clone();
        move |mut client| {
            let mut cut = cut.subscribe();
            async move {
                let mut server = memory::connect(address).unwrap();
                tokio::select! {
                    _ = cut.recv() => {}
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                }
            }
        }
    });
    server.set_endpoint("testserver", exporter.port());
    let dcom = in_memory(DcomClient::unauthenticated(HOST), address.port());
    let old = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&old.call(OPNUM_ADD, &add_stub(1, 1)).await.unwrap()), 2);
    cut.send(()).unwrap();
    assert!(old.call(OPNUM_ADD, &add_stub(1, 1)).await.is_err());
    let new = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    assert_eq!(add(&new.call(OPNUM_ADD, &add_stub(1, 2)).await.unwrap()), 3);
    drop(old);
}

/// The object resolver closes a connection that is idle: the next activation opens another one, instead of failing.
#[tokio::test(start_paused = true)]
async fn a_resolver_connection_closed_while_idle() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    // The resolver behind a relay that ends its first connection when told.
    let end = Arc::new(tokio::sync::Notify::new());
    let resolver = memory::serve({
        let end = Arc::clone(&end);
        move |mut client| {
            let end = Arc::clone(&end);
            async move {
                let mut server = memory::connect(address).unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    () = end.notified() => {}
                }
            }
        }
    });
    let dcom = in_memory(DcomClient::unauthenticated(HOST), resolver.port());
    let first = dcom.activate(CLSID_ADDER, IID_IADDER).await.unwrap();
    end.notify_one();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = dcom
        .activate(CLSID_ADDER, IID_IADDER)
        .await
        .expect("another connection");
    second.release().await.unwrap();
    first.release().await.unwrap();
}

/// The resolver forgets the ping set, as when it restarts: a new one takes the objects at once, on the same connection.
/// The pinger took it for a failure, dropped the connection, and left the objects without a ping for one more period.
#[tokio::test(start_paused = true)]
async fn a_forgotten_ping_set() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    // The resolver behind a forwarder that counts its connections.
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let resolver = memory::serve({
        let accepted = Arc::clone(&accepted);
        move |mut client| {
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                let mut server = memory::connect(address).unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        }
    });
    let dcom = in_memory(DcomClient::unauthenticated(HOST), resolver.port()).with_ping_period(Duration::from_secs(2));
    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    let pinged = async || {
        while !server.pinged_oids().contains(&adder.oid()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, pinged()).await.expect("the first set");
    let connections = accepted.load(std::sync::atomic::Ordering::SeqCst);

    // The set expires; the object does not, as it is called.
    server.set_ping_timeout(Duration::from_secs(1));
    while server.pinged_oids().contains(&adder.oid()) {
        adder.call(OPNUM_ADD, &add_stub(1, 1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.set_ping_timeout(Duration::from_secs(600));
    tokio::time::timeout(limit, pinged()).await.expect("the second set");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), connections);
}

/// An object resolver of which one connection, by its number from 0, never says anything.
fn silent_once(address: SocketAddr, silent: usize) -> SocketAddr {
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    memory::serve(move |mut client| {
        let number = accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            if number == silent {
                std::future::pending::<()>().await;
            }
            let mut server = memory::connect(address).unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        }
    })
}

/// A ping that the resolver never answers: the pinger waited for it for ever, and the server collected the objects.
#[tokio::test(start_paused = true)]
async fn a_ping_without_an_answer() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    // The first connection is that of the activation.
    let resolver = silent_once(address, 1);
    let dcom = in_memory(DcomClient::unauthenticated(HOST), resolver.port()).with_ping_period(Duration::from_secs(2));
    let adder = dcom.activate(CLSID_ADDER, IID_IADDER).await.expect("activation");
    tokio::time::timeout(Duration::from_secs(60), async {
        while !server.pinged_oids().contains(&adder.oid()) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the pinger takes another connection");
}

/// A caller gives up an activation that the resolver does not answer: every later one waited on the same connection.
#[tokio::test(start_paused = true)]
async fn an_activation_given_up() {
    let server = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let address = export(&server, ConnectionConfig::new(Vec::new()));
    // It binds, and then stops answering.
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let resolver = memory::serve(move |client| {
        let number = accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            let (mut from_client, mut to_client) = tokio::io::split(client);
            let (mut from_server, mut to_server) = tokio::io::split(memory::connect(address).unwrap());
            let answers = async {
                if number == 0 {
                    let mut bind_ack = [0; 1024];
                    let len = tokio::io::AsyncReadExt::read(&mut from_server, &mut bind_ack)
                        .await
                        .unwrap();
                    tokio::io::AsyncWriteExt::write_all(&mut to_client, &bind_ack[..len])
                        .await
                        .unwrap();
                    std::future::pending::<()>().await;
                }
                let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
            };
            tokio::select! {
                _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
                () = answers => {}
            }
        }
    });
    let dcom = in_memory(DcomClient::unauthenticated(HOST), resolver.port());
    let limit = Duration::from_secs(10);
    let given_up = tokio::time::timeout(limit, dcom.activate(CLSID_ADDER, IID_IADDER)).await;
    assert!(given_up.is_err());
    let adder = tokio::time::timeout(limit, dcom.activate(CLSID_ADDER, IID_IADDER))
        .await
        .expect("another connection")
        .expect("activation");
    adder.release().await.unwrap();
}
