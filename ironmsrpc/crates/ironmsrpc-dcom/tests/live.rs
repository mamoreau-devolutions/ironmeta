//! DCOM against a real Windows server, over the connector and a blocking TCP driver, when configured through
//! the environment:
//!
//! - `IRONMSRPC_TEST_SERVER`: a Windows host (`host`) whose WMI service can be activated remotely.
//! - `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`: credentials of an administrator (`DOMAIN\user`), for
//!   NTLM.
//!
//! Without `IRONMSRPC_TEST_SERVER`, the tests pass without doing anything.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::ndr::NdrSyntax;
use ironmsrpc_connector::pdu::{HEADER_SIZE, SyntaxId, Uuid, frame_len};
use ironmsrpc_connector::{
    Association, AuthPackage, BindConfig, BindStep, Binder, Credentials, KdcClient, Received, SspiProvider,
};
use ironmsrpc_dcom::activation::{ActivationRequest, ActivationResponse, OPNUM_REMOTE_CREATE_INSTANCE};
use ironmsrpc_dcom::exporter::{
    OPNUM_RESOLVE_OXID2, OPNUM_SERVER_ALIVE2, ResolveOxid2Request, ResolveOxid2Response, ServerAlive2Response,
};
use ironmsrpc_dcom::remunknown::{
    OPNUM_REM_QUERY_INTERFACE, OPNUM_REM_RELEASE, RemQueryInterfaceResponse, RemReleaseResponse,
    rem_query_interface_stub, rem_release_stub,
};
use ironmsrpc_dcom::{
    IID_IUNKNOWN, IOBJECT_EXPORTER, IREM_UNKNOWN2, IREMOTE_SCM_ACTIVATOR, OBJECT_RESOLVER_PORT, OrpcThis,
    RemInterfaceRef, hresult, tower_id,
};

/// `CLSID_WbemLevel1Login`.
const CLSID_WBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
/// `IID_IWbemLevel1Login`.
const IID_IWBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const CID: Uuid = Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn server() -> Option<String> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    Some(server)
}

fn credentials() -> Credentials {
    let user = env("IRONMSRPC_TEST_USER").expect("IRONMSRPC_TEST_USER");
    let password = env("IRONMSRPC_TEST_PASSWORD").expect("IRONMSRPC_TEST_PASSWORD");
    Credentials::new(user, password).with_package(AuthPackage::Ntlm)
}

struct Connection(TcpStream);

impl Connection {
    fn open(host: &str, port: u16) -> Self {
        let stream = TcpStream::connect((host, port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("read timeout");
        Self(stream)
    }

    fn send(&mut self, pdu: &[u8]) {
        self.0.write_all(pdu).expect("send");
    }

    fn receive(&mut self) -> Vec<u8> {
        let mut pdu = vec![0; HEADER_SIZE];
        self.0.read_exact(&mut pdu).expect("receive header");
        let len = frame_len(&pdu).expect("a PDU").expect("a whole header");
        pdu.resize(len, 0);
        self.0.read_exact(&mut pdu[HEADER_SIZE..]).expect("receive body");
        pdu
    }

    fn bind(&mut self, mut binder: Binder) -> Association {
        self.send(&binder.start().expect("bind"));
        loop {
            let reply = self.receive();
            match binder.step(&reply).expect("bind step") {
                BindStep::Send(pdus) => pdus.iter().for_each(|pdu| self.send(pdu)),
                BindStep::Done { auth3, association } => {
                    if let Some(auth3) = auth3 {
                        self.send(&auth3);
                    }
                    return *association;
                }
            }
        }
    }

    fn call(
        &mut self,
        association: &mut Association,
        interface: &SyntaxId,
        opnum: u16,
        object: Option<Uuid>,
        stub: &[u8],
    ) -> Vec<u8> {
        let context_id = association.context(interface).expect("presentation context").context_id;
        let call = association.request(context_id, opnum, object, stub).expect("request");
        for fragment in &call.fragments {
            self.send(fragment);
        }
        loop {
            match association.receive(&self.receive()).expect("receive") {
                Received::Fragment { .. } => {}
                Received::Response { stub_data, .. } => return stub_data,
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

fn authenticated(server: &str, interfaces: Vec<SyntaxId>) -> Binder {
    // ORPC and activation calls are NDR20.
    let config = BindConfig::new(interfaces).with_ndr64(false);
    let provider = SspiProvider::new(&credentials(), format!("host/{server}"), Arc::new(KdcClient)).expect("SSPI");
    Binder::with_security(config, Box::new(provider)).expect("binder")
}

#[test]
fn server_alive2() {
    let Some(server) = server() else { return };
    let mut connection = Connection::open(&server, OBJECT_RESOLVER_PORT);
    let mut association = connection.bind(Binder::new(BindConfig::new(vec![IOBJECT_EXPORTER])).unwrap());
    let syntax = association.context(&IOBJECT_EXPORTER).unwrap().syntax;
    let stub = connection.call(&mut association, &IOBJECT_EXPORTER, OPNUM_SERVER_ALIVE2, None, &[]);
    let response = ServerAlive2Response::from_stub(syntax, &stub).expect("ServerAlive2");
    assert_eq!(response.status, 0);
    assert_eq!(response.com_version.major, 5);
    assert!(
        response
            .bindings
            .string_bindings
            .iter()
            .any(|b| b.tower_id == tower_id::NCACN_IP_TCP)
    );
}

#[test]
fn activate_wmi_and_release() {
    let Some(server) = server() else { return };

    // Activation on the object resolver.
    let mut resolver = Connection::open(&server, OBJECT_RESOLVER_PORT);
    let mut activator = resolver.bind(authenticated(&server, vec![IREMOTE_SCM_ACTIVATOR]));
    let request = ActivationRequest::new(CLSID_WBEM_LEVEL1_LOGIN, vec![IID_IWBEM_LEVEL1_LOGIN]);
    let stub = request
        .to_stub(&OrpcThis::new(CID), OPNUM_REMOTE_CREATE_INSTANCE)
        .unwrap();
    let stub = resolver.call(
        &mut activator,
        &IREMOTE_SCM_ACTIVATOR,
        OPNUM_REMOTE_CREATE_INSTANCE,
        None,
        &stub,
    );
    let response = ActivationResponse::from_stub(&stub).expect("RemoteCreateInstance response");
    let result = response
        .result()
        .unwrap_or_else(|hr| panic!("activation failed: {hr:#010x}"))
        .expect("activation properties");
    assert_eq!(result.server_version.major, 5);
    let objref = result.interface(&IID_IWBEM_LEVEL1_LOGIN).expect("IWbemLevel1Login");
    let std = *objref.std().expect("standard OBJREF");
    assert_eq!(std.oxid, result.oxid);
    let binding = result.oxid_bindings.tcp_binding().expect("a TCP binding").clone();
    let port = binding.tcp_port().unwrap();

    // OXID resolution on the same association, through an alter_context.
    let alter = activator.alter_context(IOBJECT_EXPORTER, false).unwrap();
    resolver.send(&alter);
    let altered = activator.receive(&resolver.receive()).expect("alter_context_resp");
    assert!(matches!(altered, Received::ContextsAltered(ref added) if added.len() == 1));
    let stub = ResolveOxid2Request::new(result.oxid)
        .to_stub(activator.context(&IOBJECT_EXPORTER).unwrap().syntax)
        .unwrap();
    let stub = resolver.call(&mut activator, &IOBJECT_EXPORTER, OPNUM_RESOLVE_OXID2, None, &stub);
    let resolved = ResolveOxid2Response::from_stub(activator.context(&IOBJECT_EXPORTER).unwrap().syntax, &stub)
        .expect("ResolveOxid2 response");
    assert_eq!(resolved.status, 0);
    assert_eq!(resolved.ipid_rem_unknown, result.ipid_rem_unknown);
    assert_eq!(resolved.bindings.tcp_binding().and_then(|b| b.tcp_port()), Some(port));

    // ORPC calls on the object exporter: QueryInterface, then release everything.
    let mut exporter = Connection::open(&server, port);
    let wbem_login = SyntaxId::new(IID_IWBEM_LEVEL1_LOGIN, 0, 0);
    let mut association = exporter.bind(authenticated(&server, vec![IREM_UNKNOWN2, wbem_login]));
    assert!(association.context(&wbem_login).is_some());
    assert_eq!(association.context(&wbem_login).unwrap().syntax, NdrSyntax::Ndr20);
    let stub = rem_query_interface_stub(&OrpcThis::new(CID), std.ipid, 1, &[IID_IUNKNOWN]).unwrap();
    let stub = exporter.call(
        &mut association,
        &IREM_UNKNOWN2,
        OPNUM_REM_QUERY_INTERFACE,
        Some(result.ipid_rem_unknown),
        &stub,
    );
    let qi = RemQueryInterfaceResponse::from_stub(&stub).expect("RemQueryInterface response");
    assert_eq!(qi.hresult, hresult::S_OK);
    assert_eq!(qi.results.len(), 1);
    assert_eq!(qi.results[0].hresult, hresult::S_OK);
    let unknown = qi.results[0].std;
    assert_eq!(unknown.oxid, result.oxid);
    assert_eq!(unknown.oid, std.oid);

    let refs = [
        RemInterfaceRef {
            ipid: std.ipid,
            public_refs: std.public_refs,
            private_refs: 0,
        },
        RemInterfaceRef {
            ipid: unknown.ipid,
            public_refs: unknown.public_refs,
            private_refs: 0,
        },
    ];
    let stub = rem_release_stub(&OrpcThis::new(CID), &refs).unwrap();
    let stub = exporter.call(
        &mut association,
        &IREM_UNKNOWN2,
        OPNUM_REM_RELEASE,
        Some(result.ipid_rem_unknown),
        &stub,
    );
    let released = RemReleaseResponse::from_stub(&stub).expect("RemRelease response");
    assert_eq!(released.hresult, hresult::S_OK);
}
