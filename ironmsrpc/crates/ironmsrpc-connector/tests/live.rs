//! The connector against a real Windows RPC server, over a blocking TCP driver, when configured through the
//! environment:
//!
//! - `IRONMSRPC_TEST_SERVER`: a domain controller (`host`); its endpoint mapper listens on port 135.
//! - `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`: domain credentials (`DOMAIN\user`), for NTLM.
//! - `IRONMSRPC_TEST_KDC` (`tcp://dc:88`) and `IRONMSRPC_TEST_SPN` (`host/dc.example.com`): run the Kerberos
//!   tests too.
//!
//! Without `IRONMSRPC_TEST_SERVER`, the tests pass without doing anything.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::epm::{self, EPT_S_NOT_REGISTERED, EptMapRequest, EptMapResponse};
use ironmsrpc_connector::ndr::NdrSyntax;
use ironmsrpc_connector::pdu::{AuthLevel, HEADER_SIZE, SyntaxId, Uuid, frame_len};
use ironmsrpc_connector::{
    Association, AuthPackage, BindConfig, BindStep, Binder, Credentials, KdcClient, Received, SspiProvider,
};

/// DRSUAPI, which domain controllers register on a dynamic TCP port.
const DRSUAPI: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xE351_4235,
        0x4B06,
        0x11D1,
        [0xAB, 0x04, 0x00, 0xC0, 0x4F, 0xC2, 0xDC, 0xD2],
    ),
    4,
    0,
);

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

fn credentials(package: AuthPackage) -> Credentials {
    let user = env("IRONMSRPC_TEST_USER").expect("IRONMSRPC_TEST_USER");
    let password = env("IRONMSRPC_TEST_PASSWORD").expect("IRONMSRPC_TEST_PASSWORD");
    Credentials::new(user, password).with_package(package)
}

/// A connection-oriented RPC transport over TCP.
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
        assert!(len >= HEADER_SIZE);
        pdu.resize(len, 0);
        self.0.read_exact(&mut pdu[HEADER_SIZE..]).expect("receive body");
        pdu
    }

    fn bind(&mut self, mut binder: Binder) -> Association {
        let bind = binder.start().expect("bind");
        self.send(&bind);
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

    /// Sends a call and returns its response stub.
    fn call(&mut self, association: &mut Association, context_id: u16, opnum: u16, stub: &[u8]) -> Vec<u8> {
        let call = association.request(context_id, opnum, None, stub).expect("request");
        for fragment in &call.fragments {
            self.send(fragment);
        }
        loop {
            match association.receive(&self.receive()).expect("receive") {
                Received::Fragment { .. } => {}
                Received::Response { call_id, stub_data, .. } => {
                    assert_eq!(call_id, call.call_id);
                    return stub_data;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

/// Maps DRSUAPI to its TCP port through the endpoint mapper.
fn ept_map(connection: &mut Connection, association: &mut Association) -> u16 {
    let context = *association.context(&epm::EPM).expect("EPM context");
    let stub = EptMapRequest::tcp(DRSUAPI)
        .to_stub(context.syntax)
        .expect("ept_map stub");
    let stub = connection.call(association, context.context_id, epm::OPNUM_EPT_MAP, &stub);
    let response = EptMapResponse::from_stub(context.syntax, &stub).expect("ept_map response");
    assert_ne!(
        response.status, EPT_S_NOT_REGISTERED,
        "DRSUAPI is not registered: is this a domain controller?"
    );
    assert_eq!(response.status, 0);
    let tower = response.towers.first().expect("a tower");
    assert_eq!(tower.interface(), Some(DRSUAPI));
    let port = tower.tcp_port().expect("a TCP port");
    assert_ne!(port, 0);
    port
}

fn authenticated_binder(config: BindConfig, credentials: &Credentials, spn: &str) -> Binder {
    let provider = SspiProvider::new(credentials, spn, Arc::new(KdcClient)).expect("security context");
    Binder::with_security(config, Box::new(provider)).expect("binder")
}

#[test]
fn ept_map_without_authentication() {
    let Some(server) = server() else { return };
    let mut connection = Connection::open(&server, epm::EPM_PORT);
    let mut association = connection.bind(Binder::new(BindConfig::new(vec![epm::EPM])).unwrap());
    // Windows prefers NDR64 and negotiates both bind time features.
    assert_eq!(association.context(&epm::EPM).unwrap().syntax, NdrSyntax::Ndr64);
    assert!(!association.bind_time_features().is_empty());
    ept_map(&mut connection, &mut association);

    // The same call in NDR20.
    let mut connection = Connection::open(&server, epm::EPM_PORT);
    let mut association = connection.bind(Binder::new(BindConfig::new(vec![epm::EPM]).with_ndr64(false)).unwrap());
    assert_eq!(association.context(&epm::EPM).unwrap().syntax, NdrSyntax::Ndr20);
    ept_map(&mut connection, &mut association);
}

/// NTLM, raw or chosen through SPNEGO (which has no KDC here).
fn ntlm_ept_map(package: AuthPackage, level: AuthLevel, header_signing: bool) {
    let Some(server) = server() else { return };
    let credentials = credentials(package);
    let config = BindConfig {
        header_signing,
        ..BindConfig::new(vec![epm::EPM]).with_auth_level(level)
    };
    let mut connection = Connection::open(&server, epm::EPM_PORT);
    let mut association = connection.bind(authenticated_binder(config, &credentials, &format!("host/{server}")));
    assert_eq!(association.auth_level(), level);
    assert_eq!(association.is_header_signed(), header_signing);
    let port = ept_map(&mut connection, &mut association);
    // A second call checks that the sequence numbers stay in step.
    assert_eq!(ept_map(&mut connection, &mut association), port);

    // Bind DRSUAPI on its port, sealed: the server accepts the credentials.
    let config = BindConfig::new(vec![DRSUAPI]);
    let mut connection = Connection::open(&server, port);
    let association = connection.bind(authenticated_binder(config, &credentials, &format!("host/{server}")));
    assert!(association.context(&DRSUAPI).is_some());
}

#[test]
fn ept_map_ntlm_privacy() {
    ntlm_ept_map(AuthPackage::Ntlm, AuthLevel::PKT_PRIVACY, true);
}

#[test]
fn ept_map_ntlm_privacy_without_header_signing() {
    ntlm_ept_map(AuthPackage::Ntlm, AuthLevel::PKT_PRIVACY, false);
}

#[test]
fn ept_map_ntlm_integrity() {
    ntlm_ept_map(AuthPackage::Ntlm, AuthLevel::PKT_INTEGRITY, true);
}

#[test]
fn ept_map_ntlm_connect() {
    ntlm_ept_map(AuthPackage::Ntlm, AuthLevel::CONNECT, false);
}

#[test]
fn ept_map_spnego_ntlm_integrity() {
    ntlm_ept_map(AuthPackage::Negotiate, AuthLevel::PKT_INTEGRITY, true);
}

#[test]
fn ept_map_spnego_ntlm_integrity_without_header_signing() {
    ntlm_ept_map(AuthPackage::Negotiate, AuthLevel::PKT_INTEGRITY, false);
}

#[test]
fn ept_map_spnego_ntlm_privacy() {
    ntlm_ept_map(AuthPackage::Negotiate, AuthLevel::PKT_PRIVACY, true);
}

#[test]
fn ept_map_spnego_ntlm_privacy_without_header_signing() {
    ntlm_ept_map(AuthPackage::Negotiate, AuthLevel::PKT_PRIVACY, false);
}

fn kerberos_ept_map(package: AuthPackage) {
    let Some(server) = server() else { return };
    let (Some(kdc), Some(spn)) = (env("IRONMSRPC_TEST_KDC"), env("IRONMSRPC_TEST_SPN")) else {
        return;
    };
    let credentials = credentials(package).with_kdc_url(kdc);
    let mut connection = Connection::open(&server, epm::EPM_PORT);
    let mut association = connection.bind(authenticated_binder(
        BindConfig::new(vec![epm::EPM]),
        &credentials,
        &spn,
    ));
    assert_eq!(association.auth_level(), AuthLevel::PKT_PRIVACY);
    ept_map(&mut connection, &mut association);
    ept_map(&mut connection, &mut association);
}

#[test]
fn ept_map_kerberos() {
    kerberos_ept_map(AuthPackage::Kerberos);
}

#[test]
fn ept_map_negotiate() {
    kerberos_ept_map(AuthPackage::Negotiate);
}
