//! Live tests against an Active Directory domain controller: rootDSE, NTLM and Kerberos `GSS-SPNEGO` binds with
//! a sealing security layer, a wrong password, StartTLS with a simple bind, LDAPS with channel binding, and the
//! encodings of the `GET_STATS` and `SET_OWNER` controls (the latter adds and deletes a contact in `CN=Users`).
//!
//! Skipped unless `IRONLDAP_TEST_SERVER` is set (`host` or `host:port`, port 389 by default). The bind tests
//! also need `IRONLDAP_TEST_USER` (`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD`. LDAPS uses port 636 of the same
//! host (`IRONLDAP_TEST_LDAPS_PORT` to change it) and Kerberos the KDC on port 88 of the same host. The tests
//! accept any server certificate.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use ironldap_connector::{
    Bind, BindStep, Bound, Credentials, KdcClient, RootDse, SaslLayer, SaslMechanism, SaslOptions, SecurityLayer,
    SspiPackage, check_start_tls_response, start_tls_request,
};
use ironldap_pdu::ad::{GetStats, GetStatsFlags, GetStatsResponse, SdFlags, SecurityInformation, SetOwner, StatName};
use ironldap_pdu::controls::PagedResults;
use ironldap_pdu::{
    AddRequest, Control, DelRequest, ExtendedRequest, Filter, LdapMessage, LdapResult, PartialAttribute, ProtocolOp,
    ResultCode, SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, find_control, message_len,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest as _, Sha256};

const TIMEOUT: Duration = Duration::from_secs(15);

struct Server {
    host: String,
    port: u16,
}

fn server() -> Option<Server> {
    let server = std::env::var("IRONLDAP_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    Some(match server.rsplit_once(':') {
        Some((host, port)) => Server {
            host: host.to_owned(),
            port: port.parse().expect("IRONLDAP_TEST_SERVER port"),
        },
        None => Server {
            host: server,
            port: 389,
        },
    })
}

struct User {
    /// `DOMAIN\user`.
    name: String,
    password: String,
}

fn user() -> Option<User> {
    let name = std::env::var("IRONLDAP_TEST_USER").ok().filter(|s| !s.is_empty())?;
    let password = std::env::var("IRONLDAP_TEST_PASSWORD").ok()?;
    Some(User { name, password })
}

fn ldaps_port() -> u16 {
    std::env::var("IRONLDAP_TEST_LDAPS_PORT")
        .ok()
        .map_or(636, |p| p.parse().expect("IRONLDAP_TEST_LDAPS_PORT"))
}

/// Accepts any certificate: the lab's domain controller certificate chains to a CA this machine may not trust.
#[derive(Debug)]
struct AcceptAnyCertificate(rustls::crypto::CryptoProvider);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connection(host: &str) -> ClientConnection {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = Arc::new(AcceptAnyCertificate(provider.clone()));
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).unwrap();
    ClientConnection::new(Arc::new(config), name).unwrap()
}

/// A blocking LDAP connection: TCP, optionally TLS, optionally a SASL security layer.
struct Connection {
    host: String,
    tcp: TcpStream,
    tls: Option<ClientConnection>,
    layer: Option<SaslLayer>,
    next_id: u32,
    /// Received bytes not yet unwrapped by the SASL layer.
    raw: Vec<u8>,
    /// LDAP bytes not yet decoded.
    plain: Vec<u8>,
}

impl Connection {
    fn connect(host: &str, port: u16) -> Self {
        let tcp = TcpStream::connect((host, port)).expect("connect");
        tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
        tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
        Self {
            host: host.to_owned(),
            tcp,
            tls: None,
            layer: None,
            next_id: 1,
            raw: Vec::new(),
            plain: Vec::new(),
        }
    }

    fn connect_ldaps(host: &str, port: u16) -> Self {
        let mut connection = Self::connect(host, port);
        connection.start_tls_handshake();
        connection
    }

    fn start_tls_handshake(&mut self) {
        let mut tls = tls_connection(&self.host);
        while tls.is_handshaking() {
            tls.complete_io(&mut self.tcp).expect("TLS handshake");
        }
        self.tls = Some(tls);
    }

    /// The SHA-256 hash of the server certificate, for the `tls-server-end-point` channel binding (right for
    /// certificates signed with SHA-256, MD5 or SHA-1).
    fn certificate_hash(&self) -> Vec<u8> {
        let tls = self.tls.as_ref().expect("a TLS connection");
        let certificate = tls
            .peer_certificates()
            .and_then(|c| c.first())
            .expect("server certificate");
        Sha256::digest(certificate.as_ref()).to_vec()
    }

    fn write_all(&mut self, bytes: &[u8]) {
        match &mut self.tls {
            Some(tls) => rustls::Stream::new(tls, &mut self.tcp).write_all(bytes),
            None => self.tcp.write_all(bytes),
        }
        .expect("write");
    }

    fn read_some(&mut self) -> Vec<u8> {
        let mut chunk = vec![0u8; 16 * 1024];
        let n = match &mut self.tls {
            Some(tls) => rustls::Stream::new(tls, &mut self.tcp).read(&mut chunk),
            None => self.tcp.read(&mut chunk),
        }
        .expect("read");
        assert!(n > 0, "connection closed");
        chunk.truncate(n);
        chunk
    }

    fn send(&mut self, op: ProtocolOp, controls: Vec<Control>) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        let bytes = encode_vec(&LdapMessage::new(id, op).with_controls(controls)).unwrap();
        let bytes = match &mut self.layer {
            Some(layer) => layer.wrap(&bytes).expect("SASL wrap"),
            None => bytes,
        };
        self.write_all(&bytes);
        id
    }

    fn recv(&mut self) -> LdapMessage {
        loop {
            match message_len(&self.plain) {
                Ok(len) if self.plain.len() >= len => {
                    let message: LdapMessage = decode_exact(&self.plain[..len]).expect("LDAPMessage");
                    self.plain.drain(..len);
                    return message;
                }
                Ok(_) => {}
                Err(e) => assert!(e.is_incomplete(), "{e}"),
            }
            let Some(layer) = &mut self.layer else {
                let chunk = self.read_some();
                self.plain.extend_from_slice(&chunk);
                continue;
            };
            match layer.buffer_len(&self.raw) {
                Ok(len) if self.raw.len() >= len => {
                    let plain = layer.unwrap(&self.raw[..len]).expect("SASL unwrap");
                    self.raw.drain(..len);
                    self.plain.extend_from_slice(&plain);
                }
                Ok(_) => {
                    let chunk = self.read_some();
                    self.raw.extend_from_slice(&chunk);
                }
                Err(e) => {
                    assert!(e.is_incomplete(), "{e}");
                    let chunk = self.read_some();
                    self.raw.extend_from_slice(&chunk);
                }
            }
        }
    }

    fn recv_for(&mut self, id: u32) -> LdapMessage {
        let message = self.recv();
        assert!(
            !message.is_unsolicited(),
            "unsolicited notification: {:?}",
            message.protocol_op
        );
        assert_eq!(message.message_id, id);
        message
    }

    fn bind(&mut self, mut bind: Bind) -> Result<Bound, ironldap_connector::ConnectorError> {
        let mut request = bind.start()?;
        loop {
            let id = self.send(ProtocolOp::BindRequest(request), Vec::new());
            let ProtocolOp::BindResponse(response) = self.recv_for(id).protocol_op else {
                panic!("expected a bind response");
            };
            match bind.handle_response(response)? {
                BindStep::Send(next) => request = next,
                BindStep::Done(mut bound) => {
                    self.layer = bound.security_layer.take();
                    return Ok(bound);
                }
            }
        }
    }

    fn root_dse(&mut self) -> RootDse {
        let id = self.send(ProtocolOp::SearchRequest(RootDse::request()), Vec::new());
        let mut root = None;
        loop {
            match self.recv_for(id).protocol_op {
                ProtocolOp::SearchResultEntry(entry) => root = Some(RootDse::from_entry(&entry)),
                ProtocolOp::SearchResultDone(result) => {
                    assert!(result.is_success(), "{}", result.result_code);
                    return root.expect("rootDSE entry");
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    fn who_am_i(&mut self) -> String {
        let id = self.send(ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i()), Vec::new());
        let ProtocolOp::ExtendedResponse(response) = self.recv_for(id).protocol_op else {
            panic!("expected an extended response");
        };
        assert!(response.result.is_success(), "{}", response.result.result_code);
        response.who_am_i().unwrap()
    }

    fn start_tls(&mut self) {
        let id = self.send(ProtocolOp::ExtendedRequest(start_tls_request()), Vec::new());
        let ProtocolOp::ExtendedResponse(response) = self.recv_for(id).protocol_op else {
            panic!("expected an extended response");
        };
        check_start_tls_response(&response).expect("StartTLS");
        self.start_tls_handshake();
    }

    fn unbind(mut self) {
        self.send(ProtocolOp::UnbindRequest, Vec::new());
    }
}

/// Checks the authorization identity of `whoami` (`u:DOMAIN\user`) without printing it.
fn assert_identity(identity: &str, user: &User) {
    assert!(
        identity.eq_ignore_ascii_case(&format!("u:{}", user.name)),
        "the server identified another user"
    );
}

fn sasl_bind(
    connection: &mut Connection,
    credentials: &Credentials,
    options: &SaslOptions,
    server_name: &str,
) -> Result<Bound, ironldap_connector::ConnectorError> {
    let bind = Bind::sasl(credentials, server_name, options, Arc::new(KdcClient))?;
    connection.bind(bind)
}

fn ntlm(user: &User) -> Credentials {
    Credentials::new(&user.name, &user.password).with_package(SspiPackage::Ntlm)
}

/// Kerberos credentials (`user@REALM`, the KDC on the server host) and the server's DNS name for the SPN.
fn kerberos(server: &Server, user: &User) -> (Credentials, String) {
    let root = Connection::connect(&server.host, server.port).root_dse();
    let realm = root.kerberos_realm().expect("Kerberos realm");
    let host = root.dns_host_name.expect("dnsHostName");
    let account = user.name.rsplit_once('\\').map_or(user.name.as_str(), |(_, u)| u);
    let credentials = Credentials::new(format!("{account}@{realm}"), &user.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", server.host));
    (credentials, host)
}

#[test]
fn root_dse() {
    let Some(server) = server() else {
        return;
    };
    let mut connection = Connection::connect(&server.host, server.port);
    let root = connection.root_dse();
    assert!(root.supports_sasl_mechanism(ironldap_connector::GSS_SPNEGO));
    assert!(root.supported_ldap_versions.iter().any(|v| v == "3"));
    assert!(root.has_capability(ironldap_pdu::ad::LDAP_CAP_ACTIVE_DIRECTORY_OID));
    assert!(root.supports_extension(ironldap_pdu::extended::START_TLS_OID));
    assert!(root.dns_host_name.is_some());
    assert!(root.dns_domain().is_some());
    assert!(
        root.domain_functionality.is_some_and(|level| level >= 2),
        "domainFunctionality"
    );
    assert!(root.forest_functionality.is_some() && root.domain_controller_functionality.is_some());
    assert!(root.highest_committed_usn.is_some_and(|usn| usn > 0));
    assert_eq!(root.is_synchronized, Some(true));
    assert!(root.ds_service_name.is_some() && root.server_name.is_some() && root.current_time.is_some());
    connection.unbind();
}

/// NTLM with a sealing layer, then a paged search of the domain's users through the layer.
#[test]
fn ntlm_sealed() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let mut connection = Connection::connect(&server.host, server.port);
    let root = connection.root_dse();
    let bound = sasl_bind(&mut connection, &ntlm(&user), &SaslOptions::default(), &server.host).expect("bind");
    assert!(bound.result.is_success());
    assert!(connection.layer.is_some());
    assert_identity(&connection.who_am_i(), &user);

    // Paged search: several pages of entries, each response in its own SASL buffer.
    let base = root.default_naming_context.expect("defaultNamingContext");
    let mut cookie = Vec::new();
    let mut entries = 0;
    let mut pages = 0;
    loop {
        let request = SearchRequest::new(
            &base,
            SearchScope::WholeSubtree,
            "(objectClass=user)".parse::<Filter>().unwrap(),
        )
        .with_attributes(["sAMAccountName"]);
        let paged = PagedResults { size: 2, cookie };
        let id = connection.send(
            ProtocolOp::SearchRequest(request),
            vec![Control::from_value(&paged, false).unwrap()],
        );
        let done = loop {
            let message = connection.recv_for(id);
            match message.protocol_op {
                ProtocolOp::SearchResultEntry(entry) => {
                    assert!(entry.attribute("sAMAccountName").is_some());
                    entries += 1;
                }
                ProtocolOp::SearchResultReference(_) => {}
                ProtocolOp::SearchResultDone(result) => break (result, message.controls),
                other => panic!("unexpected {other:?}"),
            }
        };
        assert!(done.0.is_success(), "{}", done.0.result_code);
        pages += 1;
        let response: PagedResults = find_control(&done.1).unwrap().expect("paged results response");
        if !response.has_more() || pages == 3 {
            break;
        }
        cookie = response.cookie;
    }
    assert!(entries >= 2, "{entries} users");
    connection.unbind();
}

#[test]
fn kerberos_sealed() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let (credentials, host) = kerberos(&server, &user);
    let mut connection = Connection::connect(&server.host, server.port);
    sasl_bind(&mut connection, &credentials, &SaslOptions::default(), &host).expect("bind");
    assert!(connection.layer.is_some());
    assert_identity(&connection.who_am_i(), &user);
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

#[test]
fn wrong_password() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let wrong = User {
        name: user.name,
        password: format!("{}-wrong", user.password),
    };
    let mut connection = Connection::connect(&server.host, server.port);
    let error = sasl_bind(&mut connection, &ntlm(&wrong), &SaslOptions::default(), &server.host).unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

/// Without a security layer on a plain connection: accepted unless the domain controller requires signing.
#[test]
fn ntlm_without_layer() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let options = SaslOptions {
        security_layer: SecurityLayer::None,
        ..SaslOptions::default()
    };
    let mut connection = Connection::connect(&server.host, server.port);
    match sasl_bind(&mut connection, &ntlm(&user), &options, &server.host) {
        Ok(_) => {
            assert!(connection.layer.is_none());
            assert_identity(&connection.who_am_i(), &user);
        }
        Err(error) => assert_eq!(error.result_code(), Some(ResultCode::STRONGER_AUTH_REQUIRED), "{error}"),
    }
}

#[test]
fn start_tls_simple_bind() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let mut connection = Connection::connect(&server.host, server.port);
    connection.start_tls();
    connection
        .bind(Bind::simple(&user.name, user.password.as_bytes()).unwrap())
        .expect("bind");
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

#[test]
fn ldaps_ntlm_channel_binding() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let mut connection = Connection::connect_ldaps(&server.host, ldaps_port());
    let options = SaslOptions::tls(Some(&connection.certificate_hash()));
    sasl_bind(&mut connection, &ntlm(&user), &options, &server.host).expect("bind");
    assert!(connection.layer.is_none());
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

#[test]
fn ldaps_kerberos_channel_binding() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let (credentials, host) = kerberos(&server, &user);
    let mut connection = Connection::connect_ldaps(&server.host, ldaps_port());
    let options = SaslOptions::tls(Some(&connection.certificate_hash()));
    sasl_bind(&mut connection, &credentials, &options, &host).expect("bind");
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

/// Runs a search and returns its entries, result and response controls.
fn search(
    connection: &mut Connection,
    request: SearchRequest,
    controls: Vec<Control>,
) -> (Vec<SearchResultEntry>, LdapResult, Vec<Control>) {
    let id = connection.send(ProtocolOp::SearchRequest(request), controls);
    let mut entries = Vec::new();
    loop {
        let message = connection.recv_for(id);
        match message.protocol_op {
            ProtocolOp::SearchResultEntry(entry) => entries.push(entry),
            ProtocolOp::SearchResultReference(_) => {}
            ProtocolOp::SearchResultDone(result) => return (entries, result, message.controls),
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// A binary SID ([MS-DTYP] 2.4.2.2) in its string form.
fn sid_string(sid: &[u8]) -> String {
    let mut authority = [0u8; 8];
    authority[2..].copy_from_slice(&sid[2..8]);
    let mut text = format!("S-{}-{}", sid[0], u64::from_be_bytes(authority));
    for sub in sid[8..].as_chunks::<4>().0.iter().take(usize::from(sid[1])) {
        text += &format!("-{}", u32::from_le_bytes(*sub));
    }
    text
}

/// Binds with NTLM and a sealing layer; returns the connection and the default naming context.
fn bound_connection(server: &Server, user: &User) -> (Connection, String) {
    let mut connection = Connection::connect(&server.host, server.port);
    let base = connection
        .root_dse()
        .default_naming_context
        .expect("defaultNamingContext");
    sasl_bind(&mut connection, &ntlm(user), &SaslOptions::default(), &server.host).expect("bind");
    (connection, base)
}

/// `LDAP_SERVER_GET_STATS_OID` takes a little-endian 32-bit value: `SO_STATS | SO_EXTENDED_FMT` gets the named
/// (V4) format, and the default the positional one.
#[test]
fn get_stats() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let (mut connection, base) = bound_connection(&server, &user);
    let request =
        || SearchRequest::new(&base, SearchScope::SingleLevel, Filter::present("objectClass")).with_attributes(["cn"]);

    let extended = GetStats {
        flags: Some(GetStatsFlags::STATS | GetStatsFlags::EXTENDED_FMT),
    };
    let (_, result, controls) = search(
        &mut connection,
        request(),
        vec![Control::from_value(&extended, false).unwrap()],
    );
    assert!(result.is_success(), "{}", result.result_code);
    let stats: GetStatsResponse = find_control(&controls).unwrap().expect("stats");
    assert!(!stats.stats.is_empty());
    assert!(stats.stats.iter().all(|s| matches!(s.name, StatName::Name(_))));

    let (_, _, controls) = search(
        &mut connection,
        request(),
        vec![Control::from_value(&GetStats::default(), false).unwrap()],
    );
    let stats: GetStatsResponse = find_control(&controls).unwrap().expect("stats");
    assert!(!stats.stats.is_empty());
    assert!(stats.stats.iter().all(|s| matches!(s.name, StatName::Tag(_))));
    connection.unbind();
}

/// `LDAP_SERVER_SET_OWNER_OID` takes the SDDL SID as raw UTF-8: adds a contact owned by the test user (the
/// default owner of objects an administrator creates is Domain Admins), checks the owner, deletes it.
#[test]
fn set_owner() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let (mut connection, base) = bound_connection(&server, &user);
    let account = user.name.rsplit_once('\\').map_or(user.name.as_str(), |(_, u)| u);
    let (entries, _, _) = search(
        &mut connection,
        SearchRequest::new(&base, SearchScope::WholeSubtree, Filter::eq("sAMAccountName", account))
            .with_attributes(["objectSid"]),
        Vec::new(),
    );
    let sid = sid_string(
        entries[0]
            .attribute("objectSid")
            .and_then(|a| a.first_value())
            .expect("objectSid"),
    );

    let dn = format!("CN=ironldap-set-owner-{},CN=Users,{base}", std::process::id());
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
    };
    let control = Control::from_value(&SetOwner { sid: sid.clone() }, true).unwrap();
    let id = connection.send(ProtocolOp::AddRequest(add), vec![control]);
    let ProtocolOp::AddResponse(result) = connection.recv_for(id).protocol_op else {
        panic!("expected an add response");
    };
    assert!(result.is_success(), "{}", result.result_code);

    let sd_flags = SdFlags {
        flags: SecurityInformation::OWNER,
    };
    let (entries, _, _) = search(
        &mut connection,
        SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default()).with_attributes(["nTSecurityDescriptor"]),
        vec![Control::from_value(&sd_flags, true).unwrap()],
    );
    let descriptor = entries[0]
        .attribute("nTSecurityDescriptor")
        .and_then(|a| a.first_value())
        .expect("nTSecurityDescriptor")
        .to_vec();

    let id = connection.send(ProtocolOp::DelRequest(DelRequest { entry: dn }), Vec::new());
    let ProtocolOp::DelResponse(deleted) = connection.recv_for(id).protocol_op else {
        panic!("expected a delete response");
    };
    assert!(deleted.is_success(), "{}", deleted.result_code);

    // Self-relative SECURITY_DESCRIPTOR: OffsetOwner at byte 4.
    let owner = usize::try_from(u32::from_le_bytes(descriptor[4..8].try_into().unwrap())).unwrap();
    assert_eq!(sid_string(&descriptor[owner..]), sid);
    connection.unbind();
}

/// `GSSAPI` (RFC 4752): Kerberos without SPNEGO, the security layer negotiated after the context.
#[test]
fn kerberos_gssapi() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let (credentials, host) = kerberos(&server, &user);
    let sealed = SaslOptions {
        mechanism: SaslMechanism::Gssapi,
        ..SaslOptions::default()
    };
    let mut connection = Connection::connect(&server.host, server.port);
    sasl_bind(&mut connection, &credentials, &sealed, &host).expect("sealed bind");
    assert!(connection.layer.is_some());
    assert_identity(&connection.who_am_i(), &user);
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect_ldaps(&server.host, ldaps_port());
    let tls = SaslOptions {
        mechanism: SaslMechanism::Gssapi,
        ..SaslOptions::tls(Some(&connection.certificate_hash()))
    };
    sasl_bind(&mut connection, &credentials, &tls, &host).expect("LDAPS bind");
    assert!(connection.layer.is_none());
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

/// Sicily NTLM (MS-ADTS 5.1.1.1.3): sealed on LDAP, with channel binding on LDAPS, and a wrong password.
#[test]
fn sicily_ntlm() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let sicily = |connection: &mut Connection, credentials: &Credentials, options: &SaslOptions| {
        connection.bind(Bind::sicily(credentials, &server.host, options, Arc::new(KdcClient))?)
    };

    let mut connection = Connection::connect(&server.host, server.port);
    sicily(&mut connection, &ntlm(&user), &SaslOptions::default()).expect("sealed bind");
    assert!(connection.layer.is_some());
    assert_identity(&connection.who_am_i(), &user);
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect_ldaps(&server.host, ldaps_port());
    let tls = SaslOptions::tls(Some(&connection.certificate_hash()));
    sicily(&mut connection, &ntlm(&user), &tls).expect("LDAPS bind");
    assert!(connection.layer.is_none());
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect(&server.host, server.port);
    let wrong = Credentials::new(&user.name, "not the password").with_package(SspiPackage::Ntlm);
    let error = sicily(&mut connection, &wrong, &SaslOptions::default()).unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

/// The system SSPI library (Windows) with the test user's explicit credentials: `GSS-SPNEGO` and Sicily sealed,
/// `GSSAPI` (Kerberos, which needs the realm's DNS records), and `GSS-SPNEGO` with channel binding on LDAPS.
#[cfg(windows)]
#[test]
fn system_sspi() {
    let (Some(server), Some(user)) = (server(), user()) else {
        return;
    };
    let system = |credentials: Credentials| credentials.with_backend(ironldap_connector::SspiBackend::System);
    // Kerberos needs `user@REALM`: a machine outside the domain finds the KDC through the realm's DNS name.
    let (mut kerberos_credentials, host) = kerberos(&server, &user);
    kerberos_credentials.kdc_url = None;

    let mut connection = Connection::connect(&server.host, server.port);
    let credentials = system(Credentials::new(&user.name, &user.password));
    sasl_bind(&mut connection, &credentials, &SaslOptions::default(), &host).expect("Negotiate bind");
    assert!(connection.layer.is_some());
    assert_identity(&connection.who_am_i(), &user);
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect(&server.host, server.port);
    let gssapi = SaslOptions {
        mechanism: SaslMechanism::Gssapi,
        ..SaslOptions::default()
    };
    sasl_bind(&mut connection, &system(kerberos_credentials), &gssapi, &host).expect("GSSAPI bind");
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect(&server.host, server.port);
    let bind = Bind::sicily(&credentials, &host, &SaslOptions::default(), Arc::new(KdcClient)).unwrap();
    connection.bind(bind).expect("Sicily bind");
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();

    let mut connection = Connection::connect_ldaps(&server.host, ldaps_port());
    let tls = SaslOptions::tls(Some(&connection.certificate_hash()));
    sasl_bind(&mut connection, &credentials, &tls, &host).expect("LDAPS bind");
    assert!(connection.layer.is_none());
    assert_identity(&connection.who_am_i(), &user);
    connection.unbind();
}

/// The current Windows user, when `IRONLDAP_TEST_CURRENT_USER` is set (to anything but `0`): the machine's user
/// must be able to log in to the test server. Only needs `IRONLDAP_TEST_SERVER`.
#[cfg(windows)]
#[test]
fn system_sspi_current_user() {
    let Some(server) = server() else {
        return;
    };
    if std::env::var("IRONLDAP_TEST_CURRENT_USER").map_or(true, |v| v.is_empty() || v == "0") {
        return;
    }
    let root = Connection::connect(&server.host, server.port).root_dse();
    let host = root.dns_host_name.expect("dnsHostName");
    let mut connection = Connection::connect(&server.host, server.port);
    sasl_bind(
        &mut connection,
        &Credentials::current_user(),
        &SaslOptions::default(),
        &host,
    )
    .expect("bind");
    let identity = connection.who_am_i();
    assert!(identity.starts_with("u:"), "not bound as a user");
    connection.unbind();
}
