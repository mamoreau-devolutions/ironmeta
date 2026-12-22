//! Kerberos in the test server, with tickets from a real KDC: an Active Directory domain controller.
//!
//! The test creates a service account with a service principal name and a known password on the domain
//! controller, gives the test server the account's AES256 key, and binds to the test server with `GSS-SPNEGO`
//! as the test user, with a ticket the domain controller issues for that principal. The account is deleted
//! afterwards.
//!
//! Skipped unless `IRONLDAP_TEST_SERVER` (`host` or `host:port`), `IRONLDAP_TEST_USER` (`DOMAIN\user`, who may
//! create users in `CN=Users`) and `IRONLDAP_TEST_PASSWORD` are set. The KDC is on port 88 of the same host.

mod common;

use ironldap_connector::acceptor::{Acceptor, AuthPackage, AuthStep, ChannelBindingCheck};
use ironldap_connector::{
    Bind, BindStep, Credentials, Direction, KdcClient, SaslMechanism, SaslOptions, SecurityLayer, SspiPackage, Verdict,
    sasl_buffer_len,
};
use ironldap_pdu::{
    AddRequest, Authentication, BindRequest, BindResponse, Change, Filter, LdapMessage, LdapResult, ModifyOperation,
    ModifyRequest, PartialAttribute, ResultCode, SearchRequest, SearchScope,
};
use ironldap_server::{Directory, KerberosService, Server, ServerConfig};
use ironldap_tokio::proxy::{self, Authenticator, ProxyConfig};
use ironldap_tokio::{Auth, ClientConfig, TlsMode};

/// Refuses simple binds; records the accounts Kerberos authenticated, and their identities.
#[derive(Clone, Default)]
struct Accounts(
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    std::sync::Arc<std::sync::Mutex<Vec<proxy::ClientIdentity>>>,
);

impl Authenticator for Accounts {
    fn authenticate(&mut self, _request: &BindRequest) -> Result<(), LdapResult> {
        Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "Kerberos only"))
    }

    fn authenticate_account(&mut self, identity: &proxy::ClientIdentity) -> Result<(), LdapResult> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(identity.name.clone());
        Ok(())
    }

    fn upstream_auth(&mut self, identity: &proxy::ClientIdentity) -> Result<Option<Auth>, LdapResult> {
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(identity.clone());
        Ok(None)
    }
}

const BASE: &str = "DC=example,DC=com";

/// A test CA (DER), and a certificate chain for `localhost` with its PKCS#8 key.
#[expect(clippy::unwrap_used, reason = "test code")]
fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

    let validity = || (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("IronLDAP Kerberos test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let ca = ca.to_der().unwrap();
    (ca.clone(), vec![leaf.to_der().unwrap(), ca], key.to_pkcs8().unwrap())
}

/// Binds with `GSSAPI` to an acceptor whose largest SASL buffer is 1000 bytes, and sends it 5000 bytes.
#[expect(clippy::unwrap_used, reason = "test code")]
fn small_buffers(credentials: &Credentials, service: &KerberosService) {
    let options = SaslOptions {
        mechanism: SaslMechanism::Gssapi,
        ..SaslOptions::default()
    };
    // The first token does for `GSS-SPNEGO` too, without SPNEGO.
    let mut raw = Bind::sasl(credentials, "", &options, std::sync::Arc::new(KdcClient)).unwrap();
    let Authentication::Sasl(first) = raw.start().unwrap().authentication else {
        panic!("not a SASL bind");
    };
    let mut acceptor = Acceptor::new("SRV", "EXAMPLE", &[], Some(service)).unwrap();
    let step = acceptor.step(&first.credentials.unwrap()).unwrap();
    assert!(
        matches!(&step, AuthStep::Done { package, .. } if *package == AuthPackage::Kerberos),
        "{step:?}"
    );

    let mut acceptor = Acceptor::gssapi("SRV", service).unwrap();
    acceptor.set_max_buffer(1000);
    let mut bind = Bind::sasl(credentials, "", &options, std::sync::Arc::new(KdcClient)).unwrap();
    let mut request = bind.start().unwrap();
    let mut layer = loop {
        let Authentication::Sasl(sasl) = request.authentication else {
            panic!("not a SASL bind");
        };
        let (code, token) = match acceptor.step(&sasl.credentials.unwrap_or_default()).unwrap() {
            AuthStep::Continue(token) => (ResultCode::SASL_BIND_IN_PROGRESS, Some(token)),
            AuthStep::Done { .. } => (ResultCode::SUCCESS, None),
        };
        let response = BindResponse {
            result: LdapResult::new(code, ""),
            server_sasl_creds: token,
        };
        match bind.handle_response(response).unwrap() {
            BindStep::Send(next) => request = next,
            BindStep::Done(bound) => break bound.security_layer.unwrap(),
        }
    };
    let message = vec![7; 5000];
    let wrapped = layer.wrap(&message).unwrap();
    let (mut rest, mut plain) = (wrapped.as_slice(), Vec::new());
    while !rest.is_empty() {
        let (buffer, after) = rest.split_at(sasl_buffer_len(rest, 1000).unwrap());
        plain.extend(acceptor.unseal(&buffer[4..]).unwrap());
        rest = after;
    }
    assert!(plain == message);
}

#[tokio::test]
async fn kerberos_bind() {
    let Some(server) = std::env::var("IRONLDAP_TEST_SERVER").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let (Ok(user), Ok(password)) = (
        std::env::var("IRONLDAP_TEST_USER"),
        std::env::var("IRONLDAP_TEST_PASSWORD"),
    ) else {
        return;
    };
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port.parse().unwrap()),
        None => (server, 389),
    };
    let port_of_dc = port;
    let (_, account) = user.split_once('\\').expect("IRONLDAP_TEST_USER is DOMAIN\\user");

    // The service account, over a sealed NTLM connection (unicodePwd needs one).
    let ntlm = Credentials::new(&user, &password).with_package(SspiPackage::Ntlm);
    let dc = common::connect(&ClientConfig::new(&host).with_port(port).with_auth(Auth::Sasl(ntlm)))
        .await
        .unwrap();
    let root = dc.root_dse().await.unwrap();
    let realm = root.kerberos_realm().unwrap();
    let base = root.default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let service_account = format!("ildsvc{}", stamp % 1_000_000_000);
    let spn = format!("ldap/{service_account}.{}", realm.to_ascii_lowercase());
    let service_password = format!("Ir0n-{stamp:x}-k!");
    let dn = format!("CN={service_account},CN=Users,{base}");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", [service_account.as_str()]),
            PartialAttribute::new("userAccountControl", ["514"]),
            PartialAttribute::new("servicePrincipalName", [spn.as_str()]),
            // AES tickets: the KDC encrypts a ticket with the account's AES256 key only if the account says so.
            PartialAttribute::new("msDS-SupportedEncryptionTypes", ["24"]),
        ],
    };
    dc.add(add, Vec::new()).await.unwrap();

    let outcome = async {
        dc.reset_password(&dn, &service_password).await?;
        let enable = ModifyRequest {
            object: dn.clone(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("userAccountControl", ["512"]),
            )],
        };
        dc.modify(enable, Vec::new()).await?;

        // The test server knows the service key and an entry for the test user.
        let key = KerberosService::aes256_key(&service_password, &format!("{realm}{service_account}")).unwrap();
        let config = ServerConfig {
            kerberos: Some(KerberosService::new(&spn, &realm, key)),
            ..ServerConfig::default()
        };
        let user_dn = format!("CN=Test User,{BASE}");
        let directory = Directory::new()
            .with_naming_context(BASE, [("objectClass", vec!["domain"])])
            .with_entry(
                user_dn.as_str(),
                [
                    ("objectClass", vec!["user"]),
                    ("sAMAccountName", vec![account]),
                    ("userPassword", vec!["Local-pa55"]),
                ],
            );
        let wrong_key = KerberosService::aes256_key("not-the-password", &format!("{realm}{service_account}")).unwrap();
        let wrong = ServerConfig {
            kerberos: Some(KerberosService::new(&spn, &realm, wrong_key)),
            ..ServerConfig::default()
        };
        let start = |directory: Directory, config: ServerConfig| async move {
            let server = Server::new(directory, config);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { server.listen(listener).await });
            port
        };
        let client_with = |port: u16, mechanism: SaslMechanism, layer: SecurityLayer| {
            let kerberos = Credentials::new(format!("{account}@{realm}"), &password)
                .with_package(SspiPackage::Kerberos)
                .with_kdc_url(format!("tcp://{host}:88"))
                .with_spn(&spn);
            let mut config = ClientConfig::new("127.0.0.1")
                .with_port(port)
                .with_auth(Auth::Sasl(kerberos));
            config.sasl_mechanism = mechanism;
            config.security_layer = layer;
            config
        };
        let client_config = |port: u16| client_with(port, SaslMechanism::GssSpnego, SecurityLayer::Seal);

        // A server without the right key cannot read the ticket.
        let wrong_port = start(directory.clone(), wrong).await;
        assert!(
            common::connect(&client_config(wrong_port)).await.is_err(),
            "a wrong key accepted the ticket"
        );

        let port = start(directory, config).await;
        let client = common::connect(&client_config(port)).await?;
        assert!(client.has_sasl_layer());
        assert_eq!(client.who_am_i().await?, format!("dn:{user_dn}"));
        let request = SearchRequest::new(
            BASE,
            SearchScope::WholeSubtree,
            Filter::parse("(objectClass=user)").unwrap(),
        );
        let (entries, _) = client.search(request, Vec::new()).await?.collect().await?;
        assert_eq!(entries.len(), 1);
        client.unbind()?;

        // GSSAPI (raw Kerberos, RFC 4752): the security layer negotiation picks sealing or no layer.
        for layer in [SecurityLayer::Seal, SecurityLayer::None] {
            let client = common::connect(&client_with(port, SaslMechanism::Gssapi, layer)).await?;
            assert_eq!(client.has_sasl_layer(), layer == SecurityLayer::Seal);
            assert_eq!(client.who_am_i().await?, format!("dn:{user_dn}"));
            client.unbind()?;
        }

        // A GSSAPI server that accepts only small SASL buffers (Cyrus SASL takes 64 KB): a longer message spans several.
        let key = KerberosService::aes256_key(&service_password, &format!("{realm}{service_account}")).unwrap();
        let service = KerberosService::new(&spn, &realm, key);
        let credentials = Credentials::new(format!("{account}@{realm}"), &password)
            .with_package(SspiPackage::Kerberos)
            .with_kdc_url(format!("tcp://{host}:88"))
            .with_spn(&spn);
        tokio::task::spawn_blocking(move || small_buffers(&credentials, &service))
            .await
            .unwrap();

        // NTLM still works next to Kerberos.
        let ntlm = Credentials::new(format!("EXAMPLE\\{account}"), "Local-pa55").with_package(SspiPackage::Ntlm);
        let client = common::connect(
            &ClientConfig::new("127.0.0.1")
                .with_port(port)
                .with_auth(Auth::Sasl(ntlm)),
        )
        .await?;
        assert_eq!(client.who_am_i().await?, format!("dn:{user_dn}"));
        client.unbind()?;

        // The credential-injection proxy with the same service key: the client binds to it with a Kerberos
        // ticket, sealed, and the proxy reaches the domain controller with NTLM as the test user.
        let upstream = ClientConfig::new(&host).with_port(port_of_dc).with_auth(Auth::Sasl(
            Credentials::new(&user, &password).with_package(SspiPackage::Ntlm),
        ));
        // The proxy requires the clients' channel binding to its certificate on TLS.
        let (ca, chain, tls_key) = certificates();
        let (_, other_chain, _) = certificates();
        let mut proxy_config = ProxyConfig::new(upstream)
            .with_tls_certificate(&chain, &tls_key)
            .unwrap();
        proxy_config.client_channel_binding = ChannelBindingCheck::Always;
        let key = KerberosService::aes256_key(&service_password, &format!("{realm}{service_account}")).unwrap();
        proxy_config.client_sasl = Some(
            proxy::ClientSasl::new("PROXY", "PROXY", Vec::new())
                .with_kerberos(KerberosService::new(&spn, &realm, key), [account]),
        );
        let accounts = Accounts::default();
        let serve = |config: ProxyConfig| {
            let seen = accounts.clone();
            let config = std::sync::Arc::new(config);
            async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let (authenticator, config) = (seen.clone(), std::sync::Arc::clone(&config));
                        let filter = |_: Direction, _: &LdapMessage| Verdict::Forward;
                        tokio::spawn(async move { proxy::terminate(stream, &config, authenticator, filter).await });
                    }
                });
                port
            }
        };
        // As behind another TLS endpoint: the certificate the proxy checks is not the one the client sees.
        let mut elsewhere = proxy_config.clone();
        elsewhere.tls_certificate = Some(other_chain[0].clone());
        elsewhere.client_channel_binding = ChannelBindingCheck::WhenSupported;
        let proxy_port = serve(proxy_config).await;
        let elsewhere_port = serve(elsewhere).await;
        // GSS-SPNEGO, and GSSAPI with either layer: the client's layer to the proxy is its own, independent of
        // the proxy's sealed NTLM to the domain controller.
        let mechanisms = [
            (SaslMechanism::GssSpnego, SecurityLayer::Seal),
            (SaslMechanism::Gssapi, SecurityLayer::Seal),
            (SaslMechanism::Gssapi, SecurityLayer::None),
        ];
        for (mechanism, layer) in mechanisms {
            let client = common::connect(&client_with(proxy_port, mechanism, layer)).await?;
            assert_eq!(client.has_sasl_layer(), layer == SecurityLayer::Seal);
            let identity = client.who_am_i().await?;
            assert!(
                identity.to_ascii_lowercase().ends_with(&account.to_ascii_lowercase()),
                "{identity}"
            );
            client.unbind()?;
        }
        // On StartTLS, bound to the proxy's certificate: accepted. Without a binding (required here) or with
        // one for another certificate: refused before the ticket is accepted.
        let on_tls = |port: u16, mechanism: SaslMechanism, binding: bool| {
            let mut config = client_with(port, mechanism, SecurityLayer::None).with_tls(TlsMode::StartTls);
            config.tls_options.server_name = Some(String::from("localhost"));
            config.tls_options.ca_certificate = Some(ca.clone());
            config.channel_binding = binding;
            config
        };
        for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
            let client = common::connect(&on_tls(proxy_port, mechanism, true)).await?;
            assert!(
                client
                    .who_am_i()
                    .await?
                    .to_ascii_lowercase()
                    .ends_with(&account.to_ascii_lowercase())
            );
            client.unbind()?;
            for (port, binding) in [(proxy_port, false), (elsewhere_port, true)] {
                let error = common::connect(&on_tls(port, mechanism, binding)).await.unwrap_err();
                assert_eq!(
                    error.result_code(),
                    Some(ResultCode::INVALID_CREDENTIALS),
                    "{mechanism:?}, binding {binding}: {error}"
                );
            }
        }
        assert_eq!(accounts.0.lock().unwrap().len(), 5);
        assert!(accounts.0.lock().unwrap().iter().all(|a| a == account));
        for identity in accounts.1.lock().unwrap().iter() {
            assert_eq!(identity.method, proxy::ClientAuthMethod::Kerberos);
            assert_eq!(identity.name, account);
            assert!(identity.domain.eq_ignore_ascii_case(&realm), "{identity:?}");
        }
        assert_eq!(accounts.1.lock().unwrap().len(), 5);
        ironldap_tokio::Result::Ok(())
    }
    .await;
    dc.delete(&dn, Vec::new()).await.unwrap();
    dc.unbind().unwrap();
    outcome.unwrap();
}
