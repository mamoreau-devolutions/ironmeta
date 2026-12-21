//! Kerberos in the test server, with tickets from a real KDC: an Active Directory domain controller.
//!
//! The test creates a service account with a service principal name and a known password on the domain
//! controller, gives the test server the account's AES256 key, and binds to the test server with `GSS-SPNEGO`
//! as the test user, with a ticket the domain controller issues for that principal. The account is deleted
//! afterwards.
//!
//! Skipped unless `IRONLDAP_TEST_SERVER` (`host` or `host:port`), `IRONLDAP_TEST_USER` (`DOMAIN\user`, who may
//! create users in `CN=Users`) and `IRONLDAP_TEST_PASSWORD` are set. The KDC is on port 88 of the same host.

use ironldap_connector::{Credentials, Direction, SaslMechanism, SspiPackage, Verdict};
use ironldap_pdu::{
    AddRequest, BindRequest, Change, Filter, LdapMessage, LdapResult, ModifyOperation, ModifyRequest, PartialAttribute,
    SearchRequest, SearchScope,
};
use ironldap_server::{Directory, KerberosService, Server, ServerConfig};
use ironldap_tokio::proxy::{self, Authenticator, ProxyConfig};
use ironldap_tokio::{Auth, Client, ClientConfig};

/// Refuses simple binds; records the accounts Kerberos authenticated.
struct Accounts(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl Authenticator for Accounts {
    fn authenticate(&mut self, _request: &BindRequest) -> Result<(), LdapResult> {
        Err(LdapResult::new(
            ironldap_pdu::ResultCode::INVALID_CREDENTIALS,
            "Kerberos only",
        ))
    }

    fn authenticate_account(&mut self, account: &str) -> Result<(), LdapResult> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(account.to_owned());
        Ok(())
    }
}

const BASE: &str = "DC=example,DC=com";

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
    let dc = Client::connect(&ClientConfig::new(&host).with_port(port).with_auth(Auth::Sasl(ntlm)))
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
            kerberos: Some(KerberosService::new(&spn, key)),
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
            kerberos: Some(KerberosService::new(&spn, wrong_key)),
            ..ServerConfig::default()
        };
        let start = |directory: Directory, config: ServerConfig| async move {
            let server = Server::new(directory, config);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { server.listen(listener).await });
            port
        };
        let client_config = |port: u16| {
            let kerberos = Credentials::new(format!("{account}@{realm}"), &password)
                .with_package(SspiPackage::Kerberos)
                .with_kdc_url(format!("tcp://{host}:88"))
                .with_spn(&spn);
            let mut config = ClientConfig::new("127.0.0.1")
                .with_port(port)
                .with_auth(Auth::Sasl(kerberos));
            config.sasl_mechanism = SaslMechanism::GssSpnego;
            config
        };

        // A server without the right key cannot read the ticket.
        let wrong_port = start(directory.clone(), wrong).await;
        assert!(
            Client::connect(&client_config(wrong_port)).await.is_err(),
            "a wrong key accepted the ticket"
        );

        let port = start(directory, config).await;
        let client = Client::connect(&client_config(port)).await?;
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

        // NTLM still works next to Kerberos.
        let ntlm = Credentials::new(format!("EXAMPLE\\{account}"), "Local-pa55").with_package(SspiPackage::Ntlm);
        let client = Client::connect(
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
        let mut proxy_config = ProxyConfig::new(upstream);
        let key = KerberosService::aes256_key(&service_password, &format!("{realm}{service_account}")).unwrap();
        proxy_config.client_sasl =
            Some(proxy::ClientSasl::new("PROXY", "PROXY", Vec::new()).with_kerberos(KerberosService::new(&spn, key)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let accounts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&accounts);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let authenticator = Accounts(seen);
            let filter = |_: Direction, _: &LdapMessage| Verdict::Forward;
            proxy::terminate(stream, &proxy_config, authenticator, filter).await
        });
        let client = Client::connect(&client_config(proxy_port)).await?;
        assert!(client.has_sasl_layer());
        let identity = client.who_am_i().await?;
        assert!(
            identity.to_ascii_lowercase().ends_with(&account.to_ascii_lowercase()),
            "{identity}"
        );
        client.unbind()?;
        assert_eq!(accounts.lock().unwrap().as_slice(), [account.to_owned()]);
        ironldap_tokio::Result::Ok(())
    }
    .await;
    dc.delete(&dn, Vec::new()).await.unwrap();
    dc.unbind().unwrap();
    outcome.unwrap();
}
