//! Live tests of the client against an Active Directory domain controller: NTLM with a sealing layer and a
//! paged search of the domain's users (with concurrent requests), Kerberos (GSS-SPNEGO and GSSAPI), StartTLS with
//! a simple bind, LDAPS with the channel binding, fast binds, referrals, search scoping, security descriptor
//! flags, the global catalog (port 3268), and, on objects the tests create and delete, password resets and
//! changes, DirSync, change notifications, attribute scoped queries, extended DNs, expected entry counts,
//! password policy hints, dynamic objects, permissive modifies, tree deletes (and the extended one), DirSync EX,
//! set owner, the restore of deleted objects, search and update statistics, quotas, batch requests and the
//! controls a remote client is refused;
//! and the LDAP proxy in front of the domain controller (filtering, StartTLS, sealed binds passed through,
//! credential injection with Kerberos, a policy's rules inside batches), and the discovery of domain controllers.
//!
//! Skipped unless `IRONLDAP_TEST_SERVER` (`host` or `host:port`), `IRONLDAP_TEST_USER` (`DOMAIN\user`) and
//! `IRONLDAP_TEST_PASSWORD` are set. LDAPS uses port 636 of the same host (`IRONLDAP_TEST_LDAPS_PORT`), Kerberos
//! the KDC on port 88 of that host. The tests accept any server certificate. The SASL `EXTERNAL` test also
//! needs `IRONLDAP_TEST_CLIENT_CERT` and `IRONLDAP_TEST_CLIENT_KEY` (PEM, or the path of a PEM file): a
//! certificate the domain maps to the test user, such as one from the `User` template of an enterprise CA.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::{ConnectorError, Credentials, SaslMechanism, SspiPackage};
use ironldap_pdu::{Filter, SearchRequest, SearchScope};
use std::sync::Arc;

use ironldap_pdu::ad::DomainControllerFlags;
use ironldap_tokio::{
    Auth, Client, ClientCertificate, ClientConfig, DnsResolver, DomainControllerLocator, ReferralFollower, SearchItem,
    TlsMode,
};

struct Lab {
    host: String,
    port: u16,
    user: String,
    password: String,
}

fn lab() -> Option<Lab> {
    let server = std::env::var("IRONLDAP_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    let user = std::env::var("IRONLDAP_TEST_USER").ok().filter(|s| !s.is_empty())?;
    let password = std::env::var("IRONLDAP_TEST_PASSWORD").ok()?;
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port.parse().expect("IRONLDAP_TEST_SERVER port")),
        None => (server, 389),
    };
    Some(Lab {
        host,
        port,
        user,
        password,
    })
}

fn ldaps_port() -> u16 {
    std::env::var("IRONLDAP_TEST_LDAPS_PORT")
        .ok()
        .map_or(636, |p| p.parse().expect("IRONLDAP_TEST_LDAPS_PORT"))
}

fn ntlm(lab: &Lab) -> Auth {
    Auth::Sasl(Credentials::new(&lab.user, &lab.password).with_package(SspiPackage::Ntlm))
}

fn assert_identity(identity: &str, lab: &Lab) {
    assert!(
        identity.eq_ignore_ascii_case(&format!("u:{}", lab.user)),
        "the server identified another user"
    );
}

#[tokio::test]
async fn ntlm_sealed_paged_search() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();

    // Pages of 3 users, with "Who am I?" requests interleaved on the same connection.
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        "(objectClass=user)".parse::<Filter>().unwrap(),
    )
    .with_attributes(["sAMAccountName"]);
    let mut paged = client.search_paged(request, 3, Vec::new());
    let mut entries = 0;
    while let Some(item) = paged.next().await.unwrap() {
        if let SearchItem::Entry(entry) = item {
            assert!(entry.attribute("sAMAccountName").is_some());
            entries += 1;
            if entries % 3 == 1 {
                assert_identity(&client.who_am_i().await.unwrap(), &lab);
            }
        }
    }
    assert!(entries >= 3, "{entries} users");
    assert!(paged.pages() >= 2, "{} pages", paged.pages());

    // Concurrent requests from clones of the client.
    let results = concurrent_who_am_i(&client, &lab).await;
    assert_eq!(results, 8);
    client.unbind().unwrap();
}

async fn concurrent_who_am_i(client: &Client, lab: &Lab) -> usize {
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move { client.who_am_i().await })
        })
        .collect();
    let mut count = 0;
    for task in tasks {
        assert_identity(&task.await.unwrap().unwrap(), lab);
        count += 1;
    }
    count
}

#[tokio::test]
async fn kerberos_sealed() {
    for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
        kerberos(mechanism).await;
    }
}

async fn kerberos(mechanism: SaslMechanism) {
    let Some(lab) = lab() else {
        return;
    };
    let anonymous = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();

    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let credentials = Credentials::new(format!("{account}@{realm}"), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    let mut config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_auth(Auth::Sasl(credentials));
    config.sasl_mechanism = mechanism;
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

#[tokio::test]
async fn start_tls_simple_bind() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_tls(TlsMode::StartTls)
        .trust_server_certificate()
        .with_auth(Auth::Simple {
            name: lab.user.clone(),
            password: lab.password.clone(),
        });
    let client = Client::connect(&config).await.unwrap();
    assert!(client.is_tls() && !client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

#[tokio::test]
async fn ldaps_channel_binding() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host)
        .with_tls(TlsMode::Ldaps)
        .with_port(ldaps_port())
        .trust_server_certificate()
        .with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.is_tls() && !client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

/// A subtree search from the domain root finds the DNS zones only through the continuation references to the
/// application partitions; the follower reaches them. A DN outside the forest gets a referral.
#[tokio::test]
async fn referrals() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        "(objectClass=dnsZone)".parse::<Filter>().unwrap(),
    )
    .with_attributes(["name"]);

    let mut search = client.search(request.clone(), Vec::new()).await.unwrap();
    let (mut entries, mut references) = (0, Vec::new());
    while let Some(item) = search.next().await.unwrap() {
        match item {
            SearchItem::Entry(_) => entries += 1,
            SearchItem::Reference(urls) => references.extend(urls),
        }
    }
    assert!(!references.is_empty(), "no continuation reference");

    // The partitions' DNS names may not resolve here: connect to the test server for every host.
    let (host, port) = (lab.host.clone(), lab.port);
    let map = Arc::new(move |_: &str, _: u16| (host.clone(), port));
    let follower = ReferralFollower::new(config).with_address_map(map);
    let followed = follower.search(&client, request, Vec::new()).await.unwrap();
    assert!(followed.done.is_some());
    assert!(!followed.followed.is_empty());
    assert!(
        followed.entries.len() > entries,
        "following found {} zones, the plain search {entries}",
        followed.entries.len()
    );
    assert!(followed.entries.iter().any(|e| e.object_name.contains("DnsZones")));

    let outside = SearchRequest::new(
        "DC=ironldap-referral,DC=invalid",
        SearchScope::BaseObject,
        Filter::present("objectClass"),
    );
    let error = client
        .search(outside, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    let urls = error.referrals().expect("a referral");
    assert!(urls[0].contains("ironldap-referral.invalid"), "{urls:?}");
}

/// Binds again on open connections: NTLM, then Kerberos, then a wrong password, on a sealed connection; a simple
/// bind, then NTLM, on StartTLS.
#[tokio::test]
async fn rebind() {
    let Some(lab) = lab() else {
        return;
    };
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    assert!(!client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), "");
    let realm = client.root_dse().await.unwrap().kerberos_realm().unwrap();

    client.rebind(ntlm(&lab)).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);

    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let kerberos = Credentials::new(format!("{account}@{realm}"), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    client.rebind(Auth::Sasl(kerberos)).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);

    let wrong = Credentials::new(&lab.user, "not the password").with_package(SspiPackage::Ntlm);
    let error = client.rebind(Auth::Sasl(wrong)).await.unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ironldap_pdu::ResultCode::INVALID_CREDENTIALS),
        "{error}"
    );
    // The connection survives the failed bind, anonymous and without security layer.
    assert!(!client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), "");
    client.rebind(ntlm(&lab)).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();

    let config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_tls(TlsMode::StartTls)
        .trust_server_certificate()
        .with_auth(Auth::Simple {
            name: lab.user.clone(),
            password: lab.password.clone(),
        });
    let client = Client::connect(&config).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.rebind(Auth::Anonymous).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), "");
    client.rebind(ntlm(&lab)).await.unwrap();
    assert!(!client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

/// Sicily NTLM, sealed on LDAP.
#[tokio::test]
async fn sicily_sealed() {
    let Some(lab) = lab() else {
        return;
    };
    let credentials = Credentials::new(&lab.user, &lab.password).with_package(SspiPackage::Ntlm);
    let config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_auth(Auth::Sicily(credentials));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

fn pem_env(name: &str) -> Option<Vec<u8>> {
    let value = std::env::var(name).ok().filter(|v| !v.is_empty())?;
    if value.starts_with("-----BEGIN") {
        Some(value.into_bytes())
    } else {
        Some(std::fs::read(&value).expect(name))
    }
}

/// SASL `EXTERNAL` over StartTLS and LDAPS with a client certificate.
#[tokio::test]
async fn external_client_certificate() {
    let Some(lab) = lab() else {
        return;
    };
    let (Some(certificates), Some(private_key)) = (
        pem_env("IRONLDAP_TEST_CLIENT_CERT"),
        pem_env("IRONLDAP_TEST_CLIENT_KEY"),
    ) else {
        return;
    };
    let config_for = |tls: TlsMode, port: u16| {
        let mut config = ClientConfig::new(&lab.host)
            .with_port(port)
            .with_tls(tls)
            .trust_server_certificate()
            .with_auth(Auth::External { authorization_id: None });
        config.tls_options.client_certificate = Some(ClientCertificate {
            certificates: certificates.clone(),
            private_key: private_key.clone(),
        });
        config
    };

    let client = Client::connect(&config_for(TlsMode::StartTls, lab.port)).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();

    // On LDAPS, Active Directory refuses the EXTERNAL bind; the handshake binds the connection when the DC maps
    // the certificate there, and the connection fails otherwise (never silently anonymous).
    match Client::connect(&config_for(TlsMode::Ldaps, ldaps_port())).await {
        Ok(client) => {
            assert_identity(&client.who_am_i().await.unwrap(), &lab);
            client.unbind().unwrap();
        }
        Err(error) => assert_eq!(
            error.result_code(),
            Some(ironldap_pdu::ResultCode::AUTH_METHOD_NOT_SUPPORTED),
            "{error}"
        ),
    }

    // Without TLS, the bind is refused before anything is sent.
    let config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_auth(Auth::External { authorization_id: None });
    assert!(matches!(
        Client::connect(&config).await,
        Err(ironldap_tokio::Error::Config(_))
    ));
}

/// The system SSPI library (Windows) through the client, in clear with the security layer, and over StartTLS and LDAPS with a
/// channel binding: `GSS-SPNEGO` and Sicily, and Kerberos with `GSSAPI`, whose user name has the realm, as a machine
/// outside the domain finds the KDC with it. Also as the current user when `IRONLDAP_TEST_CURRENT_USER` is set and that is
/// the test user, as after `runas /netonly`.
#[cfg(windows)]
#[tokio::test]
async fn system_sspi() {
    let Some(lab) = lab() else {
        return;
    };
    let account =
        |user: &str| Credentials::new(user, &lab.password).with_backend(ironldap_connector::SspiBackend::System);
    let (_, name) = lab.user.split_once('\\').expect("DOMAIN\\user");
    let (_, realm) = lab.host.split_once('.').expect("the full name of the server");
    let mut all = vec![(account(&lab.user), account(&format!("{name}@{realm}")))];
    if std::env::var("IRONLDAP_TEST_CURRENT_USER").is_ok_and(|v| !v.is_empty() && v != "0") {
        all.push((Credentials::current_user(), Credentials::current_user()));
    }
    for (credentials, kerberos) in all {
        for (tls, port) in [
            (TlsMode::None, lab.port),
            (TlsMode::StartTls, lab.port),
            (TlsMode::Ldaps, ldaps_port()),
        ] {
            let mut config = ClientConfig::new(&lab.host).with_port(port).with_tls(tls);
            config.tls_options.trust_server_certificate = true;
            let check = async |client: &Client| {
                assert_eq!(client.has_sasl_layer(), tls == TlsMode::None);
                assert_identity(&client.who_am_i().await.unwrap(), &lab);
            };
            let client = Client::connect(&config.clone().with_auth(Auth::Sasl(credentials.clone())))
                .await
                .unwrap();
            check(&client).await;
            client.rebind(Auth::Sicily(credentials.clone())).await.unwrap();
            check(&client).await;
            client.unbind().unwrap();

            config.sasl_mechanism = SaslMechanism::Gssapi;
            let client = Client::connect(&config.with_auth(Auth::Sasl(kerberos.clone())))
                .await
                .unwrap();
            check(&client).await;
            client.unbind().unwrap();
        }
    }
}

/// Ranged retrieval: the members of `CN=Users,CN=Builtin` in ranges of 1 and 2 values match a plain read.
#[tokio::test]
async fn ranged_values() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let group = format!("CN=Users,CN=Builtin,{base}");

    let mut all = client.read_all_values(&group, "member", None).await.unwrap();
    assert!(all.len() >= 2, "the group needs two members for this test");
    all.sort();
    for page in [1, 2] {
        let mut ranged = client.read_all_values(&group, "member", Some(page)).await.unwrap();
        ranged.sort();
        assert_eq!(ranged, all, "pages of {page}");
    }
    assert!(
        client
            .read_all_values(&group, "mail", Some(1))
            .await
            .unwrap()
            .is_empty()
    );
    client.unbind().unwrap();
}

/// Creates a disabled user, resets its password and enables it as the test user, then binds as the new user
/// and changes its own password, over sealed NTLM connections; deletes the user whatever happens. Needs a test
/// user that may create users in `CN=Users`.
#[tokio::test]
async fn passwords() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let admin = Client::connect(&config).await.unwrap();
    let base = admin.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let account = format!("ildap{}", stamp % 1_000_000_000);
    let dn = format!("CN={account},CN=Users,{base}");
    // Long, with every character class, so that the domain's complexity policy takes them.
    let first = format!("Ir0n-{stamp:x}-a!");
    let second = format!("Ir0n-{stamp:x}-b?");
    let domain = lab.user.split_once('\\').map_or("", |(domain, _)| domain).to_owned();

    let add = ironldap_pdu::AddRequest {
        entry: dn.clone(),
        attributes: vec![
            ironldap_pdu::PartialAttribute::new("objectClass", ["user"]),
            ironldap_pdu::PartialAttribute::new("sAMAccountName", [account.as_str()]),
            // A normal account, disabled until it has a password.
            ironldap_pdu::PartialAttribute::new("userAccountControl", ["514"]),
        ],
    };
    admin.add(add, Vec::new()).await.unwrap();
    let outcome = async {
        admin.reset_password(&dn, &first).await?;
        let enable = ironldap_pdu::ModifyRequest {
            object: dn.clone(),
            changes: vec![ironldap_pdu::Change::new(
                ironldap_pdu::ModifyOperation::Replace,
                ironldap_pdu::PartialAttribute::new("userAccountControl", ["512"]),
            )],
        };
        admin.modify(enable, Vec::new()).await?;

        let as_user = |password: &str| {
            let credentials =
                Credentials::new(format!("{domain}\\{account}"), password).with_package(SspiPackage::Ntlm);
            ClientConfig::new(&lab.host)
                .with_port(lab.port)
                .with_auth(Auth::Sasl(credentials))
        };
        let user = Client::connect(&as_user(&first)).await?;
        let identity = user.who_am_i().await?;
        assert!(
            identity.to_ascii_lowercase().ends_with(&account),
            "the new user is not bound"
        );
        // A wrong old password is a constraint violation.
        match user.change_password(&dn, "not-the-password", &second).await {
            Err(ironldap_tokio::Error::Operation { result, .. }) => {
                assert_eq!(result.result_code, ironldap_pdu::ResultCode::CONSTRAINT_VIOLATION);
            }
            other => panic!("a wrong old password: {other:?}"),
        }
        user.change_password(&dn, &first, &second).await?;
        user.unbind()?;
        assert!(
            Client::connect(&as_user(&first)).await.is_err(),
            "the old password still works"
        );
        Client::connect(&as_user(&second)).await?.unbind()?;
        ironldap_tokio::Result::Ok(())
    }
    .await;
    admin.delete(&dn, Vec::new()).await.unwrap();
    admin.unbind().unwrap();
    outcome.unwrap();
}

/// Passwords set with other things on a domain controller: in the add of an enabled account, in a modify that also
/// changes another attribute, and in a batch, over a sealed NTLM connection; none reads back.
#[tokio::test]
async fn passwords_with_other_changes() {
    use ironldap_pdu::ad::{UNICODE_PWD, encode_unicode_pwd};
    use ironldap_pdu::{AddRequest, Change, ModifyOperation, ModifyRequest, PartialAttribute, ProtocolOp};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let admin = Client::connect(&config).await.unwrap();
    let base = admin.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let account = format!("ildpa{}", stamp % 1_000_000_000);
    let dn = format!("CN={account},CN=Users,{base}");
    let domain = lab.user.split_once('\\').map_or("", |(domain, _)| domain).to_owned();
    let password = |n: u32| format!("Ir0n-{stamp:x}-{n}!");
    let pwd = |n: u32| PartialAttribute::new(UNICODE_PWD, [encode_unicode_pwd(&password(n))]);
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", [account.as_str()]),
            PartialAttribute::new("userAccountControl", ["512"]),
            pwd(1),
        ],
    };
    let modify = |n: u32| ModifyRequest {
        object: dn.clone(),
        changes: vec![
            Change::new(ModifyOperation::Replace, pwd(n)),
            Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", [n.to_string()]),
            ),
        ],
    };
    admin.add(add, Vec::new()).await.unwrap();
    let outcome = async {
        let binds = |n: u32| {
            let credentials =
                Credentials::new(format!("{domain}\\{account}"), password(n)).with_package(SspiPackage::Ntlm);
            let config = ClientConfig::new(&lab.host)
                .with_port(lab.port)
                .with_auth(Auth::Sasl(credentials));
            async move { Client::connect(&config).await?.unbind() }
        };
        binds(1).await?;
        admin.modify(modify(2), Vec::new()).await?;
        binds(2).await?;
        let batch = admin
            .batch(vec![(ProtocolOp::ModifyRequest(modify(3)), Vec::new())])
            .await?;
        let failure = batch.failure().map(|(_, result)| result.clone());
        assert!(failure.is_none(), "{failure:?}");
        binds(3).await?;
        let request = SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default())
            .with_attributes(["description", UNICODE_PWD]);
        admin.search(request, Vec::new()).await?.collect().await
    }
    .await;
    admin.delete(&dn, Vec::new()).await.unwrap();
    admin.unbind().unwrap();
    let (entries, _) = outcome.unwrap();
    assert_eq!(
        entries[0].attribute("description").unwrap().first_value(),
        Some(&b"3"[..])
    );
    assert!(entries[0].attribute(UNICODE_PWD).is_none());
}

/// DirSync on a domain controller, against a user the test creates and deletes: after a synchronization, the
/// creation, a change of one attribute and the deletion each come back, the change as that attribute only and
/// the deletion as a tombstone. Every check runs after the user is deleted.
#[tokio::test]
async fn dirsync() {
    use ironldap_pdu::ad::DirSyncFlags;

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    // Every DirSync round until the server has no more: the entries and the last cookie.
    let sync = |cookie: Vec<u8>, attributes: &'static [&'static str]| {
        let request = SearchRequest::new(
            &base,
            SearchScope::WholeSubtree,
            "(objectClass=user)".parse::<Filter>().unwrap(),
        )
        .with_attributes(attributes.iter().copied());
        client.dirsync(request, DirSyncFlags::empty(), cookie)
    };
    let (_, start) = sync(Vec::new(), &["description"]).await.unwrap();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let account = format!("ildsync{}", stamp % 1_000_000_000);
    let dn = format!("CN={account},CN=Users,{base}");
    let add = ironldap_pdu::AddRequest {
        entry: dn.clone(),
        attributes: vec![
            ironldap_pdu::PartialAttribute::new("objectClass", ["user"]),
            ironldap_pdu::PartialAttribute::new("sAMAccountName", [account.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let outcome = async {
        // Asking for description only, the creation (no description) is not a change; asking for every
        // attribute, it is.
        let (only_description, _) = sync(start.clone(), &["description"]).await?;
        let (every_attribute, _) = sync(start.clone(), &[]).await?;
        let modify = ironldap_pdu::ModifyRequest {
            object: dn.clone(),
            changes: vec![ironldap_pdu::Change::new(
                ironldap_pdu::ModifyOperation::Replace,
                ironldap_pdu::PartialAttribute::new("description", ["changed by ironldap"]),
            )],
        };
        let (_, before_change) = sync(start.clone(), &["description"]).await?;
        client.modify(modify, Vec::new()).await?;
        let (changed, after_change) = sync(before_change, &["description"]).await?;
        ironldap_tokio::Result::Ok((only_description, every_attribute, changed, after_change))
    }
    .await;
    client.delete(&dn, Vec::new()).await.unwrap();
    let (only_description, every_attribute, changed, after_change) = outcome.unwrap();
    let (deleted, _) = sync(after_change, &[]).await.unwrap();
    client.unbind().unwrap();

    let is_user = |e: &&ironldap_pdu::SearchResultEntry| e.object_name.eq_ignore_ascii_case(&dn);
    assert!(
        !only_description.iter().any(|e| is_user(&e)),
        "a creation without the asked attribute"
    );
    let created = every_attribute.iter().find(is_user).expect("the creation");
    assert!(created.attribute("sAMAccountName").is_some());
    let changed = changed.iter().find(is_user).expect("the change");
    assert_eq!(
        changed.attribute("description").unwrap().values,
        [b"changed by ironldap".to_vec()]
    );
    assert!(
        changed.attribute("sAMAccountName").is_none(),
        "an attribute that did not change"
    );
    let tombstone = deleted
        .iter()
        .find(|e| e.attribute("isDeleted").is_some() && e.object_name.contains(&account))
        .expect("a tombstone of the deleted user");
    assert_eq!(tombstone.attribute("isDeleted").unwrap().values, [b"TRUE".to_vec()]);
    // Under its deleted name.
    let deleted_name = format!("CN={account}\\0ADEL:");
    assert!(
        tombstone.object_name.starts_with(&deleted_name) && tombstone.object_name.contains(",CN=Deleted Objects,"),
        "{}",
        tombstone.object_name
    );
}

/// DirSync with `LDAP_DIRSYNC_INCREMENTAL_VALUES` on a domain controller: adding and removing a member of a
/// group the test creates (and deletes) comes back as the changed `member` value only, the added one as
/// `member;range=1-1` and the removed one as `member;range=0-0`, next to the `objectGUID` a domain controller
/// always adds. Every check runs after the group is deleted.
#[tokio::test]
async fn dirsync_incremental_values() {
    use ironldap_pdu::ad::DirSyncFlags;

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        format!("(sAMAccountName={account})").parse::<Filter>().unwrap(),
    )
    .with_attributes(["1.1"]);
    let (users, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let member = users[0].object_name.clone();

    let sync = |cookie: Vec<u8>| {
        let request = SearchRequest::new(
            &base,
            SearchScope::WholeSubtree,
            "(objectClass=group)".parse::<Filter>().unwrap(),
        )
        .with_attributes(["member"]);
        client.dirsync(request, DirSyncFlags::INCREMENTAL_VALUES, cookie)
    };
    let (_, start) = sync(Vec::new()).await.unwrap();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildgrp{}", stamp % 1_000_000_000);
    let dn = format!("CN={name},CN=Users,{base}");
    let add = ironldap_pdu::AddRequest {
        entry: dn.clone(),
        attributes: vec![
            ironldap_pdu::PartialAttribute::new("objectClass", ["group"]),
            ironldap_pdu::PartialAttribute::new("sAMAccountName", [name.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let change = |operation| ironldap_pdu::ModifyRequest {
        object: dn.clone(),
        changes: vec![ironldap_pdu::Change::new(
            operation,
            ironldap_pdu::PartialAttribute::new("member", [member.as_str()]),
        )],
    };
    let outcome = async {
        let (_, cookie) = sync(start).await?;
        client
            .modify(change(ironldap_pdu::ModifyOperation::Add), Vec::new())
            .await?;
        let (added, cookie) = sync(cookie).await?;
        client
            .modify(change(ironldap_pdu::ModifyOperation::Delete), Vec::new())
            .await?;
        let (removed, _) = sync(cookie).await?;
        ironldap_tokio::Result::Ok((added, removed))
    }
    .await;
    client.delete(&dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();
    let (added, removed) = outcome.unwrap();

    // The group's attributes besides objectGUID, which a domain controller always adds.
    let group = |entries: &[ironldap_pdu::SearchResultEntry]| -> Vec<(String, Vec<Vec<u8>>)> {
        let entry = entries
            .iter()
            .find(|e| e.object_name.eq_ignore_ascii_case(&dn))
            .unwrap();
        assert!(entry.attribute("objectGUID").is_some());
        entry
            .attributes
            .iter()
            .filter(|a| !a.attr_type.eq_ignore_ascii_case("objectGUID"))
            .map(|a| (a.attr_type.to_ascii_lowercase(), a.values.clone()))
            .collect()
    };
    let member = member.into_bytes();
    assert_eq!(
        group(&added),
        [(String::from("member;range=1-1"), vec![member.clone()])]
    );
    assert_eq!(group(&removed), [(String::from("member;range=0-0"), vec![member])]);
}

/// An attribute scoped query (`LDAP_SERVER_ASQ_OID`) on a domain controller, on a group the test creates (and
/// deletes) with the test user as its member: a base search of the group with `member` returns the member's
/// entry, filtered by the search's filter. A critical ASQ with another scope, or on an attribute that is not
/// DN-valued, fails the whole search with `unavailableCriticalExtension` and no ASQ response control. Every
/// check runs after the group is deleted.
#[tokio::test]
async fn attribute_scoped_query() {
    use ironldap_pdu::ad::{Asq, AsqResponse};
    use ironldap_pdu::{Control, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        format!("(sAMAccountName={account})").parse::<Filter>().unwrap(),
    )
    .with_attributes(["1.1"]);
    let (users, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let member = users[0].object_name.clone();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildasq{}", stamp % 1_000_000_000);
    let dn = format!("CN={name},CN=Users,{base}");
    let add = ironldap_pdu::AddRequest {
        entry: dn.clone(),
        attributes: vec![
            ironldap_pdu::PartialAttribute::new("objectClass", ["group"]),
            ironldap_pdu::PartialAttribute::new("sAMAccountName", [name.as_str()]),
            ironldap_pdu::PartialAttribute::new("description", ["ironldap ASQ test"]),
            ironldap_pdu::PartialAttribute::new("member", [member.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    // A query: its entries' DNs and the ASQ response, or the result code and the controls of its failure.
    type Outcome = Result<(Vec<String>, Option<AsqResponse>), (ResultCode, Option<AsqResponse>)>;
    let query = |scope: SearchScope, filter: &str, attribute: &str, critical: bool| {
        let request = SearchRequest::new(&dn, scope, filter.parse::<Filter>().unwrap()).with_attributes(["1.1"]);
        let control = Control::from_value(
            &Asq {
                source_attribute: attribute.to_owned(),
            },
            critical,
        )
        .unwrap();
        let client = client.clone();
        async move {
            let outcome: Outcome = match client.search(request, vec![control]).await {
                Ok(search) => match search.collect().await {
                    Ok((entries, done)) => Ok((
                        entries.into_iter().map(|e| e.object_name).collect(),
                        ironldap_pdu::find_control(&done.controls).unwrap(),
                    )),
                    Err(ironldap_tokio::Error::Operation { result, controls, .. }) => {
                        Err((result.result_code, ironldap_pdu::find_control(&controls).unwrap()))
                    }
                    Err(error) => panic!("{error}"),
                },
                Err(error) => panic!("{error}"),
            };
            outcome
        }
    };
    let members = query(SearchScope::BaseObject, "(objectClass=*)", "member", true).await;
    let filtered = query(SearchScope::BaseObject, "(cn=ironldap-nobody)", "member", true).await;
    let one_level = query(SearchScope::SingleLevel, "(objectClass=*)", "member", true).await;
    let not_dn = query(SearchScope::BaseObject, "(objectClass=*)", "description", true).await;
    let not_dn_optional = query(SearchScope::BaseObject, "(objectClass=*)", "description", false).await;
    let one_level_optional = query(SearchScope::SingleLevel, "(objectClass=*)", "member", false).await;
    client.delete(&dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();

    let success = Some(AsqResponse {
        result: ResultCode::SUCCESS,
    });
    assert_eq!(members, Ok((vec![member], success)));
    assert_eq!(filtered, Ok((Vec::new(), success)));
    let refused = |code| {
        Err((
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
            Some(AsqResponse { result: code }),
        ))
    };
    assert_eq!(one_level, refused(ResultCode::UNWILLING_TO_PERFORM));
    assert_eq!(not_dn, refused(ResultCode::INVALID_ATTRIBUTE_SYNTAX));
    assert_eq!(
        not_dn_optional,
        refused(ResultCode::INVALID_ATTRIBUTE_SYNTAX),
        "not DN-valued, not critical"
    );
    assert_eq!(
        one_level_optional,
        refused(ResultCode::UNWILLING_TO_PERFORM),
        "one level, not critical"
    );
}

/// The extended DN control (`LDAP_SERVER_EXTENDED_DN_OID`) on a domain controller: the entry's DN comes back as
/// `<GUID=…>;<SID=…>;dn` built from its `objectGUID` and `objectSid` (as strings or in hexadecimal), without
/// the SID for an object that has none, and so do the values of DN-valued attributes, as in the `member` of a
/// group the test creates and deletes. Every check runs after the group is deleted.
#[tokio::test]
async fn extended_dn() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{ExtendedDn, ExtendedDnFormat, extended_dn};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    // A search with the extended DN control: the entries' names and attributes.
    let search = |dn: String, scope: SearchScope, filter: String, attributes: &'static [&'static str], format| {
        let client = client.clone();
        async move {
            let request = SearchRequest::new(&dn, scope, filter.parse::<Filter>().unwrap())
                .with_attributes(attributes.iter().copied());
            let control = Control::from_value(&ExtendedDn { format }, false).unwrap();
            let (entries, _) = client.search(request, vec![control]).await?.collect().await?;
            ironldap_tokio::Result::Ok(entries)
        }
    };
    let ids = ["objectGUID", "objectSid"].as_slice();
    let plain = |format| {
        search(
            base.clone(),
            SearchScope::WholeSubtree,
            format!("(sAMAccountName={account})"),
            ids,
            format,
        )
    };
    let users = [
        plain(Some(ExtendedDnFormat::String)).await.unwrap(),
        plain(None).await.unwrap(),
    ];
    let container = search(
        format!("CN=Users,{base}"),
        SearchScope::BaseObject,
        String::from("(objectClass=*)"),
        ids,
        Some(ExtendedDnFormat::String),
    )
    .await
    .unwrap();

    let user = &users[0][0];
    let dn = user.object_name.rsplit(">;").next().unwrap().to_owned();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildxdn{}", stamp % 1_000_000_000);
    let group_dn = format!("CN={name},CN=Users,{base}");
    let add = ironldap_pdu::AddRequest {
        entry: group_dn.clone(),
        attributes: vec![
            ironldap_pdu::PartialAttribute::new("objectClass", ["group"]),
            ironldap_pdu::PartialAttribute::new("sAMAccountName", [name.as_str()]),
            ironldap_pdu::PartialAttribute::new("member", [dn.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let group = search(
        group_dn.clone(),
        SearchScope::BaseObject,
        String::from("(objectClass=*)"),
        &["member", "objectGUID", "objectSid"],
        Some(ExtendedDnFormat::String),
    )
    .await;
    client.delete(&group_dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();
    let group = group.unwrap();

    let id = |entry: &ironldap_pdu::SearchResultEntry, name: &str| entry.attribute(name).map(|a| a.values[0].clone());
    for (entries, format) in users.iter().zip([ExtendedDnFormat::String, ExtendedDnFormat::Hex]) {
        let entry = &entries[0];
        let (guid, sid) = (id(entry, "objectGUID"), id(entry, "objectSid"));
        assert!(guid.is_some() && sid.is_some());
        assert_eq!(
            entry.object_name,
            extended_dn(format, guid.as_deref(), sid.as_deref(), &dn)
        );
    }
    let container = &container[0];
    assert!(container.attribute("objectSid").is_none());
    assert_eq!(
        container.object_name,
        extended_dn(
            ExtendedDnFormat::String,
            id(container, "objectGUID").as_deref(),
            None,
            &format!("CN=Users,{base}")
        )
    );
    let group = &group[0];
    assert_eq!(
        group.attribute("member").unwrap().values,
        [user.object_name.clone().into_bytes()]
    );
    assert!(group.object_name.starts_with("<GUID=") && group.object_name.contains(">;<SID=S-1-5-21-"));
}

/// The tree delete control (`LDAP_SERVER_TREE_DELETE_OID`) on a domain controller, on an organizational unit the
/// test creates with a user and a nested unit: deleting the unit fails with `notAllowedOnNonLeaf`, and
/// succeeds with the control, which removes the whole subtree.
#[tokio::test]
async fn tree_delete() {
    use ironldap_pdu::ad::TreeDelete;
    use ironldap_pdu::{AddRequest, Control, PartialAttribute, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildtree{}", stamp % 1_000_000_000);
    let unit = format!("OU={name},{base}");
    let nested = format!("OU=Nested,{unit}");
    let user = format!("CN={name},{nested}");
    let entries = [
        (unit.clone(), "organizationalUnit"),
        (nested.clone(), "organizationalUnit"),
        (user.clone(), "user"),
    ];
    for (dn, class) in &entries {
        let mut attributes = vec![PartialAttribute::new("objectClass", [*class])];
        if *class == "user" {
            attributes.push(PartialAttribute::new("sAMAccountName", [name.as_str()]));
        }
        let add = AddRequest {
            entry: dn.clone(),
            attributes,
        };
        client.add(add, Vec::new()).await.unwrap();
    }
    let plain = client.delete(&unit, Vec::new()).await.map(|_| ());
    let control = Control::from_value(&TreeDelete, true).unwrap();
    let tree = client.delete(&unit, vec![control]).await.map(|_| ());
    // Whatever happened, nothing stays behind.
    if tree.is_err() {
        for (dn, _) in entries.iter().rev() {
            let _ = client.delete(dn, Vec::new()).await;
        }
    }
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        format!("(|(ou={name})(cn={name}))").parse::<Filter>().unwrap(),
    )
    .with_attributes(["1.1"]);
    let (left, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    client.unbind().unwrap();

    assert_eq!(
        plain.unwrap_err().result_code(),
        Some(ResultCode::NOT_ALLOWED_ON_NON_LEAF)
    );
    tree.unwrap();
    assert!(left.is_empty());
}

/// Deleted objects on a domain controller, with a user the test creates: after its deletion a search finds it
/// only with `LDAP_SERVER_SHOW_DELETED`, under `CN=Deleted Objects` with `isDeleted: TRUE` and an RDN that
/// ends in `\0ADEL:` and its GUID; a modify with the control that removes `isDeleted` and sets
/// `distinguishedName` restores it ([MS-ADTS] 3.1.1.5.3.7), and the test then deletes it for good.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn deleted_objects() {
    use ironldap_pdu::ad::{ShowDeleted, guid_string};
    use ironldap_pdu::{AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildundel{}", stamp % 1_000_000_000);
    let dn = format!("CN={name},CN=Users,{base}");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", [name.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let show_deleted = || vec![Control::from_value(&ShowDeleted, true).unwrap()];
    // The entries whose sAMAccountName is the user's, with their DN, isDeleted and objectGUID.
    let find = |controls: Vec<Control>| {
        let request = SearchRequest::new(
            &base,
            SearchScope::WholeSubtree,
            format!("(sAMAccountName={name})").parse::<Filter>().unwrap(),
        )
        .with_attributes(["isDeleted", "objectGUID"]);
        let client = client.clone();
        async move {
            let (entries, _) = client.search(request, controls).await?.collect().await?;
            ironldap_tokio::Result::Ok(entries)
        }
    };
    let created = find(Vec::new()).await.unwrap();
    client.delete(&dn, Vec::new()).await.unwrap();
    let outcome = async {
        let hidden = find(Vec::new()).await?;
        let shown = find(show_deleted()).await?;
        let deleted_dn = shown.first().map(|e| e.object_name.clone()).unwrap_or_default();
        let restore = ModifyRequest {
            object: deleted_dn,
            changes: vec![
                Change::new(
                    ModifyOperation::Delete,
                    PartialAttribute::new("isDeleted", Vec::<Vec<u8>>::new()),
                ),
                Change::new(
                    ModifyOperation::Replace,
                    PartialAttribute::new("distinguishedName", [dn.as_str()]),
                ),
            ],
        };
        client.modify(restore, show_deleted()).await?;
        let restored = find(Vec::new()).await?;
        ironldap_tokio::Result::Ok((hidden, shown, restored))
    }
    .await;
    let _ = client.delete(&dn, Vec::new()).await;
    let after = find(Vec::new()).await.unwrap();
    client.unbind().unwrap();

    let (hidden, shown, restored) = outcome.unwrap();
    assert!(hidden.is_empty());
    let guid = created[0].attribute("objectGUID").unwrap().values[0].clone();
    let tombstone = &shown[0];
    let expected = format!(
        "CN={name}\\0ADEL:{},CN=Deleted Objects,{base}",
        guid_string(&guid).unwrap()
    );
    assert!(
        tombstone.object_name.eq_ignore_ascii_case(&expected),
        "{}",
        tombstone.object_name
    );
    assert_eq!(tombstone.attribute("isDeleted").unwrap().values, [b"TRUE".to_vec()]);
    assert_eq!(restored.len(), 1);
    assert!(restored[0].object_name.eq_ignore_ascii_case(&dn));
    assert_eq!(restored[0].attribute("objectGUID").unwrap().values[0], guid);
    assert!(after.is_empty());
}

/// The permissive modify control (`LDAP_SERVER_PERMISSIVE_MODIFY_OID`) on a domain controller, on a user the
/// test creates and deletes: adding a value the attribute has fails with `attributeOrValueExists`, and deleting
/// one it lacks with `noSuchAttribute`, unless the control is there, which makes both succeed. Every check
/// runs after the user is deleted.
#[tokio::test]
async fn permissive_modify() {
    use ironldap_pdu::ad::PermissiveModify;
    use ironldap_pdu::{AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildperm{}", stamp % 1_000_000_000);
    let dn = format!("CN={name},CN=Users,{base}");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", [name.as_str()]),
            PartialAttribute::new("otherTelephone", ["111"]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let change = |operation, value: &str| ModifyRequest {
        object: dn.clone(),
        changes: vec![Change::new(operation, PartialAttribute::new("otherTelephone", [value]))],
    };
    let permissive = || vec![Control::from_value(&PermissiveModify, false).unwrap()];
    let code = |result: ironldap_tokio::Result<ironldap_tokio::Response>| match result {
        Ok(_) => ResultCode::SUCCESS,
        Err(error) => error.result_code().unwrap_or(ResultCode::OTHER),
    };
    let codes = [
        code(client.modify(change(ModifyOperation::Add, "111"), Vec::new()).await),
        code(client.modify(change(ModifyOperation::Delete, "999"), Vec::new()).await),
        code(client.modify(change(ModifyOperation::Add, "111"), permissive()).await),
        code(
            client
                .modify(change(ModifyOperation::Delete, "999"), permissive())
                .await,
        ),
    ];
    let request =
        SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default()).with_attributes(["otherTelephone"]);
    let entry = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .map(|(e, _)| e);
    client.delete(&dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();

    assert_eq!(
        codes,
        [
            ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
            ResultCode::NO_SUCH_ATTRIBUTE,
            ResultCode::SUCCESS,
            ResultCode::SUCCESS
        ]
    );
    let entry = entry.unwrap();
    assert_eq!(entry[0].attribute("otherTelephone").unwrap().values, [b"111".to_vec()]);
}

/// Change notifications (`LDAP_SERVER_NOTIFICATION_OID`) on a domain controller, under an organizational unit
/// the test creates and deletes: a one-level search with the control sends nothing at first, then the entry of
/// a user added under the unit and again when the user changes, with the attributes asked for; a filter other
/// than `(objectClass=*)` is refused with `unwillingToPerform`. Every check runs after the unit is deleted.
#[tokio::test]
async fn change_notifications() {
    use std::time::Duration;

    use ironldap_pdu::ad::{Notification, TreeDelete};
    use ironldap_pdu::{
        AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode, SearchResultEntry,
    };

    /// The next entry of a notification search, within 10 seconds.
    async fn next(search: &mut ironldap_tokio::Search) -> Option<SearchResultEntry> {
        match tokio::time::timeout(Duration::from_secs(10), search.next()).await {
            Ok(Ok(Some(SearchItem::Entry(entry)))) => Some(entry),
            _ => None,
        }
    }

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let watcher = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildnotif{}", stamp % 1_000_000_000);
    let unit = format!("OU={name},{base}");
    let user = format!("CN={name},{unit}");
    let add = AddRequest {
        entry: unit.clone(),
        attributes: vec![PartialAttribute::new("objectClass", ["organizationalUnit"])],
    };
    client.add(add, Vec::new()).await.unwrap();
    let notification = || vec![Control::from_value(&Notification, true).unwrap()];
    let watch = |filter: &str| {
        SearchRequest::new(&unit, SearchScope::SingleLevel, filter.parse::<Filter>().unwrap())
            .with_attributes(["description"])
    };
    let outcome = async {
        // A filter other than (objectClass=*).
        let refused = match watcher.search(watch("(cn=*)"), notification()).await {
            Ok(search) => search.collect().await.err().and_then(|e| e.result_code()),
            Err(error) => error.result_code(),
        };
        let mut search = watcher.search(watch("(objectClass=*)"), notification()).await?;
        let quiet = tokio::time::timeout(Duration::from_millis(500), search.next())
            .await
            .is_err();
        let add = AddRequest {
            entry: user.clone(),
            attributes: vec![
                PartialAttribute::new("objectClass", ["user"]),
                PartialAttribute::new("sAMAccountName", [name.as_str()]),
            ],
        };
        client.add(add, Vec::new()).await?;
        let added = next(&mut search).await;
        let modify = ModifyRequest {
            object: user.clone(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", ["notified"]),
            )],
        };
        client.modify(modify, Vec::new()).await?;
        // The user may change more than once while it is created; the description comes with the last one.
        let mut changed: Option<SearchResultEntry> = None;
        while changed.as_ref().is_none_or(|e| e.attribute("description").is_none()) {
            match next(&mut search).await {
                Some(entry) => changed = Some(entry),
                None => break,
            }
        }
        drop(search);
        ironldap_tokio::Result::Ok((refused, quiet, added, changed))
    }
    .await;
    let tree = vec![Control::from_value(&TreeDelete, true).unwrap()];
    client.delete(&unit, tree).await.unwrap();
    client.unbind().unwrap();
    watcher.unbind().unwrap();

    let (refused, quiet, added, changed) = outcome.unwrap();
    assert_eq!(refused, Some(ResultCode::UNWILLING_TO_PERFORM));
    assert!(quiet, "a notification before any change");
    let added = added.expect("a notification of the new user");
    assert!(added.object_name.eq_ignore_ascii_case(&user));
    let changed = changed.expect("a notification of the change");
    assert!(changed.object_name.eq_ignore_ascii_case(&user));
    assert_eq!(changed.attribute("description").unwrap().values, [b"notified".to_vec()]);
}

/// The global catalog of the domain controller (port 3268): its rootDSE says it is ready, a subtree search
/// from the empty base finds the test user (port 389 refuses that base with `noSuchObject`), and the entry
/// carries only the partial attribute set: `badPwdCount`, which is not replicated, is there on port 389 only.
#[tokio::test]
async fn global_catalog() {
    use ironldap_pdu::ResultCode;

    let Some(lab) = lab() else {
        return;
    };
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    let request = |base: &str| {
        SearchRequest::new(
            base,
            SearchScope::WholeSubtree,
            format!("(sAMAccountName={account})").parse::<Filter>().unwrap(),
        )
        .with_attributes(["sAMAccountName", "badPwdCount"])
    };
    let directory = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let catalog = Client::connect(&ClientConfig::new(&lab.host).with_port(3268).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = directory.root_dse().await.unwrap().default_naming_context.unwrap();
    let ready = catalog
        .search(SearchRequest::root_dse(["isGlobalCatalogReady"]), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap()
        .0;
    let refused = directory
        .search(request(""), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    let (from_directory, _) = directory
        .search(request(&base), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let (from_catalog, _) = catalog
        .search(request(""), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    directory.unbind().unwrap();
    catalog.unbind().unwrap();

    assert_eq!(
        ready[0].attribute("isGlobalCatalogReady").unwrap().values,
        [b"TRUE".to_vec()]
    );
    assert_eq!(refused.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    assert_eq!(from_catalog.len(), 1);
    assert!(
        from_catalog[0]
            .object_name
            .eq_ignore_ascii_case(&from_directory[0].object_name)
    );
    assert!(from_directory[0].attribute("badPwdCount").is_some());
    assert!(from_catalog[0].attribute("badPwdCount").is_none());
}

/// Search scoping on a domain controller: a subtree search of the domain returns continuation references to
/// the other naming contexts, which `LDAP_SERVER_DOMAIN_SCOPE_OID` and the domain scope flag of
/// `LDAP_SERVER_SEARCH_OPTIONS_OID` suppress; a subtree search from the empty base fails with `noSuchObject`
/// on port 389, unless the phantom root flag asks for every naming context, where it finds the test user.
#[tokio::test]
async fn search_scoping() {
    use ironldap_pdu::ad::{DomainScope, SearchOptions, SearchOptionsFlags};
    use ironldap_pdu::{Control, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let user = |base: &str| {
        SearchRequest::new(
            base,
            SearchScope::WholeSubtree,
            format!("(sAMAccountName={account})").parse::<Filter>().unwrap(),
        )
        .with_attributes(["1.1"])
    };
    let options = |flags| vec![Control::from_value(&SearchOptions { flags }, true).unwrap()];
    let references = |controls: Vec<Control>| {
        let search = client.search(user(&base), controls);
        async move {
            let mut search = search.await?;
            let mut count = 0;
            while let Some(item) = search.next().await? {
                count += usize::from(matches!(item, SearchItem::Reference(_)));
            }
            ironldap_tokio::Result::Ok(count)
        }
    };
    let plain = references(Vec::new()).await.unwrap();
    let domain_scope = references(vec![Control::from_value(&DomainScope, true).unwrap()])
        .await
        .unwrap();
    let flag = references(options(SearchOptionsFlags::DOMAIN_SCOPE)).await.unwrap();
    let refused = client
        .search(user(""), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    let (phantom, _) = client
        .search(user(""), options(SearchOptionsFlags::PHANTOM_ROOT))
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    client.unbind().unwrap();

    assert!(plain > 0, "no continuation references without the controls");
    assert_eq!((domain_scope, flag), (0, 0));
    assert_eq!(refused.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    assert_eq!(phantom.len(), 1);
    assert!(
        phantom[0]
            .object_name
            .to_ascii_lowercase()
            .ends_with(&base.to_ascii_lowercase())
    );
}

/// `LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID` on a domain controller: a search for the test user with a range that
/// holds one entry succeeds; with a range that does not, the entry still comes, and the search ends with
/// `constraintViolation`.
#[tokio::test]
async fn expected_entry_count() {
    use ironldap_pdu::ad::ExpectedEntryCount;
    use ironldap_pdu::{Control, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let account = lab
        .user
        .rsplit_once('\\')
        .map_or(lab.user.as_str(), |(_, u)| u)
        .to_owned();
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    // The entries a search yields, and how it ends.
    let count = |min, max| {
        let request = SearchRequest::new(
            &base,
            SearchScope::WholeSubtree,
            format!("(sAMAccountName={account})").parse::<Filter>().unwrap(),
        )
        .with_attributes(["1.1"]);
        let control = Control::from_value(&ExpectedEntryCount { min, max }, true).unwrap();
        let search = client.search(request, vec![control]);
        async move {
            let mut search = search.await.unwrap();
            let mut entries = 0;
            loop {
                match search.next().await {
                    Ok(Some(SearchItem::Entry(_))) => entries += 1,
                    Ok(Some(SearchItem::Reference(_))) => {}
                    Ok(None) => return (entries, None),
                    Err(error) => return (entries, error.result_code()),
                }
            }
        }
    };
    let within = count(1, 1).await;
    let below = count(2, 5).await;
    let above = count(0, 0).await;
    client.unbind().unwrap();

    assert_eq!(within, (1, None));
    assert_eq!(below, (1, Some(ResultCode::CONSTRAINT_VIOLATION)));
    assert_eq!(above, (1, Some(ResultCode::CONSTRAINT_VIOLATION)));
}

/// Change notifications of deletions on a domain controller: deleting a contact under the watched unit sends its
/// entry again, now under its deleted name in `CN=Deleted Objects` with `isDeleted` set, whether
/// `LDAP_SERVER_SHOW_DELETED_OID` comes with the notification control or not.
#[tokio::test]
async fn change_notifications_deletions() {
    use std::time::Duration;

    use ironldap_pdu::ad::{Notification, ShowDeleted, TreeDelete};
    use ironldap_pdu::{AddRequest, Control, PartialAttribute, SearchResultEntry};

    async fn next(search: &mut ironldap_tokio::Search, wait: Duration) -> Option<SearchResultEntry> {
        match tokio::time::timeout(wait, search.next()).await {
            Ok(Ok(Some(SearchItem::Entry(entry)))) => Some(entry),
            _ => None,
        }
    }

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let watcher = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildnotdel{}", stamp % 1_000_000_000);
    let unit = format!("OU={name},{base}");
    let add = |dn: String, class: &str| AddRequest {
        entry: dn,
        attributes: vec![PartialAttribute::new("objectClass", [class])],
    };
    client
        .add(add(unit.clone(), "organizationalUnit"), Vec::new())
        .await
        .unwrap();
    for user in ["a", "b"] {
        client
            .add(add(format!("CN={user},{unit}"), "contact"), Vec::new())
            .await
            .unwrap();
    }
    let watch = |show_deleted: bool| {
        let request = SearchRequest::new(&unit, SearchScope::SingleLevel, Filter::default())
            .with_attributes(["isDeleted", "name"]);
        let mut controls = vec![Control::from_value(&Notification, true).unwrap()];
        if show_deleted {
            controls.push(Control::from_value(&ShowDeleted, true).unwrap());
        }
        watcher.search(request, controls)
    };
    let outcome = async {
        let mut plain = watch(false).await?;
        let mut shown = watch(true).await?;
        // Sending a search does not wait for the server to register it: give it time (nothing comes before a
        // change).
        assert!(next(&mut shown, Duration::from_millis(500)).await.is_none());
        client.delete(format!("CN=a,{unit}"), Vec::new()).await?;
        let deleted = next(&mut shown, Duration::from_secs(10)).await;
        let unseen = next(&mut plain, Duration::from_secs(2)).await;
        drop((plain, shown));
        ironldap_tokio::Result::Ok((deleted, unseen))
    }
    .await;
    let tree = vec![Control::from_value(&TreeDelete, true).unwrap()];
    client.delete(&unit, tree).await.unwrap();
    client.unbind().unwrap();
    watcher.unbind().unwrap();

    let (deleted, unseen) = outcome.unwrap();
    // Show deleted or not, the deletion comes under the deleted name.
    for (deleted, what) in [(deleted, "with show deleted"), (unseen, "without show deleted")] {
        let deleted = deleted.unwrap_or_else(|| panic!("no notification of the deletion {what}"));
        assert!(deleted.object_name.contains("\\0ADEL:"), "{what}");
        assert!(
            deleted
                .object_name
                .to_ascii_lowercase()
                .contains(",cn=deleted objects,"),
            "{what}"
        );
        assert_eq!(
            deleted.attribute("isDeleted").unwrap().values,
            [b"TRUE".to_vec()],
            "{what}"
        );
    }
}

/// `LDAP_SERVER_POLICY_HINTS_OID` on a domain controller, on a user the test creates with a fine-grained
/// password policy of its own (a history of 5) and deletes: an administrator's password reset ignores the
/// password history, so resetting to the current password works, but with the policy hints control the history
/// is enforced and the same reset fails with `unwillingToPerform` (not the `constraintViolation` of a user's
/// own change), while a new password is taken.
#[tokio::test]
async fn policy_hints() {
    use ironldap_pdu::ad::PolicyHints;
    use ironldap_pdu::{AddRequest, Control, ModifyRequest, PartialAttribute, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let admin = Client::connect(&config).await.unwrap();
    let base = admin.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let account = format!("ildhint{}", stamp % 1_000_000_000);
    let dn = format!("CN={account},CN=Users,{base}");
    let policy = format!("CN={account},CN=Password Settings Container,CN=System,{base}");
    let password = format!("Ir0n-{stamp:x}-h!");
    let other = format!("Ir0n-{stamp:x}-i?");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", [account.as_str()]),
            PartialAttribute::new("userAccountControl", ["514"]),
        ],
    };
    admin.add(add, Vec::new()).await.unwrap();
    // Durations are negative counts of 100 ns.
    let settings = AddRequest {
        entry: policy.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["msDS-PasswordSettings"]),
            PartialAttribute::new("msDS-PasswordSettingsPrecedence", ["1"]),
            PartialAttribute::new("msDS-PasswordReversibleEncryptionEnabled", ["FALSE"]),
            PartialAttribute::new("msDS-PasswordHistoryLength", ["5"]),
            PartialAttribute::new("msDS-PasswordComplexityEnabled", ["FALSE"]),
            PartialAttribute::new("msDS-MinimumPasswordLength", ["0"]),
            PartialAttribute::new("msDS-MinimumPasswordAge", ["0"]),
            PartialAttribute::new("msDS-MaximumPasswordAge", ["-864000000000"]),
            PartialAttribute::new("msDS-LockoutThreshold", ["0"]),
            PartialAttribute::new("msDS-LockoutObservationWindow", ["-18000000000"]),
            PartialAttribute::new("msDS-LockoutDuration", ["-18000000000"]),
            PartialAttribute::new("msDS-PSOAppliesTo", [dn.as_str()]),
        ],
    };
    let reset = |password: &str, hints: bool| {
        let request = ModifyRequest::reset_password(&dn, password);
        let controls = if hints {
            vec![
                Control::from_value(
                    &PolicyHints {
                        flags: PolicyHints::ENFORCE,
                    },
                    true,
                )
                .unwrap(),
            ]
        } else {
            Vec::new()
        };
        let modify = admin.modify(request, controls);
        async move { modify.await.err().map(|e| e.result_code()) }
    };
    let outcome = async {
        admin.add(settings, Vec::new()).await?;
        let first = reset(&password, false).await;
        let again = reset(&password, false).await;
        let enforced = reset(&password, true).await;
        let new = reset(&other, true).await;
        ironldap_tokio::Result::Ok((first, again, enforced, new))
    }
    .await;
    let _ = admin.delete(&policy, Vec::new()).await;
    admin.delete(&dn, Vec::new()).await.unwrap();
    admin.unbind().unwrap();

    let (first, again, enforced, new) = outcome.unwrap();
    assert_eq!((first, again), (None, None));
    assert_eq!(enforced, Some(Some(ResultCode::UNWILLING_TO_PERFORM)));
    assert_eq!(new, None);
}

/// Fast concurrent bind on a domain controller ([MS-ADTS] 3.1.1.3.4.2.1), over LDAPS: after the extended
/// operation, a simple bind with the test credentials succeeds and one with a wrong password fails with
/// `invalidCredentials`, the connection stays anonymous all along, and a SASL bind is refused. On a connection
/// already bound, the operation itself is refused with `unwillingToPerform`.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn fast_bind() {
    use ironldap_pdu::ResultCode;

    let Some(lab) = lab() else {
        return;
    };
    let ldaps = ClientConfig::new(&lab.host)
        .with_tls(TlsMode::Ldaps)
        .with_port(ldaps_port())
        .trust_server_certificate();
    let simple = |password: &str| Auth::Simple {
        name: lab.user.clone(),
        password: password.to_owned(),
    };
    let code = |result: ironldap_tokio::Result<()>| result.err().map(|e| e.result_code());

    let client = Client::connect(&ldaps).await.unwrap();
    client.fast_bind().await.unwrap();
    let valid = code(client.rebind(simple(&lab.password)).await);
    let identity = client.who_am_i().await.unwrap();
    let wrong = code(client.rebind(simple("not-the-password")).await);
    let again = code(client.rebind(simple(&lab.password)).await);
    let sasl = code(client.rebind(ntlm(&lab)).await);
    client.unbind().unwrap();

    let bound = Client::connect(&ldaps.clone().with_auth(ntlm(&lab))).await.unwrap();
    let late = code(bound.fast_bind().await);
    bound.unbind().unwrap();

    assert_eq!(valid, None);
    assert_eq!(identity, "", "a fast bind made the connection {identity:?}");
    assert_eq!(wrong, Some(Some(ResultCode::INVALID_CREDENTIALS)));
    assert_eq!(again, None);
    assert!(sasl.is_some(), "a SASL bind in fast bind mode");
    assert_eq!(late, Some(Some(ResultCode::UNWILLING_TO_PERFORM)));
}

/// Dynamic objects ([RFC 2589]) on a domain controller, on a contact the test creates and deletes: added with
/// `dynamicObject` and an `entryTTL`, it reads back with its time to live counting down; a TTL refresh grants
/// what it asks, and one below the domain's `DynamicObjectMinTTL` (900 seconds by default) is raised to it. A
/// refresh of an object that is not dynamic fails with `objectClassViolation`.
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
#[tokio::test]
async fn dynamic_objects() {
    use ironldap_pdu::{AddRequest, PartialAttribute};

    let Some(lab) = lab() else {
        return;
    };
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dn = format!("CN=ilddyn{},CN=Users,{base}", stamp % 1_000_000_000);
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["contact", "dynamicObject"]),
            PartialAttribute::new("entryTTL", ["1000"]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let ttl = || {
        let request = SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default()).with_attributes(["entryTTL"]);
        let search = client.search(request, Vec::new());
        async move {
            let (entries, _) = search.await?.collect().await?;
            let value = entries
                .first()
                .and_then(|e| e.attribute("entryTTL"))
                .and_then(|a| a.first_value());
            ironldap_tokio::Result::Ok(value.and_then(|v| std::str::from_utf8(v).ok()?.parse::<u32>().ok()))
        }
    };
    let outcome = async {
        let created = ttl().await?;
        let granted = client.ttl_refresh(&dn, 2000).await?;
        let refreshed = ttl().await?;
        let raised = client.ttl_refresh(&dn, 10).await?;
        let users = format!("CN=Users,{base}");
        let not_dynamic = client
            .ttl_refresh(&users, 1000)
            .await
            .err()
            .and_then(|e| e.result_code());
        // A modify of entryTTL refreshes too, with the same least value.
        let modify = |dn: &str, ttl: &'static str| {
            let modify = ironldap_pdu::ModifyRequest {
                object: dn.to_owned(),
                changes: vec![ironldap_pdu::Change::new(
                    ironldap_pdu::ModifyOperation::Replace,
                    PartialAttribute::new("entryTTL", [ttl]),
                )],
            };
            client.modify(modify, Vec::new())
        };
        modify(&dn, "3000").await?;
        let modified = ttl().await?;
        modify(&dn, "10").await?;
        let modified = (modified, ttl().await?);
        ironldap_tokio::Result::Ok((created, granted, refreshed, raised, not_dynamic, modified))
    }
    .await;
    client.delete(&dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();

    let (created, granted, refreshed, raised, not_dynamic, modified) = outcome.unwrap();
    assert_eq!(not_dynamic, Some(ironldap_pdu::ResultCode::OBJECT_CLASS_VIOLATION));
    let created = created.expect("entryTTL");
    assert!((990..=1000).contains(&created), "{created}");
    assert_eq!(granted, 2000);
    assert!(refreshed.is_some_and(|t| (1990..=2000).contains(&t)), "{refreshed:?}");
    assert_eq!(raised, 900);
    let (longer, least) = modified;
    assert!(longer.is_some_and(|t| (2990..=3000).contains(&t)), "{longer:?}");
    assert!(least.is_some_and(|t| (890..=900).contains(&t)), "{least:?}");
}

/// `LDAP_SERVER_SD_FLAGS_OID` on a domain controller: a search for `nTSecurityDescriptor` returns the parts of
/// the self-relative descriptor that the flags name, and the offsets of the others are 0; an administrator
/// without the control gets all four parts, SACL included.
#[tokio::test]
async fn security_descriptor_flags() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{SdFlags, SecurityInformation};

    let Some(lab) = lab() else {
        return;
    };
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    // The descriptor's OffsetOwner, OffsetGroup, OffsetSacl and OffsetDacl, as 0 or 1.
    let parts = |flags: Option<SecurityInformation>| {
        let request = SearchRequest::new(&base, SearchScope::BaseObject, Filter::default())
            .with_attributes(["nTSecurityDescriptor"]);
        let controls = flags
            .map(|flags| Control::from_value(&SdFlags { flags }, true).unwrap())
            .into_iter()
            .collect();
        let search = client.search(request, controls);
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            let sd = entries[0]
                .attribute("nTSecurityDescriptor")
                .unwrap()
                .first_value()
                .unwrap()
                .to_vec();
            let (words, _) = sd[4..20].as_chunks::<4>();
            words
                .iter()
                .map(|w| u8::from(u32::from_le_bytes(*w) != 0))
                .collect::<Vec<u8>>()
        }
    };
    let all = parts(None).await;
    let owner = parts(Some(SecurityInformation::OWNER)).await;
    let dacl = parts(Some(SecurityInformation::DACL)).await;
    let usual = parts(Some(
        SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::DACL,
    ))
    .await;
    client.unbind().unwrap();

    assert_eq!(all, [1, 1, 1, 1]);
    assert_eq!(owner, [1, 0, 0, 0]);
    assert_eq!(dacl, [0, 0, 0, 1]);
    assert_eq!(usual, [1, 1, 0, 1]);
}

/// The SDDL of the domain object's security descriptor, read whole (SACL included): owned by `BA` or a domain
/// SID, with an auto-inherited DACL that grants the replication extended right (`DS-Replication-Get-Changes`) as
/// an object ACE, and a SACL. (Checked once against Windows' own conversion, which gives the same text.)
#[tokio::test]
async fn security_descriptor_sddl() {
    use ironldap_pdu::sddl;

    let Some(lab) = lab() else {
        return;
    };
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let request =
        SearchRequest::new(&base, SearchScope::BaseObject, Filter::default()).with_attributes(["nTSecurityDescriptor"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    client.unbind().unwrap();
    let descriptor = entries[0]
        .attribute("nTSecurityDescriptor")
        .unwrap()
        .first_value()
        .unwrap();
    let text = sddl::security_descriptor(descriptor).unwrap();
    assert!(text.starts_with("O:BAG:") || text.starts_with("O:S-1-5-21-"), "{text}");
    assert!(text.contains("D:AI("), "{text}");
    assert!(text.contains(";CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;"), "{text}");
    assert!(text.contains("S:"), "{text}");
}

/// Controls that change nothing a client sees, on a domain controller: a modify of a contact the test creates
/// and deletes succeeds with `LDAP_SERVER_LAZY_COMMIT_OID` and with `LDAP_SERVER_SET_CORRELATION_ID_OID`, both
/// critical, and the description is written.
#[tokio::test]
async fn lazy_commit_and_correlation_id() {
    use ironldap_pdu::ad::{LazyCommit, SetCorrelationId};
    use ironldap_pdu::{AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute};

    let Some(lab) = lab() else {
        return;
    };
    let client = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dn = format!("CN=ildlazy{},CN=Users,{base}", stamp % 1_000_000_000);
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
    };
    client.add(add, Vec::new()).await.unwrap();
    let describe = |text: &str, control: Control| {
        let request = ModifyRequest {
            object: dn.clone(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", [text]),
            )],
        };
        client.modify(request, vec![control])
    };
    let outcome = async {
        describe("lazy", Control::from_value(&LazyCommit, true).unwrap()).await?;
        let id = SetCorrelationId { id: [0x5a; 16] };
        describe("correlated", Control::from_value(&id, true).unwrap()).await?;
        let request =
            SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default()).with_attributes(["description"]);
        let (entries, _) = client.search(request, Vec::new()).await?.collect().await?;
        ironldap_tokio::Result::Ok(entries)
    }
    .await;
    client.delete(&dn, Vec::new()).await.unwrap();
    client.unbind().unwrap();

    let entries = outcome.unwrap();
    assert_eq!(
        entries[0].attribute("description").unwrap().values,
        [b"correlated".to_vec()]
    );
}

/// Starts an LDAP proxy on a local port in front of `upstream`; returns its port and the names of the operations
/// its filter sees. The filter denies deletes.
async fn start_proxy(config: ironldap_tokio::proxy::ProxyConfig) -> (u16, Arc<std::sync::Mutex<Vec<&'static str>>>) {
    use ironldap_connector::{Direction, Verdict};
    use ironldap_pdu::{LdapMessage, LdapResult, ProtocolOp, ResultCode};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shared = Arc::clone(&seen);
    let config = Arc::new(config);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&shared);
            let config = Arc::clone(&config);
            let filter = move |_: Direction, message: &LdapMessage| {
                seen.lock().unwrap().push(message.protocol_op.name());
                match message.protocol_op {
                    ProtocolOp::DelRequest(_) => Verdict::Deny(LdapResult::new(
                        ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                        "the proxy does not allow deletes",
                    )),
                    _ => Verdict::Forward,
                }
            };
            tokio::spawn(async move { ironldap_tokio::proxy::relay(stream, &config, filter).await });
        }
    });
    (port, seen)
}

/// The LDAP proxy in front of the domain controller: a simple bind to the proxy, which reaches the domain
/// controller over LDAPS, with a delete the filter denies; StartTLS forwarded to the domain controller, the proxy
/// presenting a certificate of its own; and NTLM and Kerberos binds whose sealing layer the proxy passes through.
#[tokio::test(flavor = "multi_thread")]
async fn proxy() {
    use ironldap_pdu::ResultCode;
    use ironldap_tokio::proxy::ProxyConfig;

    let Some(lab) = lab() else {
        return;
    };
    let to_proxy = |port: u16, tls: TlsMode, auth: Auth| {
        let mut config = ClientConfig::new("127.0.0.1")
            .with_port(port)
            .with_tls(tls)
            .with_auth(auth);
        config.allow_cleartext_password = true;
        config.tls_options.server_name = Some(String::from("localhost"));
        config
    };
    let simple = Auth::Simple {
        name: lab.user.clone(),
        password: lab.password.clone(),
    };

    // Simple bind and a denied delete, the proxy reaching the domain controller over LDAPS.
    let upstream = ClientConfig::new(&lab.host)
        .with_port(ldaps_port())
        .with_tls(TlsMode::Ldaps)
        .trust_server_certificate();
    let (port, seen) = start_proxy(ProxyConfig::new(upstream)).await;
    let client = Client::connect(&to_proxy(port, TlsMode::None, simple.clone()))
        .await
        .unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let error = client
        .delete(format!("CN=ironldap-proxy-test,{base}"), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{error}"
    );
    client.unbind().unwrap();
    let names = seen.lock().unwrap().clone();
    assert!(
        names.contains(&"BindRequest") && names.contains(&"DelRequest"),
        "{names:?}"
    );

    // StartTLS from the client, forwarded: TLS with the domain controller, then with the client.
    let (ca, tls) = proxy_certificate();
    let plain = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .trust_server_certificate();
    let (port, seen) = start_proxy(ProxyConfig::new(plain.clone()).with_tls(tls)).await;
    let mut config = to_proxy(port, TlsMode::StartTls, simple);
    config.tls_options.ca_certificate = Some(ca);
    let client = Client::connect(&config).await.unwrap();
    assert!(client.is_tls());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
    let names = seen.lock().unwrap().clone();
    assert!(
        names.contains(&"BindRequest") && names.contains(&"ExtendedRequest"),
        "{names:?}"
    );

    // Sealed binds: the proxy sees the bind, then passes the sealed traffic through.
    let anonymous = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();
    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let kerberos = Credentials::new(format!("{account}@{realm}"), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    let (port, seen) = start_proxy(ProxyConfig::new(plain)).await;
    for auth in [ntlm(&lab), Auth::Sasl(kerberos)] {
        // Kerberos needs the domain controller's name for the SPN: the client reads it from the rootDSE, through
        // the proxy.
        let client = Client::connect(&to_proxy(port, TlsMode::None, auth)).await.unwrap();
        assert!(client.has_sasl_layer());
        assert_identity(&client.who_am_i().await.unwrap(), &lab);
        client.unbind().unwrap();
    }
    let names = seen.lock().unwrap().clone();
    assert!(
        !names.contains(&"ExtendedRequest"),
        "the filter saw a sealed request: {names:?}"
    );
}

/// A proxy with a [`Policy`](ironldap_connector::Policy) in front of the domain controller: the rules hold inside
/// Active Directory batches. A batched add outside the allowed subtree is refused (and never reaches the domain
/// controller), and a batched search gets its entries filtered like a plain one. The hidden attribute cannot be
/// reached by its OID, through ambiguous name resolution or as a sort key either.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_policy_batches() {
    use ironldap_connector::Policy;
    use ironldap_pdu::{AddRequest, PartialAttribute, ProtocolOp, ResultCode};
    use ironldap_tokio::proxy::ProxyConfig;

    let Some(lab) = lab() else {
        return;
    };
    let direct = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab)))
        .await
        .unwrap();
    let base = direct.root_dse().await.unwrap().default_naming_context.unwrap();
    let users = format!("CN=Users,{base}");
    // A second subtree that does not exist: the domain controller's best match for it lies outside.
    let missing = format!("OU=ildmissing,{base}");
    let policy = Policy {
        subtrees: vec![users.clone(), missing.clone()],
        hidden_attributes: vec![String::from("description"), String::from("member")],
        ..Policy::default()
    };
    let upstream = ClientConfig::new(&lab.host)
        .with_port(ldaps_port())
        .with_tls(TlsMode::Ldaps)
        .trust_server_certificate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(ProxyConfig::new(upstream));
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (config, policy) = (Arc::clone(&config), policy.clone());
            tokio::spawn(async move { ironldap_tokio::proxy::relay(stream, &config, policy).await });
        }
    });
    let mut to_proxy = ClientConfig::new("127.0.0.1").with_port(port).with_auth(Auth::Simple {
        name: lab.user.clone(),
        password: lab.password.clone(),
    });
    to_proxy.allow_cleartext_password = true;
    let client = Client::connect(&to_proxy).await.unwrap();

    // A batched search of the built-in administrator, whose description the proxy hides.
    let administrator = SearchRequest::new(
        format!("CN=Administrator,{users}"),
        SearchScope::BaseObject,
        Filter::default(),
    )
    .with_attributes(["cn", "description"]);
    let (entries, _) = direct
        .search(administrator.clone(), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert!(
        entries[0].attribute("description").is_some(),
        "the domain controller returns it"
    );
    let response = client
        .batch(vec![(ProtocolOp::SearchRequest(administrator), Vec::new())])
        .await
        .unwrap();
    let entry = response
        .messages
        .iter()
        .find_map(|m| match &m.protocol_op {
            ProtocolOp::SearchResultEntry(entry) => Some(entry),
            _ => None,
        })
        .unwrap();
    assert!(entry.attribute("cn").is_some());
    assert!(entry.attribute("description").is_none(), "{entry:?}");

    // The hidden attribute by OID (which the domain controller takes), through ambiguous name resolution, or as
    // a sort key: refused.
    for filter in ["(2.5.4.13=*)", "(OID.2.5.4.13=Built-in*)", "(anr=Administrator)"] {
        let request = SearchRequest::new(&users, SearchScope::SingleLevel, filter.parse::<Filter>().unwrap());
        let error = match client.search(request, Vec::new()).await {
            Ok(search) => search.collect().await.unwrap_err(),
            Err(error) => error,
        };
        assert_eq!(
            error.result_code(),
            Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
            "{filter}"
        );
    }
    let sort = ironldap_pdu::controls::SortRequest {
        keys: vec![ironldap_pdu::controls::SortKey::new("description")],
    };
    let request = SearchRequest::new(&users, SearchScope::SingleLevel, Filter::default()).with_attributes(["1.1"]);
    let controls = vec![ironldap_pdu::Control::from_value(&sort, true).unwrap()];
    let error = match client.search(request, controls).await {
        Ok(search) => search.collect().await.unwrap_err(),
        Err(error) => error,
    };
    assert_eq!(error.result_code(), Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS));

    // memberOf holds the links member holds: hidden with it.
    let request = SearchRequest::new(
        format!("CN=Administrator,{users}"),
        SearchScope::BaseObject,
        Filter::default(),
    )
    .with_attributes(["cn", "memberOf", "distinguishedName", "objectCategory"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert!(entries[0].attribute("cn").is_some());
    assert!(entries[0].attribute("memberOf").is_none(), "{:?}", entries[0]);
    // DN values in the subtrees stay, and so does the schema class (outside them, but readable by everyone).
    assert!(entries[0].attribute("distinguishedName").is_some(), "{:?}", entries[0]);
    assert!(entries[0].attribute("objectCategory").is_some(), "{:?}", entries[0]);

    // An error names no DN outside the subtrees: not as matched DN, not in the diagnostic message.
    let request = SearchRequest::new(
        format!("CN=nothing,{missing}"),
        SearchScope::BaseObject,
        Filter::default(),
    );
    let error = match client.search(request, Vec::new()).await {
        Ok(search) => search.collect().await.unwrap_err(),
        Err(error) => error,
    };
    let ironldap_tokio::Error::Operation { result, .. } = &error else {
        panic!("{error}")
    };
    assert_eq!(result.result_code, ResultCode::NO_SUCH_OBJECT);
    assert_eq!(result.matched_dn, "");
    assert!(
        !result.diagnostic_message.to_ascii_lowercase().contains("dc="),
        "{}",
        result.diagnostic_message
    );

    // A batched add outside CN=Users: refused, and nothing created.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildsmuggle{}", stamp % 1_000_000_000);
    let outside = format!("CN={name},{base}");
    let add = AddRequest {
        entry: outside.clone(),
        attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
    };
    let refused = client
        .batch(vec![(ProtocolOp::AddRequest(add), Vec::new())])
        .await
        .map(drop);
    client.unbind().unwrap();
    let request = SearchRequest::new(
        &base,
        SearchScope::SingleLevel,
        format!("(cn={name})").parse::<Filter>().unwrap(),
    )
    .with_attributes(["1.1"]);
    let (found, _) = direct
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    for entry in &found {
        let _ = direct.delete(entry.object_name.clone(), Vec::new()).await;
    }
    direct.unbind().unwrap();
    assert_eq!(
        refused.unwrap_err().result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS)
    );
    assert!(found.is_empty(), "the batch reached the domain controller");
}

/// Credential injection in front of the domain controller: the client binds to the proxy with a token, and the
/// proxy reaches the domain controller with Kerberos and a sealing layer, so the filter sees every message while
/// the domain controller sees the test user.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_credential_injection() {
    use ironldap_connector::{Direction, Verdict};
    use ironldap_pdu::{Authentication, BindRequest, LdapMessage, LdapResult, ResultCode};
    use ironldap_tokio::proxy::{self, ProxyConfig};

    let Some(lab) = lab() else {
        return;
    };
    let anonymous = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();
    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let kerberos = Credentials::new(format!("{account}@{realm}"), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    let upstream = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_auth(Auth::Sasl(kerberos));
    let config = Arc::new(ProxyConfig::new(upstream));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let config = Arc::clone(&config);
            let seen = Arc::clone(&shared);
            let filter = move |_: Direction, message: &LdapMessage| {
                seen.lock().unwrap().push(message.protocol_op.name());
                Verdict::Forward
            };
            let authenticator = |request: &BindRequest| match &request.authentication {
                Authentication::Simple(token) if token == b"gateway-token" => Ok(()),
                _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "wrong token")),
            };
            tokio::spawn(async move { proxy::terminate(stream, &config, authenticator, filter).await });
        }
    });

    let mut config = ClientConfig::new("127.0.0.1").with_port(port).with_auth(Auth::Simple {
        name: String::from("gateway"),
        password: String::from("gateway-token"),
    });
    config.allow_cleartext_password = true;
    let client = Client::connect(&config).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let users = client
        .search(
            SearchRequest::new(base, SearchScope::WholeSubtree, Filter::eq("sAMAccountName", account)),
            Vec::new(),
        )
        .await
        .unwrap()
        .collect()
        .await
        .unwrap()
        .0;
    assert_eq!(users.len(), 1);
    client.unbind().unwrap();
    let names = seen.lock().unwrap().clone();
    for name in ["ExtendedRequest", "ExtendedResponse", "SearchResultEntry"] {
        assert!(names.contains(&name), "{name} not in {names:?}");
    }

    // The rootDSE before the bind: the proxy reads it on an anonymous connection to the DC, then binds that
    // connection with Kerberos (and its security layer) when the client binds.
    let mut anonymous = config.clone();
    anonymous.auth = Auth::None;
    let client = Client::connect(&anonymous).await.unwrap();
    assert!(client.root_dse().await.unwrap().default_naming_context.is_some());
    client.rebind(config.auth.clone()).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();

    config.auth = Auth::Simple {
        name: String::from("gateway"),
        password: String::from("wrong"),
    };
    let error = Client::connect(&config).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

/// Kerberos through a real KDC proxy (MS-KKDCP, such as the Windows KDC Proxy service), trusting only the CA its
/// certificate chains to (not the system's roots, which may hold it): `GSS-SPNEGO` and `GSSAPI` binds; without
/// the CA, the client refuses the proxy. Skipped
/// unless `IRONLDAP_TEST_KDC_PROXY` (the proxy URL, `https://host/KdcProxy`) and `IRONLDAP_TEST_KDC_PROXY_CA`
/// (the CA: PEM, or the path of a PEM or DER file) are set.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_through_kdc_proxy() {
    let Some(lab) = lab() else {
        return;
    };
    let Some(url) = std::env::var("IRONLDAP_TEST_KDC_PROXY").ok().filter(|u| !u.is_empty()) else {
        return;
    };
    let Some(ca) = pem_env("IRONLDAP_TEST_KDC_PROXY_CA") else {
        return;
    };
    let anonymous = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();
    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let config = |mechanism, ca: Option<Vec<u8>>| {
        let credentials = Credentials::new(format!("{account}@{realm}"), &lab.password)
            .with_package(SspiPackage::Kerberos)
            .with_kdc_url(url.clone());
        let mut config = ClientConfig::new(&lab.host)
            .with_port(lab.port)
            .with_auth(Auth::Sasl(credentials));
        config.sasl_mechanism = mechanism;
        config.kdc_proxy.ca_certificate = ca;
        config.kdc_proxy.exclude_system_roots = true;
        config
    };

    for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
        let client = Client::connect(&config(mechanism, Some(ca.clone()))).await.unwrap();
        assert!(client.has_sasl_layer());
        assert_identity(&client.who_am_i().await.unwrap(), &lab);
        client.unbind().unwrap();
    }

    // The proxy's certificate chains to a private CA: without it, the client refuses the proxy.
    let error = Client::connect(&config(SaslMechanism::GssSpnego, None))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("KDC proxy"), "{error}");
}

/// A test CA (DER) and a proxy TLS configuration with a certificate for `localhost` it issued.
fn proxy_certificate() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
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
        .self_signed(DirectoryName::new_common_name("IronLDAP proxy test CA"), &ca_key)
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
    let tls = ironldap_tokio::server_tls_config(&[leaf.to_der().unwrap()], &key.to_pkcs8().unwrap()).unwrap();
    (ca.to_der().unwrap(), tls)
}

/// SASL binds through the TLS-terminating proxy. Sicily on a plain connection seals end to end (the proxy
/// passes it through). On TLS to the proxy, the channel binding the client computes names the proxy's
/// certificate, not the domain controller's, so a domain controller that checks bindings refuses the bind
/// (`SEC_E_BAD_BINDINGS`, 0x80090346); without a channel binding, a domain controller that only checks the
/// bindings it is given accepts it, and the proxy sees every message (no layer on TLS). A domain controller that
/// requires bindings (`LdapEnforceChannelBinding` 2) refuses that bind too: a relay cannot satisfy it, the
/// credential-injection proxy (`terminate`), which binds to the server itself, can.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_sasl_binds() {
    use ironldap_pdu::ResultCode;
    use ironldap_tokio::proxy::ProxyConfig;

    let Some(lab) = lab() else {
        return;
    };
    let (ca, tls) = proxy_certificate();
    let plain = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .trust_server_certificate();
    let (port, seen) = start_proxy(ProxyConfig::new(plain).with_tls(tls)).await;
    let config = |tls: TlsMode, auth: Auth, channel_binding: bool| {
        let mut config = ClientConfig::new("127.0.0.1")
            .with_port(port)
            .with_tls(tls)
            .with_auth(auth);
        config.tls_options.server_name = Some(String::from("localhost"));
        config.tls_options.ca_certificate = Some(ca.clone());
        config.channel_binding = channel_binding;
        config
    };
    let sicily = || Auth::Sicily(Credentials::new(&lab.user, &lab.password));

    let client = Client::connect(&config(TlsMode::None, sicily(), true)).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();

    for auth in [sicily(), ntlm(&lab)] {
        let error = Client::connect(&config(TlsMode::StartTls, auth, true))
            .await
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
        assert!(error.to_string().contains("80090346"), "{error}");
    }

    seen.lock().unwrap().clear();
    let client = match Client::connect(&config(TlsMode::StartTls, ntlm(&lab), false)).await {
        Ok(client) => client,
        Err(error) if error.to_string().contains("80090346") => {
            // The domain controller requires channel binding: a bind through the relay cannot succeed.
            return;
        }
        Err(error) => panic!("{error}"),
    };
    assert!(!client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
    let names = seen.lock().unwrap().clone();
    assert!(names.contains(&"ExtendedRequest"), "{names:?}");
}

/// The verify name control (`LDAP_SERVER_VERIFY_NAME_OID`) on a group the test creates and deletes: adding a
/// member while naming the domain controller (a global catalog) as the verifier works; naming a server that does
/// not exist fails with `unavailable`, even for a member in the domain; a member outside the forest is
/// `noSuchObject` either way. The DN input control (`LDAP_SERVER_DN_INPUT_OID`) is accepted, and on a writable
/// domain controller's computer object `msDS-IsUserCachableAtRodc` (for read-only DCs only) stays empty.
#[tokio::test]
async fn verify_name_and_dn_input() {
    use ironldap_pdu::ad::{DnInput, VerifyName};
    use ironldap_pdu::{AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let root = client.root_dse().await.unwrap();
    let base = root.default_naming_context.clone().unwrap();
    let dc = root.dns_host_name.clone().unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildvn{}", stamp % 1_000_000_000);
    let group = format!("CN={name},CN=Users,{base}");
    let add = AddRequest {
        entry: group.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["group"]),
            PartialAttribute::new("sAMAccountName", [name.as_str()]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let code = |result: ironldap_tokio::Result<ironldap_tokio::Response>| match result {
        Ok(_) => ResultCode::SUCCESS,
        Err(error) => error.result_code().unwrap_or(ResultCode::OTHER),
    };
    let verify = |server: &str| {
        let value = VerifyName {
            flags: 0,
            server_name: server.to_owned(),
        };
        vec![Control::from_value(&value, true).unwrap()]
    };
    let member = |operation, dn: &str| ModifyRequest {
        object: group.clone(),
        changes: vec![Change::new(operation, PartialAttribute::new("member", [dn]))],
    };
    let foreign = "CN=Nobody,DC=elsewhere,DC=invalid";
    let local = format!("CN=Administrator,CN=Users,{base}");
    let codes = [
        code(
            client
                .modify(member(ModifyOperation::Add, &local), verify("nogc.invalid"))
                .await,
        ),
        code(client.modify(member(ModifyOperation::Add, &local), verify(&dc)).await),
        code(client.modify(member(ModifyOperation::Add, foreign), Vec::new()).await),
        code(client.modify(member(ModifyOperation::Add, foreign), verify(&dc)).await),
    ];

    let request = SearchRequest {
        attributes: vec![String::from("msDS-IsUserCachableAtRodc")],
        ..SearchRequest::new(
            base.clone(),
            SearchScope::WholeSubtree,
            Filter::eq("dNSHostName", dc.as_str()),
        )
    };
    let input = DnInput {
        input_dn: local.clone(),
    };
    let found = client
        .search(request, vec![Control::from_value(&input, false).unwrap()])
        .await
        .unwrap()
        .collect()
        .await;
    client.delete(group, Vec::new()).await.unwrap();
    client.unbind().unwrap();

    assert_eq!(
        codes,
        [
            ResultCode::UNAVAILABLE,
            ResultCode::SUCCESS,
            ResultCode::NO_SUCH_OBJECT,
            ResultCode::NO_SUCH_OBJECT,
        ]
    );
    let (entries, _) = found.unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].attributes.is_empty(), "{:?}", entries[0].attributes);
}

/// The newer Active Directory controls on objects the test creates: DirSync EX with an attribute asked for as
/// `name;dirSyncAlwaysReturn` (3.1.1.3.4.1.29), `LDAP_SERVER_SET_OWNER_OID` on an add (3.1.1.3.4.1.34), and the
/// extended tree delete (3.1.1.3.4.1.31), which deletes at most so many objects per request and answers
/// `adminLimitExceeded` until the subtree is gone. The test server follows what this shows.
#[tokio::test]
async fn dirsync_ex_set_owner_tree_delete_ex() {
    use ironldap_pdu::ad::{
        DirSyncExRequest, DirSyncRequest, DirSyncRequestValue, DirSyncResponse, SdFlags, SecurityInformation, SetOwner,
        TreeDelete, TreeDeleteEx,
    };
    use ironldap_pdu::{
        AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode, SearchResultEntry,
        find_control, sddl,
    };

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildex{}", stamp % 1_000_000_000);
    let unit = format!("OU={name},{base}");
    let ou = AddRequest {
        entry: unit.clone(),
        attributes: vec![PartialAttribute::new("objectClass", ["organizationalUnit"])],
    };
    client.add(ou, Vec::new()).await.unwrap();
    // In a task of its own, so that a failure still leaves the cleanup below to run.
    let (task_client, unit_dn) = (client.clone(), unit.clone());
    let outcome = async move {
        let (client, unit) = (task_client, unit_dn);
        let add = |dn: String, attributes: Vec<PartialAttribute>, controls: Vec<Control>| {
            client.add(AddRequest { entry: dn, attributes }, controls)
        };
        let contact = |i: usize| format!("CN={name}-{i},{unit}");
        let contact_attributes = || {
            vec![
                PartialAttribute::new("objectClass", ["contact"]),
                PartialAttribute::new("description", [name.as_str()]),
            ]
        };
        for i in 0..5 {
            add(contact(i), contact_attributes(), Vec::new()).await.unwrap();
        }

        // DirSync EX from no cookie: the contacts, each with its cn.
        let sync = |cookie: Vec<u8>, ex: bool, attributes: [&'static str; 2]| {
            let value = DirSyncRequestValue {
                cookie,
                ..DirSyncRequestValue::default()
            };
            let control = if ex {
                Control::from_value(&DirSyncExRequest(value), true)
            } else {
                Control::from_value(&DirSyncRequest(value), true)
            }
            .unwrap();
            let filter = format!("(description={name})").parse::<Filter>().unwrap();
            let request = SearchRequest::new(&base, SearchScope::WholeSubtree, filter).with_attributes(attributes);
            let search = client.search(request, vec![control]);
            async move {
                let (entries, done) = search.await.unwrap().collect().await.unwrap();
                let response: DirSyncResponse = find_control(&done.controls).unwrap().expect("DirSync response");
                (entries, response.cookie)
            }
        };
        let cn = |entry: &SearchResultEntry| entry.attribute("cn").and_then(|a| a.first_value()).map(<[u8]>::to_vec);
        let (entries, cookie) = sync(Vec::new(), true, ["description", "cn;dirSyncAlwaysReturn"]).await;
        assert_eq!(entries.len(), 5);
        assert!(entries.iter().all(|e| cn(e).is_some()));

        let modify = ModifyRequest {
            object: contact(2),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("displayName", ["changed"]),
            )],
        };
        client.modify(modify, Vec::new()).await.unwrap();
        let (entries, _) = sync(cookie.clone(), true, ["displayName", "cn;dirSyncAlwaysReturn"]).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(cn(&entries[0]), Some(format!("{name}-2").into_bytes()));
        assert!(entries[0].attribute("displayName").is_some());
        let (entries, _) = sync(cookie, false, ["displayName", "cn;dirSyncAlwaysReturn"]).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(cn(&entries[0]), None);

        // SET_OWNER: BUILTIN\Administrators owns the new contact.
        let owner = Control::from_value(
            &SetOwner {
                sid: "S-1-5-32-544".to_owned(),
            },
            true,
        )
        .unwrap();
        add(contact(5), contact_attributes(), vec![owner]).await.unwrap();
        let flags = SdFlags {
            flags: SecurityInformation::OWNER,
        };
        let request = SearchRequest::new(contact(5), SearchScope::BaseObject, Filter::default())
            .with_attributes(["nTSecurityDescriptor"]);
        let (entries, _) = client
            .search(request, vec![Control::from_value(&flags, true).unwrap()])
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        let descriptor = entries[0]
            .attribute("nTSecurityDescriptor")
            .unwrap()
            .first_value()
            .unwrap();
        assert_eq!(sddl::security_descriptor(descriptor).as_deref(), Some("O:BA"));

        // TREE_DELETE_EX of 2 (7 objects): adminLimitExceeded until the last request, the OU there to the end.
        let limited = Control::from_value(
            &TreeDeleteEx {
                count_of_objects_to_delete: 2,
            },
            true,
        )
        .unwrap();
        let mut refusals = 0;
        loop {
            match client.delete(&unit, vec![limited.clone()]).await {
                Ok(_) => break,
                Err(error) => {
                    assert_eq!(error.result_code(), Some(ResultCode::ADMIN_LIMIT_EXCEEDED), "{error}");
                    refusals += 1;
                    assert!(refusals < 10);
                }
            }
        }
        refusals
    };
    let outcome = tokio::spawn(outcome).await;
    // Whatever happened, nothing stays behind.
    let tree = Control::from_value(&TreeDelete, true).unwrap();
    let _ = client.delete(&unit, vec![tree]).await;
    client.unbind().unwrap();
    let refusals = outcome.unwrap();
    assert!(refusals >= 3, "{refusals}");
}

/// Statistics, quotas, batches and the controls a remote client cannot use, as the domain controller answers them
/// (the test server copies this): `LDAP_SERVER_GET_STATS_OID` in the positional format by default and named with
/// `SO_EXTENDED_FMT`, no entries with `SO_ONLY_OPTIMIZE`; `LDAP_SERVER_UPDATE_STATS_OID` with NUL-terminated
/// statistic IDs, a 16-byte invocation ID and the USN a write allocated (0 for a search); `msDS-QuotaUsed`
/// following `LDAP_SERVER_QUOTA_CONTROL_OID`; batch requests whose response wraps each message in an `OCTET
/// STRING`, stop and roll back at a failure, and refuse a compare; a cross-domain move within the domain refused;
/// `LDAP_SERVER_SHUTDOWN_NOTIFY_OID` unavailable to a remote client.
#[tokio::test]
async fn statistics_quotas_and_batches() {
    use ironldap_pdu::ad::{
        CrossDomainMoveTarget, GetStats, GetStatsFlags, GetStatsResponse, Quota, ShutdownNotify, StatName, StatValue,
        UpdateStats, UpdateStatsResponse, sid_from_string,
    };
    use ironldap_pdu::extended::BatchResponse;
    use ironldap_pdu::{
        AddRequest, AttributeValueAssertion, CompareRequest, Control, ExtendedRequest, LdapMessage, ModifyDnRequest,
        PartialAttribute, ProtocolOp, ResultCode, find_control,
    };

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let root = client.root_dse().await.unwrap();
    let base = root.default_naming_context.clone().unwrap();
    let users = format!("CN=Users,{base}");

    // GET_STATS.
    let search_with = |bits: Option<u32>| {
        let filter = "(objectClass=user)".parse::<Filter>().unwrap();
        let request = SearchRequest::new(&users, SearchScope::SingleLevel, filter).with_attributes(["1.1"]);
        let control = GetStats {
            flags: bits.map(GetStatsFlags::from_bits_retain),
        };
        let search = client.search(request, vec![Control::from_value(&control, true).unwrap()]);
        async move {
            let (entries, done) = search.await.unwrap().collect().await.unwrap();
            let stats: GetStatsResponse = find_control(&done.controls).unwrap().unwrap();
            (entries.len(), stats.stats)
        }
    };
    for bits in [None, Some(0), Some(1)] {
        let (entries, stats) = search_with(bits).await;
        assert!(entries > 0);
        let returned = stats.iter().find(|s| s.name == StatName::Tag(5)).unwrap();
        assert_eq!(
            returned.value,
            StatValue::Integer(i64::try_from(entries).unwrap()),
            "{bits:?}"
        );
        // SO_STATS brings the filter; without it (SO_NORMAL) the filter is 0.
        let filter = stats.iter().find(|s| s.name == StatName::Tag(7)).unwrap();
        if bits == Some(0) {
            assert_eq!(filter.value, StatValue::Integer(0));
        } else {
            assert!(
                matches!(&filter.value, StatValue::String(s) if s.ends_with(b" \0")),
                "{filter:?}"
            );
        }
    }
    let (entries, stats) = search_with(Some(2)).await;
    assert_eq!(entries, 0);
    assert!(
        stats
            .iter()
            .any(|s| s.name == StatName::Tag(5) && s.value == StatValue::Integer(0))
    );
    let (entries, stats) = search_with(Some(5)).await;
    let returned = stats
        .iter()
        .find(|s| s.name == StatName::Name("Entries Returned".into()))
        .unwrap();
    assert_eq!(returned.value, StatValue::Integer(i64::try_from(entries).unwrap()));
    let (_, stats) = search_with(Some(4)).await;
    let filter = stats
        .iter()
        .find(|s| s.name == StatName::Name("Used Filter".into()))
        .unwrap();
    assert_eq!(filter.value, StatValue::String(Vec::new()));

    // UPDATE_STATS.
    let update = || vec![Control::from_value(&UpdateStats, true).unwrap()];
    let stat = |response: &UpdateStatsResponse, id: &str| {
        response
            .stats
            .iter()
            .find(|s| s.stat_id == format!("{id}\0"))
            .map(|s| s.stat_value.clone())
            .expect("a NUL-terminated statistic ID")
    };
    let request = SearchRequest::new(&base, SearchScope::BaseObject, Filter::default()).with_attributes(["1.1"]);
    let (_, done) = client.search(request, update()).await.unwrap().collect().await.unwrap();
    let response: UpdateStatsResponse = find_control(&done.controls).unwrap().unwrap();
    assert_eq!(stat(&response, "1.2.840.113556.1.4.2209").len(), 16);
    assert_eq!(stat(&response, "1.2.840.113556.1.4.2208"), 0u64.to_le_bytes());
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ildstat{}", stamp % 1_000_000_000);
    let contact = |suffix: &str| format!("CN={name}{suffix},{users}");
    let add = |id: u32, suffix: &str| {
        let add = AddRequest {
            entry: contact(suffix),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        LdapMessage::new(id, ProtocolOp::AddRequest(add))
    };
    let ProtocolOp::AddRequest(first) = add(0, "").protocol_op else {
        unreachable!()
    };
    let added = client.add(first, update()).await.unwrap();
    let response: UpdateStatsResponse = find_control(&added.controls).unwrap().unwrap();
    let usn = u64::from_le_bytes(stat(&response, "1.2.840.113556.1.4.2208").try_into().unwrap());
    assert!(usn > 0);

    // Quota: the control changes whose usage is read.
    let quotas = format!("CN=NTDS Quotas,{base}");
    let read_quota = |sid: Option<&str>| {
        let request = SearchRequest::new(&quotas, SearchScope::BaseObject, Filter::default())
            .with_attributes(["msDS-QuotaEffective", "msDS-QuotaUsed"]);
        let controls = sid
            .map(|sid| {
                let query_sid = sid_from_string(sid).unwrap();
                Control::from_value(&Quota { query_sid }, true).unwrap()
            })
            .into_iter()
            .collect();
        let search = client.search(request, controls);
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            let value = |name: &str| {
                entries[0]
                    .attribute(name)
                    .and_then(|a| a.first_value())
                    .map(|v| String::from_utf8_lossy(v).into_owned())
            };
            (value("msDS-QuotaEffective"), value("msDS-QuotaUsed"))
        }
    };
    let (effective, _) = read_quota(None).await;
    assert!(effective.is_some());
    let (_, nobody) = read_quota(Some("S-1-5-21-1-2-3-4")).await;
    assert_eq!(nobody.as_deref(), Some("0"));

    // Batches.
    let run = |messages: Vec<LdapMessage>| {
        let exchange = client.extended(ExtendedRequest::batch(&messages).unwrap(), Vec::new());
        async move {
            let (response, _) = exchange.await?;
            Ok::<_, ironldap_tokio::Error>(BatchResponse::decode(&response).unwrap().messages)
        }
    };
    let summary = |messages: &[LdapMessage]| -> Vec<(u32, &'static str)> {
        messages.iter().map(|m| (m.message_id, m.protocol_op.name())).collect()
    };
    let search = LdapMessage::new(
        3,
        ProtocolOp::SearchRequest(
            SearchRequest::new(
                &users,
                SearchScope::SingleLevel,
                format!("(cn={name}*)").parse::<Filter>().unwrap(),
            )
            .with_attributes(["cn"]),
        ),
    );
    let answers = run(vec![add(1, "-a"), add(2, "-b"), search]).await.unwrap();
    assert_eq!(
        summary(&answers),
        [
            (1, "AddResponse"),
            (2, "AddResponse"),
            (3, "SearchResultEntry"),
            (3, "SearchResultEntry"),
            (3, "SearchResultEntry"),
            (3, "SearchResultDone"),
        ]
    );
    let answers = run(vec![add(1, "-c"), add(2, "-a")]).await.unwrap();
    assert_eq!(summary(&answers), [(1, "AddResponse"), (2, "AddResponse")]);
    let compare = LdapMessage::new(
        4,
        ProtocolOp::CompareRequest(CompareRequest {
            entry: base.clone(),
            ava: AttributeValueAssertion::new("objectClass", b"domain".to_vec()),
        }),
    );
    let refused = run(vec![compare]).await.map(|_| ());
    let request = SearchRequest::new(
        &users,
        SearchScope::SingleLevel,
        format!("(cn={name}*)").parse::<Filter>().unwrap(),
    )
    .with_attributes(["1.1"]);
    let (left, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();

    // A cross-domain move inside the domain; shutdown notifications from afar.
    let control = Control::from_value(
        &CrossDomainMoveTarget {
            dc_name: root.dns_host_name.clone().unwrap_or_default(),
        },
        true,
    )
    .unwrap();
    let moved = ModifyDnRequest {
        entry: contact(""),
        new_rdn: format!("CN={name}-moved"),
        delete_old_rdn: true,
        new_superior: None,
    };
    let moved = client.modify_dn(moved, vec![control]).await.map(|_| ());
    let notify = SearchRequest::new(
        root.ds_service_name.clone().unwrap_or_default(),
        SearchScope::BaseObject,
        Filter::default(),
    );
    let notify = client
        .search(notify, vec![Control::from_value(&ShutdownNotify, true).unwrap()])
        .await
        .unwrap()
        .collect()
        .await
        .map(|_| ());

    for entry in &left {
        let _ = client.delete(entry.object_name.clone(), Vec::new()).await;
    }
    client.unbind().unwrap();

    let mut names: Vec<String> = left.iter().map(|e| e.object_name.to_ascii_lowercase()).collect();
    names.sort();
    let mut expected: Vec<String> = ["", "-a", "-b"]
        .iter()
        .map(|s| contact(s).to_ascii_lowercase())
        .collect();
    expected.sort();
    assert_eq!(names, expected, "the failed batch is rolled back");
    assert_eq!(
        refused.unwrap_err().result_code(),
        Some(ResultCode::UNWILLING_TO_PERFORM)
    );
    assert_eq!(moved.unwrap_err().result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));
    assert_eq!(
        notify.unwrap_err().result_code(),
        Some(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION)
    );
}

/// Active Directory keeps at most `MaxNotificationPerConn` (5) change notification searches on a connection: the
/// next one ends at once with `adminLimitExceeded`, and abandoning one makes room.
#[tokio::test]
async fn notification_limit() {
    use std::time::Duration;

    use ironldap_pdu::ad::Notification;
    use ironldap_pdu::{Control, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let watch = || {
        let request = SearchRequest::new(&base, SearchScope::BaseObject, Filter::present("objectClass"));
        client.search(request, vec![Control::from_value(&Notification, true).unwrap()])
    };
    let mut watches = Vec::new();
    for _ in 0..5 {
        let mut search = watch().await.unwrap();
        // Running: nothing comes while the domain object does not change.
        let next = tokio::time::timeout(Duration::from_millis(300), search.next()).await;
        assert!(next.is_err(), "{next:?}");
        watches.push(search);
    }
    let error = watch().await.unwrap().collect().await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::ADMIN_LIMIT_EXCEEDED), "{error}");
    drop(watches.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut search = watch().await.unwrap();
    let next = tokio::time::timeout(Duration::from_millis(300), search.next()).await;
    assert!(next.is_err(), "an abandoned notification still counts: {next:?}");
}

/// A batch request returns at most `MaxBatchReturnMessages` (1100) messages: one that would return more fails as a
/// whole with `sizeLimitExceeded`, and its changes are rolled back.
#[tokio::test]
async fn batch_message_limit() {
    use ironldap_pdu::{AddRequest, Change, ModifyOperation, ModifyRequest, PartialAttribute, ProtocolOp, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let unit = format!("OU=ildbatch{},{base}", stamp % 1_000_000_000);
    let add = AddRequest {
        entry: unit.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["organizationalUnit"]),
            PartialAttribute::new("description", ["before"]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let outcome = async {
        // Base searches return two messages each.
        let search = || {
            let request = SearchRequest::new(&unit, SearchScope::BaseObject, Filter::present("objectClass"))
                .with_attributes(["1.1"]);
            (ProtocolOp::SearchRequest(request), Vec::new())
        };
        let searched = client.batch((0..550).map(|_| search()).collect()).await?.messages.len();
        let too_many = client
            .batch((0..551).map(|_| search()).collect())
            .await
            .err()
            .and_then(|e| e.result_code());
        let modify = |i: usize| {
            let change = PartialAttribute::new("description", [format!("v{i}")]);
            let request = ModifyRequest {
                object: unit.clone(),
                changes: vec![Change::new(ModifyOperation::Replace, change)],
            };
            (ProtocolOp::ModifyRequest(request), Vec::new())
        };
        let refused = client
            .batch((0..1101).map(modify).collect())
            .await
            .err()
            .and_then(|e| e.result_code());
        let description = client
            .search(
                SearchRequest::new(&unit, SearchScope::BaseObject, Filter::present("objectClass"))
                    .with_attributes(["description"]),
                Vec::new(),
            )
            .await?
            .collect()
            .await?
            .0
            .remove(0)
            .attribute("description")
            .map(|a| a.values.clone());
        Ok::<_, ironldap_tokio::Error>((searched, too_many, refused, description))
    }
    .await;
    client.delete(&unit, Vec::new()).await.unwrap();
    let (searched, too_many, refused, description) = outcome.unwrap();
    assert_eq!(searched, 1100);
    assert_eq!(too_many, Some(ResultCode::SIZE_LIMIT_EXCEEDED));
    assert_eq!(refused, Some(ResultCode::SIZE_LIMIT_EXCEEDED));
    assert_eq!(description, Some(vec![b"before".to_vec()]));
}

/// Paged results cookies of a domain controller: a search may have many paged searches going on, a cookie works
/// with another page size but not another search, and a cookie it did not make fails a critical control and is
/// ignored in a non-critical one.
#[tokio::test]
async fn paged_cookies() {
    use ironldap_pdu::controls::PagedResults;
    use ironldap_pdu::{Control, ProtocolOp, ResultCode, find_control};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let base = base.as_str();
    let page = |filter: &str, size: u32, cookie: Vec<u8>, critical: bool| {
        let request =
            SearchRequest::new(base, SearchScope::WholeSubtree, Filter::present(filter)).with_attributes(["1.1"]);
        let control = Control::from_value(&PagedResults { size, cookie }, critical).unwrap();
        (ProtocolOp::SearchRequest(request), vec![control])
    };
    // The result code, the entries, and the cookie of a search.
    async fn run(client: &Client, (op, controls): (ProtocolOp, Vec<Control>)) -> (ResultCode, usize, Vec<u8>) {
        let mut exchange = client.send(op, controls).unwrap();
        let mut entries = 0;
        loop {
            let message = exchange.next().await.unwrap().unwrap();
            match &message.protocol_op {
                ProtocolOp::SearchResultDone(result) => {
                    let paged = find_control::<PagedResults>(&message.controls).ok().flatten();
                    return (result.result_code, entries, paged.map(|p| p.cookie).unwrap_or_default());
                }
                ProtocolOp::SearchResultEntry(_) => entries += 1,
                _ => {}
            }
        }
    }
    // Interleaved paged searches all go on.
    let mut cookies = Vec::new();
    for _ in 0..12 {
        let (code, entries, cookie) = run(&client, page("objectClass", 2, Vec::new(), true)).await;
        assert_eq!((code, entries), (ResultCode::SUCCESS, 2));
        assert!(!cookie.is_empty());
        cookies.push(cookie);
    }
    for cookie in &cookies {
        let (code, entries, _) = run(&client, page("objectClass", 2, cookie.clone(), true)).await;
        assert_eq!((code, entries), (ResultCode::SUCCESS, 2));
    }
    // Another page size is fine; another search is not.
    let (code, entries, _) = run(&client, page("objectClass", 1, cookies[0].clone(), true)).await;
    assert_eq!((code, entries), (ResultCode::SUCCESS, 1));
    let (code, ..) = run(&client, page("cn", 2, cookies[0].clone(), true)).await;
    assert_eq!(code, ResultCode::UNAVAILABLE_CRITICAL_EXTENSION);
    // A cookie the server did not make: refused in a critical control, ignored (no paging) otherwise.
    let (code, ..) = run(&client, page("objectClass", 2, vec![1, 2, 3], true)).await;
    assert_eq!(code, ResultCode::UNAVAILABLE_CRITICAL_EXTENSION);
    let (code, entries, cookie) = run(&client, page("objectClass", 2, vec![1, 2, 3], false)).await;
    assert_eq!(code, ResultCode::SUCCESS);
    assert!(entries > 2, "{entries}");
    assert!(cookie.is_empty());
}

/// A search that reaches its size limit, or `MaxPageSize` (1000) without paging, returns that many entries and
/// its continuation references all the same, then `sizeLimitExceeded` without a diagnostic message.
#[tokio::test]
async fn size_limits() {
    use ironldap_pdu::{ProtocolOp, ResultCode};

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let root = client.root_dse().await.unwrap();
    let base = root.default_naming_context.clone().unwrap();
    let configuration = root.configuration_naming_context.clone().unwrap();
    // Entries, references, result code and diagnostic message.
    let run = |base: &str, limit: u32| {
        let mut request = SearchRequest::new(base, SearchScope::WholeSubtree, Filter::present("objectClass"))
            .with_attributes(["1.1"]);
        request.size_limit = limit;
        let mut exchange = client.send(ProtocolOp::SearchRequest(request), Vec::new()).unwrap();
        async move {
            let (mut entries, mut references) = (0, 0);
            loop {
                match exchange.next().await.unwrap().unwrap().protocol_op {
                    ProtocolOp::SearchResultDone(result) => {
                        return (entries, references, result.result_code, result.diagnostic_message);
                    }
                    ProtocolOp::SearchResultEntry(_) => entries += 1,
                    _ => references += 1,
                }
            }
        }
    };
    let (entries, references, code, message) = run(&base, 3).await;
    assert_eq!(
        (entries, code, message.as_str()),
        (3, ResultCode::SIZE_LIMIT_EXCEEDED, "")
    );
    assert!(references > 0);
    // The configuration partition holds more than 1000 objects.
    let (entries, _, code, message) = run(&configuration, 1500).await;
    assert_eq!(
        (entries, code, message.as_str()),
        (1000, ResultCode::SIZE_LIMIT_EXCEEDED, "")
    );
}

/// The domain controllers of the domain, from the DNS server of the one that the variables name: that of this machine
/// need not know the domain.
#[tokio::test]
async fn domain_controller_discovery() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port);
    let client = Client::connect(&config).await.unwrap();
    let ping = client.ping(None).await.unwrap().unwrap();
    assert!(
        ping.flags
            .contains(DomainControllerFlags::LDAP | DomainControllerFlags::WRITABLE)
    );
    let (short_name, _) = lab.user.split_once('\\').unwrap();
    assert_eq!(ping.find_dns_domain(short_name), Some(ping.dns_domain_name.as_str()));
    assert!(client.ping(Some("no.such.domain.example")).await.unwrap().is_none());

    let dns = tokio::net::lookup_host((lab.host.as_str(), 53))
        .await
        .unwrap()
        .collect();
    let locator = DomainControllerLocator {
        resolver: Arc::new(DnsResolver {
            servers: Some(dns),
            ..DnsResolver::default()
        }),
        required: DomainControllerFlags::WRITABLE,
        ..DomainControllerLocator::default()
    };
    let mut config = ClientConfig::new(&ping.dns_domain_name).with_auth(ntlm(&lab));
    let found = locator
        .find(&ping.dns_domain_name, Some(&ping.site_name))
        .await
        .unwrap();
    assert!(found.iter().any(|name| name.eq_ignore_ascii_case(&ping.dns_host_name)));
    let client = locator.connect(&config).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    let located = locator.locate(&config).await.unwrap();
    assert!(located.name.eq_ignore_ascii_case(&located.description.dns_host_name));
    assert_eq!(located.description.dns_forest_name, ping.dns_forest_name);

    // By its short name: from Windows on a computer of the domain, or else from the domain itself.
    let in_domain = std::env::var("IRONLDAP_TEST_IN_DOMAIN").is_ok_and(|value| value == "1");
    let by_short_name = DomainControllerLocator {
        known_domains: if in_domain {
            Vec::new()
        } else {
            vec![ping.dns_domain_name.clone()]
        },
        ..locator.clone()
    };
    let mut short = config.clone();
    short.host = ping.netbios_domain_name.clone();
    let located = by_short_name.locate(&short).await.unwrap();
    assert_eq!(located.description.dns_domain_name, ping.dns_domain_name);
    short.host = String::from("IRONLDAPNONE");
    let error = by_short_name.locate(&short).await.unwrap_err();
    assert!(matches!(error, ironldap_tokio::Error::NoServer { .. }), "{error}");

    // Kerberos with TLS: the service has the controller's name, not the domain's.
    config.tls = TlsMode::Ldaps;
    config.tls_options.trust_server_certificate = true;
    let (_, account) = lab.user.split_once('\\').unwrap();
    let kerberos = Credentials::new(format!("{account}@{}", ping.dns_domain_name), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    config.auth = Auth::Sasl(kerberos);
    let client = locator.connect(&config).await.unwrap();
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
}

/// The groups of a login are those of the entry of the account, and a wrong password has a reason.
#[tokio::test]
async fn logon_identity() {
    use ironldap_pdu::ad::sid_string;

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port);
    let mut ldaps = ClientConfig::new(&lab.host)
        .with_port(ldaps_port())
        .with_tls(TlsMode::Ldaps)
        .trust_server_certificate();
    ldaps = ldaps.with_auth(Auth::Simple {
        name: lab.user.clone(),
        password: lab.password.clone(),
    });
    for config in [config.clone().with_auth(ntlm(&lab)), ldaps] {
        let client = Client::connect(&config).await.unwrap();
        let identity = client.logon_identity().await.unwrap().unwrap();
        assert!(identity.name.unwrap().eq_ignore_ascii_case(&lab.user));

        let account = format!("<SID={}>", identity.user_sid);
        let mut groups: Vec<String> = client
            .read_all_values(&account, "tokenGroups", None)
            .await
            .unwrap()
            .iter()
            .filter_map(|sid| sid_string(sid))
            .collect();
        groups.retain(|sid| sid.starts_with("S-1-5-21-"));
        assert!(!groups.is_empty());
        let missing = groups.iter().filter(|sid| !identity.group_sids.contains(sid)).count();
        assert_eq!((missing, groups.len()), (0, identity.group_sids.len()));
        assert!(identity.server_sids.iter().any(|sid| sid == "S-1-5-11"));
    }

    let anonymous = Client::connect(&config).await.unwrap();
    assert_eq!(anonymous.logon_identity().await.unwrap(), None);

    // An account that does not exist: nothing is locked.
    let (domain, _) = lab.user.split_once('\\').unwrap();
    let nobody = Credentials::new(format!("{domain}\\no-such-user-1"), "x").with_package(SspiPackage::Ntlm);
    let error = Client::connect(&config.with_auth(Auth::Sasl(nobody)))
        .await
        .unwrap_err();
    assert!(matches!(error.logon_error(), Some(0x525 | 0x52E)));
}

/// The sites of the forest, only read.
#[tokio::test]
async fn sites() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let topology = client.site_topology().await.unwrap();
    let own = client.ping(None).await.unwrap().unwrap().site_name;
    let site = topology.site(&own).unwrap();
    assert!(site.settings.is_some());
    let is_host = |name: &str| name.eq_ignore_ascii_case(&lab.host);
    assert!(
        site.servers
            .iter()
            .any(|s| s.dns_host_name.as_deref().is_some_and(is_host))
    );
    for link in &topology.links {
        assert!(link.cost > 0 && link.interval >= 15);
        assert!(link.sites.iter().all(|dn| topology.site(dn).is_some()));
    }
    for subnet in &topology.subnets {
        assert!(subnet.subnet().is_some(), "{}", subnet.name);
    }
}

/// A window to select a user, in one domain and in the forest.
#[tokio::test]
async fn principals() {
    use ironldap_pdu::ad::PrincipalKind;

    let Some(lab) = lab() else {
        return;
    };
    let (_, account) = lab.user.split_once('\\').unwrap();
    let mut config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    config.port = Some(3268);
    let catalog = Client::connect(&config).await.unwrap();
    for (client, base) in [(&client, base.as_str()), (&catalog, "")] {
        // The start of the name, in another case.
        let start = account.chars().take(3).collect::<String>().to_uppercase();
        let found = client
            .find_principals(base, &start, &[PrincipalKind::User], 0)
            .await
            .unwrap();
        let user = found
            .principals
            .iter()
            .find(|p| p.account_name.eq_ignore_ascii_case(account))
            .unwrap();
        assert!(user.sid.as_ref().unwrap().starts_with("S-1-5-21-"));
        assert_eq!(user.kind, PrincipalKind::User);

        let groups = client
            .find_principals(base, "=Domain Admins", &PrincipalKind::ALL, 0)
            .await
            .unwrap()
            .principals;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].kind, PrincipalKind::SecurityGroup);
        assert!(groups[0].sid.as_ref().unwrap().ends_with("-512"));

        let some = client
            .find_principals(base, "Domain", &PrincipalKind::ALL, 1)
            .await
            .unwrap();
        assert_eq!((some.principals.len(), some.has_more), (1, true));
    }

    // The names with a domain, in each form, on both. A forest may have no trust: the search must only work.
    let domains = client.forest_domains().await.unwrap();
    catalog.forest_domains().await.unwrap_err();
    let domain = domains.iter().find(|domain| domain.naming_context == base).unwrap();
    for trust in client.domain_trusts().await.unwrap() {
        assert!(!trust.partner.is_empty() && (trust.is_inbound || trust.is_outbound));
    }
    for name in [
        format!("{}\\{account}", domain.netbios_name),
        format!("{}\\{account}", domain.dns_name),
        format!("{account}@{}", domain.dns_name),
        account.to_owned(),
    ] {
        for (client, base) in [(&client, base.as_str()), (&catalog, "")] {
            let found = client.find_principals_by_name(base, &name, &domains).await.unwrap();
            assert_eq!(found.len(), 1);
            assert!(found[0].account_name.eq_ignore_ascii_case(account));
            assert_eq!(
                ironldap_pdu::ad::ForestDomain::of_entry(&domains, &found[0].dn),
                Some(domain)
            );
        }
    }
}

/// The limits on what a call gathers stop a paged search of a real directory, and the connection goes on. The domain
/// controller refuses a control that is there twice, as `ironldap-server` does.
#[tokio::test]
async fn result_limits_and_doubled_controls() {
    use ironldap_pdu::ResultCode;
    use ironldap_pdu::ad::{SdFlags, SecurityInformation};
    use ironldap_tokio::Error;

    let Some(lab) = lab() else {
        return;
    };
    let mut config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    config.result_limits.max_results = Some(4);
    let client = Client::connect(&config).await.unwrap();
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();
    let request = SearchRequest::new(&base, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let found = client.search_paged(request, 3, Vec::new()).collect().await;
    assert!(matches!(found, Err(Error::LimitExceeded(_))), "{found:?}");
    assert_identity(&client.who_am_i().await.unwrap(), &lab);

    let flags = SdFlags {
        flags: SecurityInformation::OWNER,
    };
    let control = ironldap_pdu::Control::from_value(&flags, true).unwrap();
    let request = SearchRequest::new(&base, SearchScope::BaseObject, Filter::present("objectClass"));
    let once = client.search(request.clone(), vec![control.clone()]).await.unwrap();
    assert_eq!(once.collect().await.unwrap().0.len(), 1);
    let twice = client.search(request, vec![control.clone(), control]).await.unwrap();
    let refused = twice.collect().await.unwrap_err();
    assert_eq!(refused.result_code(), Some(ResultCode::PROTOCOL_ERROR));
}

/// A request too large for the security layer fails alone: a change notification search goes on beside it, on the same
/// sealed connection. A paged search that the domain controller refuses is over, and does not start again.
#[tokio::test]
async fn failures_that_end_one_operation() {
    use std::time::Duration;

    use ironldap_pdu::Control;
    use ironldap_pdu::ad::Notification;
    use ironldap_tokio::Error;

    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();

    let watched = SearchRequest::new(
        format!("CN=Builtin,{base}"),
        SearchScope::BaseObject,
        Filter::present("objectClass"),
    );
    let notification = Control::from_value(&Notification, true).unwrap();
    let mut watch = client.search(watched, vec![notification]).await.unwrap();
    let large = SearchRequest::new(
        &base,
        SearchScope::BaseObject,
        Filter::eq("description", "x".repeat(11 * 1024 * 1024)),
    );
    let refused = match client.search(large, Vec::new()).await {
        Ok(mut search) => search.next().await.err(),
        Err(error) => Some(error),
    };
    assert!(
        matches!(&refused, Some(Error::Connector(ConnectorError::Config(_)))),
        "{refused:?}"
    );
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    let quiet = tokio::time::timeout(Duration::from_millis(500), watch.next()).await;
    assert!(quiet.is_err(), "{quiet:?}");

    let missing = SearchRequest::new(
        format!("OU=ironldap-missing,{base}"),
        SearchScope::WholeSubtree,
        Filter::present("objectClass"),
    );
    let mut paged = client.search_paged(missing, 2, Vec::new());
    let refused = paged.next().await.unwrap_err();
    assert_eq!(refused.result_code(), Some(ironldap_pdu::ResultCode::NO_SUCH_OBJECT));
    let after = paged.next().await;
    assert!(matches!(after, Ok(None)), "{after:?}");
    client.unbind().unwrap();
}

/// The relay when a side leaves in the middle. The domain controller refuses a message over its size limit and closes
/// the connection while more of it comes: what it answered before still reaches the client. A client that goes during a
/// search does not keep the relay.
#[tokio::test]
async fn relay_when_a_side_leaves() {
    use std::time::Duration;

    use ironldap_connector::{Direction, Verdict};
    use ironldap_pdu::{LdapMessage, ProtocolOp, encode_vec, message_id, message_len};
    use ironldap_tokio::proxy::{ProxyConfig, relay};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some(lab) = lab() else {
        return;
    };
    let config = ProxyConfig::new(ClientConfig::new(&lab.host).with_port(lab.port));
    let root_dse = |id| {
        let request = SearchRequest::new("", SearchScope::BaseObject, Filter::present("objectClass"));
        encode_vec(&LdapMessage::new(id, ProtocolOp::SearchRequest(request))).unwrap()
    };
    for server_leaves in [true, false] {
        let (mut client, end) = tokio::io::duplex(64 * 1024);
        let config = config.clone();
        let serving =
            tokio::spawn(async move { relay(end, &config, |_: Direction, _: &LdapMessage| Verdict::Forward).await });
        client.write_all(&root_dse(1)).await.unwrap();
        if server_leaves {
            let large = SearchRequest::new(
                "",
                SearchScope::BaseObject,
                Filter::eq("description", "x".repeat(20 * 1024 * 1024)),
            );
            let large = encode_vec(&LdapMessage::new(2, ProtocolOp::SearchRequest(large))).unwrap();
            let (mut receiver, mut sender) = tokio::io::split(client);
            let sending = tokio::spawn(async move {
                let sent = sender.write_all(&large).await;
                (sender, sent)
            });
            let mut received = Vec::new();
            let ended = tokio::time::timeout(Duration::from_secs(30), receiver.read_to_end(&mut received)).await;
            assert!(ended.is_ok(), "the relay keeps the client");
            let _ = sending.await.unwrap();
            let mut ids = Vec::new();
            while let Ok(len) = message_len(&received) {
                let message: Vec<u8> = received.drain(..len).collect();
                ids.push(message_id(&message).unwrap());
            }
            assert_eq!(
                ids.first_chunk(),
                Some(&[1, 1]),
                "the entry and the end of the first search: {ids:?}"
            );
        } else {
            drop(client);
        }
        let ended = tokio::time::timeout(Duration::from_secs(30), serving).await;
        assert!(ended.is_ok(), "the relay goes on");
    }
}
