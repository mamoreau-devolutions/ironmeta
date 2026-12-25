//! The proxy of Active Directory Web Services between the client and the server.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::acceptor::NtlmUser;
use ironldap_connector::{Credentials, Policy, SspiPackage};
use ironldap_pdu::{
    AddRequest, Change, Filter, LdapResult, ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute,
    ResultCode, SearchRequest, SearchScope,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::adws::{AdwsClient, AdwsConfig, AdwsError, OperationMasterRole};
use ironldap_tokio::adws_proxy::{AdwsProxyConfig, serve};
use ironldap_tokio::proxy::{ClientAuthMethod, ClientSasl};
use ironldap_tokio::{Connector, Error};

const BASE: &str = "DC=example,DC=com";
/// Of the server.
const PASSWORD: &str = "P@ssw0rd";
/// Of the proxy.
const TOKEN: &str = "token-1";

fn ntlm(name: &str, password: &str) -> Credentials {
    Credentials::new(name, password).with_package(SspiPackage::Ntlm)
}

fn server() -> Server {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["top", "domainDNS"])])
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("objectSid", vec!["a SID, for the custom actions"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    Server::new(directory, ServerConfig::default())
}

/// A client of a proxy before `server`, all in memory.
fn client(server: &Server, policy: Policy, password: &str, upstream_password: &str) -> AdwsClient {
    client_as("GATE\\guest", server, policy, password, upstream_password)
}

fn client_as(name: &str, server: &Server, policy: Policy, password: &str, upstream_password: &str) -> AdwsClient {
    let server = server.clone();
    let mut upstream = AdwsConfig::new("dc.example.com", ntlm("EXAMPLE\\admin", upstream_password));
    upstream.connector = Some(Connector::new(move |_, _| {
        let (near, far) = tokio::io::duplex(1000);
        let server = server.clone();
        tokio::spawn(async move { server.serve_adws(far).await });
        async { Ok(near) }
    }));
    let users = ["guest", "banned"].map(|account| NtlmUser {
        account: account.to_owned(),
        password: TOKEN.to_owned(),
    });
    let clients = ClientSasl::new("PROXY", "GATE", users.to_vec());
    let mut proxy = AdwsProxyConfig::new(upstream, clients).unwrap();
    proxy.policy = policy;

    let mut config = AdwsConfig::new("proxy.example.com", ntlm(name, password));
    config.connector = Some(Connector::new(move |_, _| {
        let (near, far) = tokio::io::duplex(1000);
        let proxy = proxy.clone();
        tokio::spawn(async move {
            serve(far, &proxy, |identity| {
                assert_eq!(identity.method, ClientAuthMethod::Ntlm);
                if identity.name == "guest" {
                    Ok(None)
                } else {
                    Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "not this one"))
                }
            })
            .await
        });
        async { Ok(near) }
    }));
    AdwsClient::new(config).unwrap()
}

fn read_only() -> Policy {
    Policy {
        read_only: true,
        ..Policy::default()
    }
}

fn users() -> SearchRequest {
    SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=user)").unwrap(),
    )
}

fn group(name: &str) -> AddRequest {
    AddRequest {
        entry: format!("CN={name},{BASE}"),
        attributes: vec![PartialAttribute::new("objectClass", ["group"])],
    }
}

fn describe(dn: &str) -> ModifyRequest {
    ModifyRequest {
        object: dn.to_owned(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["one"]),
        )],
    }
}

/// The LDAP result and the text of a refusal.
fn refusal<T: core::fmt::Debug>(result: Result<T, Error>) -> (Option<u32>, String) {
    let Err(Error::Adws(AdwsError::Fault(fault))) = result else {
        panic!("{result:?}");
    };
    let error = fault.directory_error().unwrap();
    (error.result_code, error.diagnostic_message)
}

#[tokio::test]
async fn forwards_with_its_own_credentials() {
    let server = server();
    let mut client = client(&server, Policy::default(), TOKEN, PASSWORD);
    client.add(&group("New"), &[]).await.unwrap();
    let dn = format!("CN=New,{BASE}");
    client.modify(&describe(&dn), &[]).await.unwrap();
    let found = client.get(&dn, &["description".to_owned()], &[]).await.unwrap();
    assert_eq!(found.entry.attribute("description").unwrap().values, [b"one".to_vec()]);
    client
        .set_password(BASE, &format!("CN=Admin,{BASE}"), "Second-1")
        .await
        .unwrap();
    client.delete(&dn, &[]).await.unwrap();

    // The refusals of the server come through.
    let error = client.get(&dn, &[], &[]).await.unwrap_err();
    assert!(matches!(error, Error::Adws(AdwsError::Fault(_))), "{error:?}");
}

#[tokio::test]
async fn only_reads_with_a_read_only_policy() {
    let server = server();
    let mut client = client(&server, read_only(), TOKEN, PASSWORD);
    let admin = format!("CN=Admin,{BASE}");
    client.get("", &[], &[]).await.unwrap();
    let search = client.search(&users(), None, Vec::new()).await.unwrap();
    assert_eq!(search.collect().await.unwrap().len(), 1);
    client.direct_groups(BASE, &admin).await.unwrap();

    let expected = (Some(50), "the proxy is read-only".to_owned());
    let rename = ModifyDnRequest {
        entry: admin.clone(),
        new_rdn: "CN=Other".to_owned(),
        delete_old_rdn: true,
        new_superior: None,
    };
    assert_eq!(refusal(client.add(&group("New"), &[]).await), expected);
    assert_eq!(refusal(client.modify(&describe(&admin), &[]).await), expected);
    assert_eq!(refusal(client.rename(&rename, &[]).await), expected);
    assert_eq!(refusal(client.delete(&admin, &[]).await), expected);
    assert_eq!(refusal(client.set_password(BASE, &admin, "Second-1").await), expected);
    let changed = client.change_password(BASE, &admin, PASSWORD, "Second-1").await;
    assert_eq!(refusal(changed), expected);
    let role = OperationMasterRole::PdcEmulator;
    assert_eq!(
        refusal(client.seize_operation_master_role_for_good(role).await),
        expected
    );
    let enabled = client.enable_optional_feature_for_good(BASE, BASE).await;
    assert_eq!(refusal(enabled), expected);

    // The sessions go on, and nothing has changed.
    client.get(&admin, &[], &[]).await.unwrap();
    let search = client.search(&users(), None, Vec::new()).await.unwrap();
    let found = search.collect().await.unwrap();
    assert_eq!(found[0].entry.object_name, admin);
    assert!(found[0].entry.attribute("description").is_none());
}

#[tokio::test]
async fn lets_in_only_those_who_may() {
    let server = server();
    for (password, upstream) in [("wrong", PASSWORD), (TOKEN, "wrong"), (PASSWORD, PASSWORD)] {
        let mut client = client(&server, Policy::default(), password, upstream);
        let error = client.get("", &[], &[]).await.unwrap_err();
        assert!(
            matches!(error, Error::Adws(AdwsError::Refused(0x8009_030C))),
            "{error:?}"
        );
    }

    // The domain is optional, but not another one.
    for (name, may) in [
        ("GATE\\guest", true),
        ("guest", true),
        ("OTHER\\guest", false),
        ("nobody", false),
        ("banned", false),
        ("GATE\\banned", false),
    ] {
        let mut client = client_as(name, &server, Policy::default(), TOKEN, PASSWORD);
        assert_eq!(client.get("", &[], &[]).await.is_ok(), may, "{name}");
    }
}

#[tokio::test]
async fn shows_only_what_the_policy_allows() {
    let server = server();
    let mut admin = client(&server, Policy::default(), TOKEN, PASSWORD);
    let sales = format!("OU=Sales,{BASE}");
    let (alice, bob, boss) = (
        format!("CN=Alice,{sales}"),
        format!("CN=Bob,{BASE}"),
        format!("CN=Boss,{BASE}"),
    );
    let add = |dn: &str, attributes: &[(&str, &[&str])]| AddRequest {
        entry: dn.to_owned(),
        attributes: attributes
            .iter()
            .map(|(name, values)| PartialAttribute::new(*name, values.iter().copied()))
            .collect(),
    };
    for request in [
        add(&sales, &[("objectClass", &["organizationalUnit"])]),
        add(
            &bob,
            &[
                ("objectClass", &["user"]),
                ("objectSid", &["b"]),
                ("objectGUID", &["0123456789abcdeb"]),
            ],
        ),
        add(
            &alice,
            &[
                ("objectClass", &["user"]),
                ("objectSid", &["a"]),
                ("objectGUID", &["0123456789abcdea"]),
                ("cn", &["Alice"]),
                ("telephoneNumber", &["555"]),
                ("manager", &[&boss]),
                ("seeAlso", &[&boss, &sales]),
            ],
        ),
        add(
            &format!("CN=Team,{sales}"),
            &[
                ("objectClass", &["group"]),
                ("objectSid", &["t"]),
                ("member", &[&alice, &bob]),
            ],
        ),
    ] {
        admin.add(&request, &[]).await.unwrap();
    }

    let policy = Policy {
        subtrees: vec![sales.clone()],
        hidden_attributes: vec!["telephoneNumber".to_owned()],
        ..Policy::default()
    };
    let mut client = client(&server, policy, TOKEN, PASSWORD);
    let seen = |object: &ironldap_tokio::adws::Object| {
        let entry = &object.entry;
        assert_eq!(entry.object_name, alice);
        assert_eq!(entry.attribute("cn").unwrap().values, [b"Alice".to_vec()]);
        assert_eq!(entry.attribute("seeAlso").unwrap().values, [sales.clone().into_bytes()]);
        assert!(entry.attribute("telephoneNumber").is_none());
        assert!(entry.attribute("manager").is_none());
    };
    seen(&client.get(&alice, &[], &[]).await.unwrap());
    let one = client
        .get(&alice, &["telephoneNumber".to_owned(), "cn".to_owned()], &[])
        .await;
    assert_eq!(one.unwrap().entry.attributes.len(), 1);
    let mut request = users();
    assert_eq!(
        refusal(client.search(&request, None, Vec::new()).await.map(|_| ())).0,
        Some(50)
    );
    request.base_object = sales.clone();
    let search = client.search(&request, None, Vec::new()).await.unwrap();
    let found = search.collect().await.unwrap();
    assert_eq!(found.len(), 1);
    seen(&found[0]);

    let members = client
        .group_members(BASE, &format!("CN=Team,{sales}"), false)
        .await
        .unwrap();
    assert_eq!(members.iter().map(|member| &member.dn).collect::<Vec<_>>(), [&alice]);
    assert_eq!(refusal(client.get(&bob, &[], &[]).await).0, Some(50));
    assert_eq!(refusal(client.delete(&bob, &[]).await).0, Some(50));
    assert_eq!(refusal(client.direct_groups(BASE, &bob).await).0, Some(50));
    assert_eq!(refusal(client.domain().await).0, Some(50));

    // A refusal of the server says nothing of what is around.
    let error = client.get(&format!("CN=Gone,{sales}"), &[], &[]).await.unwrap_err();
    assert!(!format!("{error:?}").contains("best match"), "{error:?}");
    client.delete(&alice, &[]).await.unwrap();
}
