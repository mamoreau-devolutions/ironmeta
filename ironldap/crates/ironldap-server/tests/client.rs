//! The `ironldap` client against the server, over TCP: binds, searches, paging, ranged retrieval and every
//! write operation.

#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "common/memory.rs"]
mod memory;

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_pdu::{
    AttributeValueAssertion, Change, CompareRequest, Filter, ModifyDnRequest, ModifyOperation, ModifyRequest,
    PartialAttribute, ResultCode, SearchRequest, SearchScope,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client};

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

fn directory() -> Directory {
    let members: Vec<String> = (0..7).map(|i| format!("CN=User{i},CN=Users,{BASE}")).collect();
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("cn", vec!["Admin"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
                ("userAccountControl", vec!["512"]),
            ],
        )
        .with_entry(
            format!("CN=Group,{BASE}"),
            [
                ("objectClass", vec!["group"]),
                ("member", members.iter().map(String::as_str).collect()),
            ],
        );
    for (i, member) in members.iter().enumerate() {
        let disabled = if i % 2 == 0 { "514" } else { "512" };
        directory = directory.with_entry(
            member.as_str(),
            [
                ("objectClass", vec!["user".to_owned()]),
                ("cn", vec![format!("User{i}")]),
                ("userAccountControl", vec![disabled.to_owned()]),
            ],
        );
    }
    directory
}

async fn start(config: ServerConfig) -> (Server, u16) {
    let server = Server::new(directory(), config);
    let (port, _) = memory::serve(server.clone());
    (server, port)
}

async fn connect(port: u16, auth: Auth) -> ironldap_tokio::Result<Client> {
    let mut config = memory::client_config(port).with_auth(auth);
    config.allow_cleartext_password = true;
    Client::connect(&config).await
}

fn admin() -> Auth {
    Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    }
}

fn names(entries: &[ironldap_pdu::SearchResultEntry]) -> Vec<String> {
    let mut names: Vec<String> = entries.iter().map(|e| e.object_name.clone()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn binds() {
    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();

    let client = connect(port, Auth::Anonymous).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), "");
    let wrong = Auth::Simple {
        name: ADMIN.to_owned(),
        password: String::from("wrong"),
    };
    let error = client.rebind(wrong).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    client.rebind(admin()).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();
}

/// `GSS-SPNEGO` with NTLM: the client seals its messages on plain TCP, and the server answers through the layer.
#[tokio::test]
async fn ntlm_sealed() {
    let (server, port) = start(ServerConfig::default()).await;
    let credentials = |password: &str| Credentials::new("EXAMPLE\\Admin", password).with_package(SspiPackage::Ntlm);
    let client = connect(port, Auth::Sasl(credentials(PASSWORD))).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries.len(), 7);
    client
        .delete(format!("CN=User6,CN=Users,{BASE}"), Vec::new())
        .await
        .unwrap();
    assert_eq!(server.with_directory(|d| d.len()), 10);

    // A GSS-SPNEGO rebind runs through the layer in effect, then replaces it.
    client.rebind(Auth::Sasl(credentials(PASSWORD))).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));

    // A simple rebind drops the layer.
    client.rebind(admin()).await.unwrap();
    assert!(!client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();

    let error = connect(port, Auth::Sasl(credentials("wrong"))).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

/// Sicily NTLM: the challenge travels in the matchedDN, then the client seals as with `GSS-SPNEGO`.
#[tokio::test]
async fn sicily_sealed() {
    let (_server, port) = start(ServerConfig::default()).await;
    let credentials = |password: &str| Credentials::new("EXAMPLE\\Admin", password);
    let client = connect(port, Auth::Sicily(credentials(PASSWORD))).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries.len(), 7);

    // A Sicily rebind replaces the layer with its own.
    client.rebind(Auth::Sicily(credentials(PASSWORD))).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();

    let error = connect(port, Auth::Sicily(credentials("wrong"))).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

#[tokio::test]
async fn searches() {
    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, Auth::Anonymous).await.unwrap();

    let root = client.root_dse().await.unwrap();
    assert_eq!(root.default_naming_context.as_deref(), Some(BASE));

    let users = format!("CN=Users,{BASE}");
    let search = |scope, filter: &str| {
        SearchRequest::new(users.as_str(), scope, Filter::parse(filter).unwrap()).with_attributes(["cn"])
    };
    let (entries, _) = client
        .search(search(SearchScope::SingleLevel, "(objectClass=user)"), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries.len(), 8);
    assert!(
        entries
            .iter()
            .all(|e| e.attributes.len() == 1 && e.attributes[0].attr_type == "cn")
    );
    // No password comes back.
    let (entries, _) = client
        .search(search(SearchScope::BaseObject, "(cn=*)"), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert!(entries.is_empty(), "the container has no cn");
    let request = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::default());
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert!(entries[0].attribute("userPassword").is_none());

    // Disabled accounts, through Active Directory's bitwise matching rule.
    let (entries, _) = client
        .search(
            search(
                SearchScope::WholeSubtree,
                "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2)(cn=user*))",
            ),
            Vec::new(),
        )
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(names(&entries).len(), 4);

    let missing = SearchRequest::new(format!("CN=Nobody,{users}"), SearchScope::BaseObject, Filter::default());
    let error = client
        .search(missing, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT), "{error}");
    client.unbind().unwrap();
}

#[tokio::test]
async fn paging_and_limits() {
    let config = ServerConfig {
        size_limit: 5,
        ..ServerConfig::default()
    };
    let (_server, port) = start(config).await;
    let client = connect(port, Auth::Anonymous).await.unwrap();
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=user)").unwrap(),
    );

    let error = client
        .search(request.clone(), Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::SIZE_LIMIT_EXCEEDED), "{error}");
    // As a domain controller: no diagnostic message.
    let mut exchange = client
        .send(ironldap_pdu::ProtocolOp::SearchRequest(request.clone()), Vec::new())
        .unwrap();
    let done = loop {
        if let ironldap_pdu::ProtocolOp::SearchResultDone(result) = exchange.next().await.unwrap().unwrap().protocol_op
        {
            break result;
        }
    };
    assert_eq!(done.result_code, ResultCode::SIZE_LIMIT_EXCEEDED);
    assert_eq!(done.diagnostic_message, "");

    let mut paged = client.search_paged(request, 3, Vec::new());
    let mut count = 0;
    while let Some(_item) = paged.next().await.unwrap() {
        count += 1;
    }
    assert_eq!(count, 8);
    assert_eq!(paged.pages(), 3);
    client.unbind().unwrap();
}

#[tokio::test]
async fn ranged_values() {
    let config = ServerConfig {
        max_value_range: 3,
        ..ServerConfig::default()
    };
    let (_server, port) = start(config).await;
    let client = connect(port, Auth::Anonymous).await.unwrap();
    let group = format!("CN=Group,{BASE}");

    // A plain read gets the first range only.
    let request =
        SearchRequest::new(group.as_str(), SearchScope::BaseObject, Filter::default()).with_attributes(["member"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries[0].attributes[0].attr_type, "member;range=0-2");

    for page in [None, Some(2), Some(100)] {
        let values = client.read_all_values(&group, "member", page).await.unwrap();
        assert_eq!(values.len(), 7, "{page:?}");
    }
    client.unbind().unwrap();
}

#[tokio::test]
async fn writes() {
    let (server, port) = start(ServerConfig::default()).await;
    let anonymous = connect(port, Auth::Anonymous).await.unwrap();
    let error = anonymous
        .delete(format!("CN=User0,CN=Users,{BASE}"), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{error}"
    );
    anonymous.unbind().unwrap();

    let client = connect(port, admin()).await.unwrap();
    let ou = format!("OU=Staff,{BASE}");
    let add = |dn: &str, attributes: Vec<PartialAttribute>| ironldap_pdu::AddRequest {
        entry: dn.to_owned(),
        attributes,
    };
    client
        .add(
            add(&ou, vec![PartialAttribute::new("objectClass", ["organizationalUnit"])]),
            Vec::new(),
        )
        .await
        .unwrap();
    let bob = format!("CN=Bob,{ou}");
    client
        .add(
            add(
                &bob,
                vec![
                    PartialAttribute::new("objectClass", ["user"]),
                    PartialAttribute::new("logonCount", ["1"]),
                ],
            ),
            Vec::new(),
        )
        .await
        .unwrap();
    let error = client
        .add(
            add(
                &format!("CN=X,OU=Nowhere,{BASE}"),
                vec![PartialAttribute::new("objectClass", ["user"])],
            ),
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT), "{error}");

    let modify = ModifyRequest {
        object: bob.clone(),
        changes: vec![
            Change::new(ModifyOperation::Add, PartialAttribute::new("mail", ["bob@example.com"])),
            Change::new(ModifyOperation::Increment, PartialAttribute::new("logonCount", ["2"])),
        ],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let compare = |dn: &str, attribute: &str, value: &str| CompareRequest {
        entry: dn.to_owned(),
        ava: AttributeValueAssertion::new(attribute, value),
    };
    assert!(
        client
            .compare(compare(&bob, "logonCount", "3"), Vec::new())
            .await
            .unwrap()
    );
    assert!(
        !client
            .compare(compare(&bob, "mail", "x@example.com"), Vec::new())
            .await
            .unwrap()
    );

    // A failed change leaves the entry as it was.
    let modify = ModifyRequest {
        object: bob.clone(),
        changes: vec![
            Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("mail", ["new@example.com"]),
            ),
            Change::new(
                ModifyOperation::Delete,
                PartialAttribute::new("title", Vec::<&str>::new()),
            ),
        ],
    };
    let error = client.modify(modify, Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_ATTRIBUTE), "{error}");
    assert!(
        client
            .compare(compare(&bob, "mail", "bob@example.com"), Vec::new())
            .await
            .unwrap()
    );

    let error = client.delete(ou.clone(), Vec::new()).await.unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::NOT_ALLOWED_ON_NON_LEAF),
        "{error}"
    );

    // Renaming the OU moves Bob with it.
    let rename = ModifyDnRequest {
        entry: ou.clone(),
        new_rdn: String::from("OU=People"),
        delete_old_rdn: true,
        new_superior: None,
    };
    client.modify_dn(rename, Vec::new()).await.unwrap();
    let moved = format!("CN=Bob,OU=People,{BASE}");
    assert!(server.with_directory(|d| d.get(&moved).is_some() && d.get(&bob).is_none()));
    let people = server
        .with_directory(|d| d.get(&format!("OU=People,{BASE}")).cloned())
        .unwrap();
    assert_eq!(people.values("ou"), [b"People".to_vec()]);

    let move_bob = ModifyDnRequest {
        entry: moved.clone(),
        new_rdn: String::from("CN=Robert"),
        delete_old_rdn: false,
        new_superior: Some(format!("CN=Users,{BASE}")),
    };
    client.modify_dn(move_bob, Vec::new()).await.unwrap();
    let robert = format!("CN=Robert,CN=Users,{BASE}");
    assert!(client.compare(compare(&robert, "cn", "Bob"), Vec::new()).await.unwrap());
    client.delete(robert, Vec::new()).await.unwrap();
    client.delete(format!("OU=People,{BASE}"), Vec::new()).await.unwrap();
    assert_eq!(server.with_directory(|d| d.len()), 11);
    client.unbind().unwrap();
}

/// `unicodePwd` as Active Directory takes it: refused in clear text, then changed and reset through a sealed
/// NTLM layer, and the new passwords work.
#[tokio::test]
async fn passwords() {
    let (_server, port) = start(ServerConfig::default()).await;
    let code = |result: ironldap_tokio::Result<()>| match result {
        Err(ironldap_tokio::Error::Operation { result, .. }) => result.result_code,
        other => panic!("{other:?}"),
    };
    let plain = connect(port, admin()).await.unwrap();
    assert_eq!(
        code(plain.reset_password(ADMIN, "N3w-p@ss").await),
        ResultCode::UNWILLING_TO_PERFORM
    );
    plain.unbind().unwrap();

    let ntlm =
        |password: &str| Auth::Sasl(Credentials::new("EXAMPLE\\Admin", password).with_package(SspiPackage::Ntlm));
    let client = connect(port, ntlm(PASSWORD)).await.unwrap();
    assert_eq!(
        code(client.change_password(ADMIN, "wrong", "N3w-p@ss").await),
        ResultCode::CONSTRAINT_VIOLATION
    );
    client.change_password(ADMIN, PASSWORD, "N3w-p@ss").await.unwrap();
    client.unbind().unwrap();
    assert!(connect(port, ntlm(PASSWORD)).await.is_err());
    let client = connect(port, ntlm("N3w-p@ss")).await.unwrap();
    client.reset_password(ADMIN, PASSWORD).await.unwrap();
    client.unbind().unwrap();
    connect(port, admin()).await.unwrap().unbind().unwrap();
}

/// Server-side sorting (RFC 2891): by one key or several, reversed, numerically, with and without paging.
#[tokio::test]
async fn sorting() {
    use ironldap_pdu::Control;
    use ironldap_pdu::controls::{SortKey, SortRequest, SortResponse};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let request = || {
        SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap())
            .with_attributes(["cn"])
    };
    let sort = |keys: &[(&str, bool)]| {
        let keys = keys
            .iter()
            .map(|&(attribute, reverse)| SortKey {
                reverse_order: reverse,
                ..SortKey::new(attribute)
            })
            .collect();
        Control::from_value(&SortRequest { keys }, true).unwrap()
    };
    let cns = |entries: &[ironldap_pdu::SearchResultEntry]| -> Vec<String> {
        entries
            .iter()
            .map(|e| e.attribute("cn").unwrap().str_values().next().unwrap().to_owned())
            .collect()
    };

    let (entries, done) = client
        .search(request(), vec![sort(&[("cn", true)])])
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(
        cns(&entries),
        ["User6", "User5", "User4", "User3", "User2", "User1", "User0"]
    );
    let response: SortResponse = ironldap_pdu::find_control(&done.controls).unwrap().unwrap();
    assert_eq!(response.sort_result, ResultCode::SUCCESS);

    // Enabled accounts (512) before disabled ones (514), each by name.
    let (entries, _) = client
        .search(request(), vec![sort(&[("userAccountControl", false), ("cn", false)])])
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(
        cns(&entries),
        ["User1", "User3", "User5", "User0", "User2", "User4", "User6"]
    );

    // The order holds across pages, and entries without the key come last.
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=*)").unwrap(),
    )
    .with_attributes(["cn"]);
    let entries = client
        .search_paged(request, 2, vec![sort(&[("cn", false)])])
        .collect()
        .await
        .unwrap();
    let named: Vec<String> = entries
        .iter()
        .filter_map(|e| Some(e.attribute("cn")?.str_values().next()?.to_owned()))
        .collect();
    assert_eq!(named.first().map(String::as_str), Some("Admin"));
    assert_eq!(named.last().map(String::as_str), Some("User6"));
    assert_eq!(named.len(), 8);
    assert!(entries.iter().skip(8).all(|e| e.attribute("cn").is_none()));
    client.unbind().unwrap();
}

/// Virtual list views: windows by offset (exact and scaled from an estimate) and by value, over a sorted list,
/// offsets 0 and past the end, and the error without a sort.
#[tokio::test]
async fn virtual_list_views() {
    use ironldap_pdu::Control;
    use ironldap_pdu::controls::{SortKey, SortRequest, VlvRequest, VlvResponse, VlvTarget};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let sort = Control::from_value(
        &SortRequest {
            keys: vec![SortKey::new("cn")],
        },
        true,
    )
    .unwrap();
    let view = |before: u32, after: u32, target: VlvTarget| {
        let request = VlvRequest {
            before_count: before,
            after_count: after,
            target,
            context_id: None,
        };
        Control::from_value(&request, true).unwrap()
    };
    let run = |controls: Vec<Control>| {
        let client = client.clone();
        async move {
            let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap())
                .with_attributes(["cn"]);
            let mut search = client.search(request, controls).await.unwrap();
            let mut cns = Vec::new();
            // The final controls, whether the search succeeded or not.
            let controls = loop {
                match search.next().await {
                    Ok(Some(ironldap_tokio::SearchItem::Entry(entry))) => {
                        cns.push(entry.attribute("cn").unwrap().str_values().next().unwrap().to_owned());
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break search.done().unwrap().controls.clone(),
                    Err(ironldap_tokio::Error::Operation { controls, .. }) => break controls,
                    Err(error) => panic!("{error}"),
                }
            };
            (cns, controls)
        }
    };
    let response = |controls: &[Control]| -> VlvResponse { ironldap_pdu::find_control(controls).unwrap().unwrap() };

    let by_offset = |offset, content_count| VlvTarget::ByOffset { offset, content_count };
    let (cns, done) = run(vec![sort.clone(), view(1, 1, by_offset(3, 0))]).await;
    assert_eq!(cns, ["User1", "User2", "User3"]);
    let vlv = response(&done);
    assert_eq!(
        (vlv.target_position, vlv.content_count, vlv.result),
        (3, 7, ResultCode::SUCCESS)
    );

    // The client thinks the list holds 100 entries: the middle of it is the 4th of 7.
    let (cns, done) = run(vec![sort.clone(), view(0, 0, by_offset(50, 100))]).await;
    assert_eq!(cns, ["User3"]);
    assert_eq!(response(&done).target_position, 4);

    let (cns, done) = run(vec![
        sort.clone(),
        view(0, 5, VlvTarget::GreaterThanOrEqual(b"user5".to_vec())),
    ])
    .await;
    assert_eq!(cns, ["User5", "User6"]);
    assert_eq!(response(&done).target_position, 6);

    // Past the end: the target is one after the last entry, the window holds the ones before it.
    let (cns, done) = run(vec![
        sort.clone(),
        view(2, 2, VlvTarget::GreaterThanOrEqual(b"zzz".to_vec())),
    ])
    .await;
    assert_eq!(cns, ["User5", "User6"]);
    assert_eq!(response(&done).target_position, 8);

    let (cns, done) = run(vec![view(0, 1, by_offset(1, 0))]).await;
    assert!(cns.is_empty());
    assert_eq!(response(&done).result, ResultCode::SORT_CONTROL_MISSING);
    // Offsets 0 and past the end are the last entry, as on Active Directory.
    for offset in [0, 100] {
        let (cns, done) = run(vec![sort.clone(), view(1, 1, by_offset(offset, 0))]).await;
        assert_eq!(cns, ["User5", "User6"], "{offset}");
        assert_eq!(response(&done).target_position, 7);
    }
    client.unbind().unwrap();
}

/// DirSync: a first search returns every entry, the next only what changed since its cookie (changed
/// attributes only, new and renamed entries, and tombstones of deleted ones).
#[tokio::test]
async fn dirsync() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let sync_attributes = |cookie: Vec<u8>, attributes: &'static [&'static str]| {
        let client = client.clone();
        async move {
            let control = DirSyncRequest(DirSyncRequestValue {
                flags: DirSyncFlags::empty(),
                max_bytes: 0,
                cookie,
            });
            let request = SearchRequest::new(
                BASE,
                SearchScope::WholeSubtree,
                Filter::parse("(objectClass=user)").unwrap(),
            )
            .with_attributes(attributes.iter().copied());
            let (entries, done) = client
                .search(request, vec![Control::from_value(&control, true).unwrap()])
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let response: DirSyncResponse = ironldap_pdu::find_control(&done.controls).unwrap().unwrap();
            assert!(!response.more_results);
            (entries, response.cookie)
        }
    };
    let sync = |cookie: Vec<u8>| sync_attributes(cookie, &[]);
    let attribute_names = |entry: &ironldap_pdu::SearchResultEntry| -> Vec<String> {
        let mut names: Vec<String> = entry
            .attributes
            .iter()
            .map(|a| a.attr_type.to_ascii_lowercase())
            .collect();
        names.sort();
        names
    };

    let (entries, cookie) = sync(Vec::new()).await;
    assert_eq!(entries.len(), 8);
    let admin_entry = entries.iter().find(|e| e.object_name == ADMIN).unwrap();
    assert!(admin_entry.attribute("userPassword").is_none());
    assert!(admin_entry.attribute("sAMAccountName").is_some());
    let (entries, cookie) = sync(cookie).await;
    assert!(entries.is_empty());

    let user = |i: u32| format!("CN=User{i},CN=Users,{BASE}");
    let modify = ModifyRequest {
        object: user(1),
        changes: vec![Change::new(
            ModifyOperation::Add,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    client.delete(user(2), Vec::new()).await.unwrap();
    let add = ironldap_pdu::AddRequest {
        entry: user(7),
        attributes: vec![PartialAttribute::new("objectClass", ["user"])],
    };
    client.add(add, Vec::new()).await.unwrap();
    let rename = ModifyDnRequest {
        entry: user(3),
        new_rdn: String::from("CN=User9"),
        delete_old_rdn: true,
        new_superior: None,
    };
    client.modify_dn(rename, Vec::new()).await.unwrap();
    // Not a user: filtered out.
    let modify = ModifyRequest {
        object: format!("CN=Group,{BASE}"),
        changes: vec![Change::new(
            ModifyOperation::Add,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();

    // Asking for description only: the one entry whose description changed, not the deletion or the others.
    let (entries, _) = sync_attributes(cookie.clone(), &["description"]).await;
    assert_eq!(names(&entries), [user(1)]);

    let (entries, cookie) = sync(cookie).await;
    let by_dn = |dn: &str| entries.iter().find(|e| e.object_name == dn).unwrap();
    assert_eq!(entries.len(), 4, "{entries:?}");
    assert_eq!(attribute_names(by_dn(&user(1))), ["description"]);
    assert_eq!(attribute_names(by_dn(&user(7))), ["cn", "objectclass"]);
    assert_eq!(attribute_names(by_dn(&user(9))), ["cn"]);
    // The deletion, under the deleted object's name.
    let tombstone = entries
        .iter()
        .find(|e| e.object_name.starts_with("CN=User2\\0ADEL:"))
        .unwrap();
    assert!(tombstone.object_name.ends_with(&format!(",CN=Deleted Objects,{BASE}")));
    assert_eq!(tombstone.attribute("isDeleted").unwrap().values, [b"TRUE".to_vec()]);
    assert!(sync(cookie).await.0.is_empty());

    // A DirSync search starts at a naming context, and its cookie is the server's.
    let control = DirSyncRequest(DirSyncRequestValue {
        flags: DirSyncFlags::empty(),
        max_bytes: 0,
        cookie: vec![1, 2, 3],
    });
    for (base, control) in [
        (
            format!("CN=Users,{BASE}"),
            DirSyncRequest(DirSyncRequestValue {
                cookie: Vec::new(),
                ..control.0.clone()
            }),
        ),
        (BASE.to_owned(), control),
    ] {
        let request = SearchRequest::new(
            base,
            SearchScope::WholeSubtree,
            Filter::parse("(objectClass=*)").unwrap(),
        );
        let result = client
            .search(request, vec![Control::from_value(&control, true).unwrap()])
            .await
            .unwrap()
            .collect()
            .await;
        match result {
            Err(ironldap_tokio::Error::Operation { result, .. }) => {
                assert_eq!(result.result_code, ResultCode::UNWILLING_TO_PERFORM);
            }
            other => panic!("{other:?}"),
        }
    }
    client.unbind().unwrap();
}

/// DirSync with `LDAP_DIRSYNC_INCREMENTAL_VALUES`: the changed `member` values only, added ones as
/// `member;range=1-1` and removed ones as `member;range=0-0`, as a domain controller returns them; without the
/// flag, every value.
#[tokio::test]
async fn dirsync_incremental_values() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let group = format!("CN=Group,{BASE}");
    let user = |i: u32| format!("CN=User{i},CN=Users,{BASE}");
    let sync = |cookie: Vec<u8>, flags: DirSyncFlags| {
        let client = client.clone();
        async move {
            let control = DirSyncRequest(DirSyncRequestValue {
                flags,
                max_bytes: 0,
                cookie,
            });
            let request = SearchRequest::new(
                BASE,
                SearchScope::WholeSubtree,
                Filter::parse("(objectClass=group)").unwrap(),
            )
            .with_attributes(["member"]);
            let (entries, done) = client
                .search(request, vec![Control::from_value(&control, true).unwrap()])
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let response: DirSyncResponse = ironldap_pdu::find_control(&done.controls).unwrap().unwrap();
            let attributes: Vec<(String, Vec<String>)> = entries
                .iter()
                .flat_map(|e| &e.attributes)
                .map(|a| (a.attr_type.clone(), a.str_values().map(str::to_owned).collect()))
                .collect();
            (attributes, response.cookie)
        }
    };
    let iv = DirSyncFlags::INCREMENTAL_VALUES;

    let (first, cookie) = sync(Vec::new(), iv).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, "member;range=1-1");
    assert_eq!(first[0].1.len(), 7);

    let modify = ModifyRequest {
        object: group.clone(),
        changes: vec![
            Change::new(ModifyOperation::Add, PartialAttribute::new("member", [ADMIN])),
            Change::new(ModifyOperation::Delete, PartialAttribute::new("member", [user(1)])),
        ],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let (changed, _) = sync(cookie.clone(), iv).await;
    assert_eq!(
        changed,
        [
            (String::from("member;range=1-1"), vec![ADMIN.to_owned()]),
            (String::from("member;range=0-0"), vec![user(1)]),
        ]
    );
    // Without the flag, the whole attribute.
    let (whole, _) = sync(cookie.clone(), DirSyncFlags::empty()).await;
    assert_eq!(whole.len(), 1);
    assert_eq!((whole[0].0.as_str(), whole[0].1.len()), ("member", 7));

    // A value added then removed again counts as removed; a replace removes what it drops.
    let modify = ModifyRequest {
        object: group,
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("member", [user(0)]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let (replaced, _) = sync(cookie, iv).await;
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    assert_eq!(replaced[0].0, "member;range=0-0");
    let mut removed = replaced[0].1.clone();
    removed.sort();
    let mut expected: Vec<String> = [1, 2, 3, 4, 5, 6].into_iter().map(user).collect();
    expected.push(ADMIN.to_owned());
    expected.sort();
    assert_eq!(removed, expected);
    client.unbind().unwrap();
}

/// An attribute scoped query (`LDAP_SERVER_ASQ_OID`), as a domain controller answers it: the entries the
/// group's `member` names, filtered and sorted like any search; a member the directory does not hold makes the
/// result `affectsMultipleDSAs`; another scope or an attribute that is not DN-valued fails the search with
/// `unavailableCriticalExtension`, the reason in the response control.
#[tokio::test]
async fn attribute_scoped_query() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{Asq, AsqResponse};
    use ironldap_pdu::controls::{SortKey, SortRequest};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let group = format!("CN=Group,{BASE}");
    let user = |i: u32| format!("CN=User{i},CN=Users,{BASE}");
    let asq = |attribute: &str| {
        Control::from_value(
            &Asq {
                source_attribute: attribute.to_owned(),
            },
            true,
        )
        .unwrap()
    };
    let query = |scope: SearchScope, filter: &str, controls: Vec<Control>| {
        let request = SearchRequest::new(&group, scope, Filter::parse(filter).unwrap()).with_attributes(["1.1"]);
        let client = client.clone();
        async move {
            match client.search(request, controls).await.unwrap().collect().await {
                Ok((entries, done)) => {
                    let response: Option<AsqResponse> = ironldap_pdu::find_control(&done.controls).unwrap();
                    Ok((
                        entries.into_iter().map(|e| e.object_name).collect::<Vec<_>>(),
                        response.map(|r| r.result),
                    ))
                }
                Err(ironldap_tokio::Error::Operation { result, controls, .. }) => {
                    let response: Option<AsqResponse> = ironldap_pdu::find_control(&controls).unwrap();
                    Err((result.result_code, response.map(|r| r.result)))
                }
                Err(error) => panic!("{error}"),
            }
        }
    };
    let ok = Some(ResultCode::SUCCESS);

    // The members, in the order of the attribute; then filtered (the enabled ones), and sorted.
    let (members, result) = query(SearchScope::BaseObject, "(objectClass=*)", vec![asq("member")])
        .await
        .unwrap();
    assert_eq!(members, (0..7).map(user).collect::<Vec<_>>());
    assert_eq!(result, ok);
    let sort = Control::from_value(
        &SortRequest {
            keys: vec![SortKey {
                reverse_order: true,
                ..SortKey::new("cn")
            }],
        },
        false,
    )
    .unwrap();
    let enabled = query(
        SearchScope::BaseObject,
        "(userAccountControl=512)",
        vec![asq("member"), sort],
    )
    .await;
    assert_eq!(enabled, Ok(([5, 3, 1].map(user).to_vec(), ok)));

    // A member that is not in the directory: the others, and a partial result.
    let modify = ModifyRequest {
        object: group.clone(),
        changes: vec![Change::new(
            ModifyOperation::Add,
            PartialAttribute::new("member", [format!("CN=Ghost,{BASE}")]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let (members, result) = query(SearchScope::BaseObject, "(objectClass=*)", vec![asq("member")])
        .await
        .unwrap();
    assert_eq!(members.len(), 7);
    assert_eq!(result, Some(ResultCode::AFFECTS_MULTIPLE_DSAS));

    // Refusals, whether the control is critical or not.
    let refused = |code| Err((ResultCode::UNAVAILABLE_CRITICAL_EXTENSION, Some(code)));
    let one_level = query(SearchScope::SingleLevel, "(objectClass=*)", vec![asq("member")]).await;
    assert_eq!(one_level, refused(ResultCode::UNWILLING_TO_PERFORM));
    let not_dn = query(SearchScope::BaseObject, "(objectClass=*)", vec![asq("objectClass")]).await;
    assert_eq!(not_dn, refused(ResultCode::INVALID_ATTRIBUTE_SYNTAX));
    let mut optional = asq("objectClass");
    optional.criticality = false;
    let not_dn = query(SearchScope::BaseObject, "(objectClass=*)", vec![optional]).await;
    assert_eq!(not_dn, refused(ResultCode::INVALID_ATTRIBUTE_SYNTAX));
    // A DN-valued attribute the entry does not have: no entries.
    let managers = query(SearchScope::BaseObject, "(objectClass=*)", vec![asq("managedBy")]).await;
    assert_eq!(managers, Ok((Vec::new(), ok)));
    client.unbind().unwrap();
}

/// The extended DN control (`LDAP_SERVER_EXTENDED_DN_OID`), as a domain controller answers it: the entry's DN
/// and the DN values of `member` become `<GUID=…>;<SID=…>;dn` from the named entries' `objectGUID` and
/// `objectSid`, as strings or (without a control value) in hexadecimal.
#[tokio::test]
async fn extended_dn() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{ExtendedDn, ExtendedDnFormat};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let group = format!("CN=Group,{BASE}");
    let user1 = format!("CN=User1,CN=Users,{BASE}");
    // The example values of [MS-ADTS] 3.1.1.3.4.1.5.
    let guid: Vec<u8> = vec![
        0xb3, 0xd4, 0xbf, 0xbd, 0x3c, 0x45, 0xee, 0x42, 0x98, 0xe2, 0x7b, 0x4a, 0x69, 0x8a, 0x61, 0xb8,
    ];
    let sid: Vec<u8> = vec![
        0x01, 0x05, 0, 0, 0, 0, 0, 0x05, 0x15, 0, 0, 0, 0x61, 0xeb, 0x5b, 0x8c, 0x50, 0xef, 0x70, 0x5b, 0xef, 0xda,
        0x80, 0x8b, 0xf4, 0x01, 0, 0,
    ];
    let mut group_guid = guid.clone();
    group_guid[0] = 0x00;
    for (dn, attributes) in [
        (
            user1.clone(),
            vec![
                PartialAttribute::new("objectGUID", [guid.clone()]),
                PartialAttribute::new("objectSid", [sid]),
            ],
        ),
        (group.clone(), vec![PartialAttribute::new("objectGUID", [group_guid])]),
    ] {
        let modify = ModifyRequest {
            object: dn,
            changes: attributes
                .into_iter()
                .map(|a| Change::new(ModifyOperation::Replace, a))
                .collect(),
        };
        client.modify(modify, Vec::new()).await.unwrap();
    }
    let search = |format: Option<ExtendedDnFormat>| {
        let request = SearchRequest::new(
            &group,
            SearchScope::BaseObject,
            Filter::parse("(objectClass=*)").unwrap(),
        )
        .with_attributes(["member"]);
        let control = Control::from_value(&ExtendedDn { format }, true).unwrap();
        let client = client.clone();
        async move {
            let (entries, _) = client
                .search(request, vec![control])
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let entry = entries.into_iter().next().unwrap();
            let members: Vec<String> = entry
                .attribute("member")
                .unwrap()
                .str_values()
                .map(str::to_owned)
                .collect();
            (entry.object_name, members)
        }
    };

    let (name, members) = search(Some(ExtendedDnFormat::String)).await;
    assert_eq!(name, format!("<GUID=bdbfd400-453c-42ee-98e2-7b4a698a61b8>;{group}"));
    assert_eq!(
        members[1],
        format!(
            "<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;<SID=S-1-5-21-2354834273-1534127952-2340477679-500>;{user1}"
        )
    );
    // Entries without objectGUID keep their DN.
    assert_eq!(members[0], format!("CN=User0,CN=Users,{BASE}"));
    let (_, members) = search(None).await;
    assert_eq!(
        members[1],
        format!(
            "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;<SID=01050000000000051500000061eb5b8c50ef705befda808bf4010000>;{user1}"
        )
    );
    client.unbind().unwrap();
}

/// The tree delete control (`LDAP_SERVER_TREE_DELETE_OID`): a delete of an entry with children fails with
/// `notAllowedOnNonLeaf` without it, and removes the whole subtree with it, as on a domain controller.
#[tokio::test]
async fn tree_delete() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::TreeDelete;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let users = format!("CN=Users,{BASE}");
    let error = client.delete(&users, Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NOT_ALLOWED_ON_NON_LEAF));

    let control = Control::from_value(&TreeDelete, true).unwrap();
    client.delete(&users, vec![control]).await.unwrap();
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=*)").unwrap(),
    )
    .with_attributes(["1.1"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(names(&entries), [format!("CN=Group,{BASE}"), BASE.to_owned()]);
    client.unbind().unwrap();
}

/// Deleted objects, as a domain controller shows them: after a delete, a search finds the entry only with
/// `LDAP_SERVER_SHOW_DELETED`, as `CN=<name>\0ADEL:<guid>,CN=Deleted Objects,<naming context>` with
/// `isDeleted` and `lastKnownParent`; a modify with the control that removes `isDeleted` and sets
/// `distinguishedName` restores it.
#[tokio::test]
async fn deleted_objects() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::ShowDeleted;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let user2 = format!("CN=User2,CN=Users,{BASE}");
    let show_deleted = || vec![Control::from_value(&ShowDeleted, true).unwrap()];
    let find = |controls: Vec<Control>| {
        let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User2)").unwrap());
        let client = client.clone();
        async move {
            client
                .search(request, controls)
                .await
                .unwrap()
                .collect()
                .await
                .unwrap()
                .0
        }
    };
    client.delete(&user2, Vec::new()).await.unwrap();
    assert!(find(Vec::new()).await.is_empty());
    let shown = find(show_deleted()).await;
    assert_eq!(shown.len(), 1);
    let deleted = &shown[0];
    // This server makes the GUID of an entry that has none from the USN of the deletion.
    let guid = deleted.attribute("objectGUID").unwrap().values[0].clone();
    let expected = format!(
        "CN=User2\\0ADEL:{},CN=Deleted Objects,{BASE}",
        ironldap_pdu::ad::guid_string(&guid).unwrap()
    );
    assert_eq!(deleted.object_name, expected);
    assert_eq!(deleted.attribute("isDeleted").unwrap().values, [b"TRUE".to_vec()]);
    assert_eq!(
        deleted.attribute("lastKnownParent").unwrap().values,
        [format!("CN=Users,{BASE}").into_bytes()]
    );

    // A restore needs the control, and a parent for the new DN.
    let restore = |dn: &str| ModifyRequest {
        object: expected.clone(),
        changes: vec![
            Change::new(
                ModifyOperation::Delete,
                PartialAttribute::new("isDeleted", Vec::<Vec<u8>>::new()),
            ),
            Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("distinguishedName", [dn]),
            ),
        ],
    };
    let error = client.modify(restore(&user2), Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    let error = client
        .modify(restore(&format!("CN=User2,OU=Nowhere,{BASE}")), show_deleted())
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    client.modify(restore(&user2), show_deleted()).await.unwrap();
    let restored = find(Vec::new()).await;
    assert_eq!(names(&restored), [user2]);
    assert!(restored[0].attribute("isDeleted").is_none());
    assert_eq!(restored[0].attribute("objectGUID").unwrap().values, [guid]);
    assert!(
        find(show_deleted())
            .await
            .iter()
            .all(|e| e.attribute("isDeleted").is_none())
    );
    client.unbind().unwrap();
}

/// The permissive modify control (`LDAP_SERVER_PERMISSIVE_MODIFY_OID`): adding a value the attribute has and
/// deleting one it lacks fail without it, and succeed with it, as on a domain controller.
#[tokio::test]
async fn permissive_modify() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::PermissiveModify;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let change = |operation, value: &str| ModifyRequest {
        object: ADMIN.to_owned(),
        changes: vec![Change::new(operation, PartialAttribute::new("cn", [value]))],
    };
    let permissive = || vec![Control::from_value(&PermissiveModify, false).unwrap()];
    let error = client
        .modify(change(ModifyOperation::Add, "Admin"), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS));
    let error = client
        .modify(change(ModifyOperation::Delete, "Nobody"), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_ATTRIBUTE));
    client
        .modify(change(ModifyOperation::Add, "Admin"), permissive())
        .await
        .unwrap();
    client
        .modify(change(ModifyOperation::Delete, "Nobody"), permissive())
        .await
        .unwrap();
    let request = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::default()).with_attributes(["cn"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries[0].attribute("cn").unwrap().values, [b"Admin".to_vec()]);
    client.unbind().unwrap();
}

/// The verify name control (`LDAP_SERVER_VERIFY_NAME_OID`): an add or modify naming a global catalog the server
/// knows proceeds, one naming another fails with `unavailable`, as on a domain controller; the DN input control
/// (`LDAP_SERVER_DN_INPUT_OID`) is accepted, even critical.
#[tokio::test]
async fn verify_name_and_dn_input() {
    use ironldap_pdu::AddRequest;
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{DnInput, VerifyName};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let change = |value: &str| ModifyRequest {
        object: ADMIN.to_owned(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", [value]),
        )],
    };
    let verify = |server: &str| {
        let value = VerifyName {
            flags: 0,
            server_name: server.to_owned(),
        };
        vec![Control::from_value(&value, true).unwrap()]
    };
    client.modify(change("known"), verify("DC.Example.com")).await.unwrap();
    let error = client
        .modify(change("unknown"), verify("gc.elsewhere.invalid"))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE));
    let add = AddRequest {
        entry: format!("CN=Verified,{BASE}"),
        attributes: vec![PartialAttribute::new("objectClass", ["group"])],
    };
    let error = client.add(add, verify("gc.elsewhere.invalid")).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE));

    let input = DnInput {
        input_dn: ADMIN.to_owned(),
    };
    let request =
        SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::default()).with_attributes(["description"]);
    let (entries, _) = client
        .search(request, vec![Control::from_value(&input, true).unwrap()])
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries[0].attribute("description").unwrap().values, [b"known".to_vec()]);
    client.unbind().unwrap();
}

/// Change notifications (`LDAP_SERVER_NOTIFICATION_OID`), as a domain controller sends them: a search with the
/// control stays open and sends the entries in its scope that change (with the attributes asked for), deleted
/// ones under their deleted name, and nothing for changes elsewhere; a filter other than `(objectClass=*)` is
/// refused.
#[tokio::test]
async fn change_notifications() {
    use std::time::Duration;

    use ironldap_pdu::ad::Notification;
    use ironldap_pdu::{AddRequest, Control};
    use ironldap_tokio::SearchItem;

    async fn next(search: &mut ironldap_tokio::Search) -> Option<ironldap_pdu::SearchResultEntry> {
        match tokio::time::timeout(Duration::from_secs(5), search.next()).await {
            Ok(Ok(Some(SearchItem::Entry(entry)))) => Some(entry),
            _ => None,
        }
    }

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let watcher = connect(port, admin()).await.unwrap();
    let users = format!("CN=Users,{BASE}");
    let notification = || vec![Control::from_value(&Notification, true).unwrap()];
    let watch = |filter: &str| {
        SearchRequest::new(&users, SearchScope::SingleLevel, Filter::parse(filter).unwrap())
            .with_attributes(["description"])
    };
    let error = watcher
        .search(watch("(cn=*)"), notification())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));

    let mut search = watcher.search(watch("(objectClass=*)"), notification()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), search.next())
            .await
            .is_err()
    );
    let describe = |dn: String| ModifyRequest {
        object: dn,
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    // Out of scope, then in scope: only the second comes.
    client
        .modify(describe(format!("CN=Group,{BASE}")), Vec::new())
        .await
        .unwrap();
    client
        .modify(describe(format!("CN=User1,{users}")), Vec::new())
        .await
        .unwrap();
    let changed = next(&mut search).await.unwrap();
    assert_eq!(changed.object_name, format!("CN=User1,{users}"));
    assert_eq!(changed.attribute("description").unwrap().values, [b"changed".to_vec()]);
    let add = AddRequest {
        entry: format!("CN=New,{users}"),
        attributes: vec![PartialAttribute::new("objectClass", ["user"])],
    };
    client.add(add, Vec::new()).await.unwrap();
    let added = next(&mut search).await.unwrap();
    assert_eq!(added.object_name, format!("CN=New,{users}"));
    assert!(added.attribute("description").is_none());
    // A deletion comes under the deleted object's name.
    client.delete(format!("CN=New,{users}"), Vec::new()).await.unwrap();
    let deleted = next(&mut search).await.unwrap();
    assert!(
        deleted.object_name.starts_with("CN=New\\0ADEL:")
            && deleted.object_name.ends_with(&format!(",CN=Deleted Objects,{BASE}")),
        "{}",
        deleted.object_name
    );
    // A bind ends the operations in progress (RFC 4511 4.2.1): no more changes.
    watcher.rebind(admin()).await.unwrap();
    client
        .modify(describe(format!("CN=User1,{users}")), Vec::new())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), search.next())
            .await
            .is_err()
    );
    drop(search);
    client.unbind().unwrap();
    watcher.unbind().unwrap();
}

/// DirSync in rounds: a round returns at most the size limit's worth of entries, oldest changes first, and says
/// there are more; `Client::dirsync` goes on until the server is done and gets what one round gives without a
/// limit, then nothing more from its cookie.
#[tokio::test]
async fn dirsync_rounds() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse};

    let request = || {
        SearchRequest::new(
            BASE,
            SearchScope::WholeSubtree,
            Filter::parse("(objectClass=*)").unwrap(),
        )
        .with_attributes(["cn"])
    };
    let names = |entries: Vec<ironldap_pdu::SearchResultEntry>| {
        let mut names: Vec<String> = entries.into_iter().map(|e| e.object_name).collect();
        names.sort();
        names
    };
    let (_unlimited, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let (all, _) = client
        .dirsync(request(), DirSyncFlags::empty(), Vec::new())
        .await
        .unwrap();
    client.unbind().unwrap();
    assert!(all.len() > 4, "{}", all.len());

    let config = ServerConfig {
        size_limit: 2,
        ..ServerConfig::default()
    };
    let (_limited, port) = start(config).await;
    let client = connect(port, admin()).await.unwrap();
    let control = DirSyncRequest(DirSyncRequestValue {
        flags: DirSyncFlags::empty(),
        max_bytes: 0,
        cookie: Vec::new(),
    });
    let (first, done) = client
        .search(request(), vec![Control::from_value(&control, true).unwrap()])
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let response: DirSyncResponse = ironldap_pdu::find_control(&done.controls).unwrap().unwrap();
    assert!(response.more_results);
    assert_eq!(first.len(), 2);

    let (rounds, cookie) = client
        .dirsync(request(), DirSyncFlags::empty(), Vec::new())
        .await
        .unwrap();
    assert_eq!(names(rounds), names(all));
    let (again, _) = client.dirsync(request(), DirSyncFlags::empty(), cookie).await.unwrap();
    assert!(again.is_empty());
    client.unbind().unwrap();
}

/// `LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID`, as on a domain controller: a count out of the range turns the
/// search's success into `constraintViolation`, and the entries still come.
#[tokio::test]
async fn expected_entry_count() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::ExpectedEntryCount;
    use ironldap_tokio::SearchItem;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let count = |min, max| {
        let request = SearchRequest::new(
            format!("CN=User1,CN=Users,{BASE}"),
            SearchScope::BaseObject,
            Filter::parse("(objectClass=*)").unwrap(),
        );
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
    assert_eq!(count(1, 1).await, (1, None));
    assert_eq!(count(2, 5).await, (1, Some(ResultCode::CONSTRAINT_VIOLATION)));
    assert_eq!(count(0, 0).await, (1, Some(ResultCode::CONSTRAINT_VIOLATION)));
    client.unbind().unwrap();
}

/// The password history, as on a domain controller with `pwdHistoryLength` set: a user's change to a password
/// in the history fails with `constraintViolation`; an administrator's reset ignores the history, unless
/// `LDAP_SERVER_POLICY_HINTS_OID` asks for it, and then fails with `unwillingToPerform`.
#[tokio::test]
async fn password_history() {
    use ironldap_pdu::ad::PolicyHints;
    use ironldap_pdu::{Control, ModifyRequest};

    let config = ServerConfig {
        password_history: 2,
        ..ServerConfig::default()
    };
    let (_server, port) = start(config).await;
    let code = |result: ironldap_tokio::Result<()>| match result {
        Ok(()) => ResultCode::SUCCESS,
        Err(ironldap_tokio::Error::Operation { result, .. }) => result.result_code,
        Err(other) => panic!("{other:?}"),
    };
    let client = connect(
        port,
        Auth::Sasl(Credentials::new("EXAMPLE\\Admin", PASSWORD).with_package(SspiPackage::Ntlm)),
    )
    .await
    .unwrap();
    let hinted = |password: &str| {
        let request = ModifyRequest::reset_password(ADMIN, password);
        let hints = Control::from_value(
            &PolicyHints {
                flags: PolicyHints::ENFORCE,
            },
            true,
        )
        .unwrap();
        let modify = client.modify(request, vec![hints]);
        async move { modify.await.map(drop) }
    };
    // The current password is in the history.
    assert_eq!(
        code(client.change_password(ADMIN, PASSWORD, PASSWORD).await),
        ResultCode::CONSTRAINT_VIOLATION
    );
    assert_eq!(code(hinted(PASSWORD).await), ResultCode::UNWILLING_TO_PERFORM);
    assert_eq!(code(client.reset_password(ADMIN, PASSWORD).await), ResultCode::SUCCESS);
    // A history of 2: the previous password too, but not the one before.
    client.change_password(ADMIN, PASSWORD, "Second-1").await.unwrap();
    client.change_password(ADMIN, "Second-1", "Third-1").await.unwrap();
    assert_eq!(code(hinted("Second-1").await), ResultCode::UNWILLING_TO_PERFORM);
    assert_eq!(
        code(client.change_password(ADMIN, "Third-1", PASSWORD).await),
        ResultCode::SUCCESS
    );
    client.unbind().unwrap();
}

/// Fast concurrent bind mode, as on a domain controller: after the extended operation, simple binds check
/// credentials and leave the connection anonymous, other binds are refused, and a bound connection cannot
/// enter the mode.
#[tokio::test]
async fn fast_bind() {
    let (_server, port) = start(ServerConfig::default()).await;
    let code = |result: ironldap_tokio::Result<()>| result.err().map(|e| e.result_code());
    let wrong = Auth::Simple {
        name: ADMIN.to_owned(),
        password: String::from("wrong"),
    };

    let client = connect(port, Auth::None).await.unwrap();
    client.fast_bind().await.unwrap();
    assert_eq!(code(client.rebind(admin()).await), None);
    assert_eq!(client.who_am_i().await.unwrap(), "");
    assert_eq!(
        code(client.rebind(wrong).await),
        Some(Some(ResultCode::INVALID_CREDENTIALS))
    );
    let ntlm = Auth::Sasl(Credentials::new("EXAMPLE\\Admin", PASSWORD).with_package(SspiPackage::Ntlm));
    assert!(code(client.rebind(ntlm).await).is_some());
    client.unbind().unwrap();

    let bound = connect(port, admin()).await.unwrap();
    assert_eq!(
        code(bound.fast_bind().await),
        Some(Some(ResultCode::UNWILLING_TO_PERFORM))
    );
    bound.unbind().unwrap();
}

/// What comes in clear with the response of a bind that set up a security layer is not from the server: it must not
/// become part of what the layer then decrypts. Someone on the network appends a truncated response, whose
/// missing end the next one from the server would supply.
#[tokio::test]
async fn clear_bytes_after_a_sealed_bind() {
    use ironldap_pdu::{ExtendedResponse, LdapMessage, LdapResult, ProtocolOp, decode_exact, encode_vec, message_len};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_server, port) = start(ServerConfig::default()).await;
    let mut listener = memory::Listener::bind();
    let through = listener.port();
    let who_am_i = |id: u32, identity: Vec<u8>| {
        let response = ExtendedResponse {
            result: LdapResult::success(),
            response_name: None,
            response_value: Some(identity),
        };
        encode_vec(&LdapMessage::new(id, ProtocolOp::ExtendedResponse(response))).unwrap()
    };
    tokio::spawn(async move {
        let client = listener.accept().await;
        let server = memory::connect(port).unwrap();
        let (mut from_client, mut to_client) = tokio::io::split(client);
        let (mut from_server, mut to_server) = tokio::io::split(server);
        tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
        let mut buffer = Vec::new();
        loop {
            if from_server.read_buf(&mut buffer).await.unwrap() == 0 {
                return;
            }
            let mut bound = None;
            let mut at = 0;
            while let Ok(len) = message_len(&buffer[at..])
                && buffer.len() - at >= len
            {
                let message = decode_exact::<LdapMessage>(&buffer[at..at + len]).unwrap();
                if matches!(&message.protocol_op, ProtocolOp::BindResponse(r) if r.result.is_success()) {
                    bound = Some(message.message_id);
                }
                at += len;
            }
            if let Some(id) = bound {
                // As long as the response to come, which is then the end of the identity.
                let missing = who_am_i(id + 1, format!("dn:{ADMIN}").into_bytes()).len();
                let forged = who_am_i(id + 1, [b"dn:CN=Forged,".to_vec(), vec![b'x'; missing]].concat());
                buffer.extend_from_slice(&forged[..forged.len() - missing]);
                to_client.write_all(&buffer).await.unwrap();
                let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
                return;
            }
            to_client.write_all(&buffer[..at]).await.unwrap();
            buffer.drain(..at);
        }
    });
    let ntlm = Auth::Sasl(Credentials::new("EXAMPLE\\Admin", PASSWORD).with_package(SspiPackage::Ntlm));
    let client = connect(through, ntlm).await.unwrap();
    assert!(client.has_sasl_layer());
    let response = client
        .extended(ironldap_pdu::ExtendedRequest::who_am_i(), Vec::new())
        .await;
    assert!(response.is_err(), "{response:?}");
}

/// Passwords set with other things, as on a domain controller: in an add, in a modify that also changes another
/// attribute, in a batch and in the restore of a deleted account, over a sealed connection; none reads back, and
/// a failed modify leaves the password history alone.
#[tokio::test]
async fn passwords_with_other_changes() {
    use ironldap_pdu::ad::{ShowDeleted, UNICODE_PWD, encode_unicode_pwd};
    use ironldap_pdu::{AddRequest, Control, ProtocolOp};

    let (server, port) = start(ServerConfig {
        password_history: 2,
        ..ServerConfig::default()
    })
    .await;
    let ntlm = |user: &str, password: &str| {
        Auth::Sasl(Credentials::new(format!("EXAMPLE\\{user}"), password).with_package(SspiPackage::Ntlm))
    };
    let client = connect(port, ntlm("Admin", PASSWORD)).await.unwrap();
    let dn = format!("CN=New,CN=Users,{BASE}");
    let pwd = |password: &str| PartialAttribute::new(UNICODE_PWD, [encode_unicode_pwd(password)]);
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["user"]),
            PartialAttribute::new("sAMAccountName", ["new"]),
            pwd("First-1"),
        ],
    };
    let modify = |password: &str, change: Change| ModifyRequest {
        object: dn.clone(),
        changes: vec![Change::new(ModifyOperation::Replace, pwd(password)), change],
    };
    let describe = |text: &str| Change::new(ModifyOperation::Replace, PartialAttribute::new("description", [text]));
    let hidden = |step: &str| {
        let (step, dn) = (step.to_owned(), dn.clone());
        let search = client.search(
            SearchRequest::new(dn, SearchScope::BaseObject, Filter::default()),
            Vec::new(),
        );
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            assert!(entries[0].attribute(UNICODE_PWD).is_none(), "{step}");
        }
    };
    // Not in clear.
    let plain = connect(port, admin()).await.unwrap();
    let error = plain.add(add.clone(), Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));
    client.add(add, Vec::new()).await.unwrap();
    hidden("add").await;
    connect(port, ntlm("new", "First-1")).await.unwrap();

    client
        .modify(modify("Second-1", describe("a")), Vec::new())
        .await
        .unwrap();
    hidden("modify").await;
    connect(port, ntlm("new", "Second-1")).await.unwrap();
    // The other change fails: the password stays.
    let missing = Change::new(ModifyOperation::Delete, PartialAttribute::new("title", ["none"]));
    client.modify(modify("Third-1", missing), Vec::new()).await.unwrap_err();
    connect(port, ntlm("new", "Second-1")).await.unwrap();

    // The history is still the current password and the one before.
    let error = client.change_password(&dn, "Second-1", "First-1").await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::CONSTRAINT_VIOLATION), "{error}");

    let request = ProtocolOp::ModifyRequest(modify("Third-1", describe("b")));
    let batch = client.batch(vec![(request, Vec::new())]).await.unwrap();
    assert!(batch.failure().is_none(), "{:?}", batch.messages);
    hidden("batch").await;
    connect(port, ntlm("new", "Third-1")).await.unwrap();
    let entry = server.with_directory(|d| d.get(&dn).cloned()).unwrap();
    assert_eq!(entry.values("description"), [b"b"]);

    client.delete(&dn, Vec::new()).await.unwrap();
    let show = || Control::from_value(&ShowDeleted, true).unwrap();
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(isDeleted=TRUE)").unwrap(),
    );
    let (deleted, _) = client
        .search(request, vec![show()])
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let restore = ModifyRequest {
        object: deleted[0].object_name.clone(),
        changes: vec![
            Change::new(
                ModifyOperation::Delete,
                PartialAttribute::new("isDeleted", Vec::<String>::new()),
            ),
            Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("distinguishedName", [dn.as_str()]),
            ),
            Change::new(ModifyOperation::Replace, pwd("Fourth-1")),
        ],
    };
    client.modify(restore, vec![show()]).await.unwrap();
    hidden("restore").await;
    connect(port, ntlm("new", "Fourth-1")).await.unwrap();
}

/// Dynamic objects ([RFC 2589]), as on a domain controller: added with `dynamicObject` and an `entryTTL`, the
/// object reads back with the time to live left (asked for by name); a TTL refresh grants what it asks, at
/// least 900 seconds; a refresh of an object that is not dynamic fails with `objectClassViolation`.
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
#[tokio::test]
async fn dynamic_objects() {
    use ironldap_pdu::AddRequest;
    use ironldap_pdu::ad::DirSyncFlags;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let dn = format!("CN=Dynamic,{BASE}");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["contact", "dynamicObject"]),
            PartialAttribute::new("entryTTL", ["1000"]),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    let read = |attributes: &'static [&'static str]| {
        let request = SearchRequest::new(&dn, SearchScope::BaseObject, Filter::default())
            .with_attributes(attributes.iter().copied());
        let search = client.search(request, Vec::new());
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            entries.into_iter().next().unwrap()
        }
    };
    let ttl = |entry: &ironldap_pdu::SearchResultEntry| -> u32 {
        let value = entry.attribute("entryTTL").unwrap().first_value().unwrap();
        std::str::from_utf8(value).unwrap().parse().unwrap()
    };
    assert!((990..=1000).contains(&ttl(&read(&["entryTTL"]).await)));
    // Constructed: not among all the attributes, and the expiry stays hidden.
    let all = read(&[]).await;
    assert!(all.attribute("entryTTL").is_none() && all.attribute("msDS-Entry-Time-To-Die").is_none());
    let changes = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::eq("objectClass", "dynamicObject"),
    );
    let (changes, _) = client
        .dirsync(changes, DirSyncFlags::empty(), Vec::new())
        .await
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].attribute("objectClass").is_some());
    assert!(changes[0].attribute("msDS-Entry-Time-To-Die").is_none());

    assert_eq!(client.ttl_refresh(&dn, 2000).await.unwrap(), 2000);
    assert!((1990..=2000).contains(&ttl(&read(&["entryTTL"]).await)));
    assert_eq!(client.ttl_refresh(&dn, 10).await.unwrap(), 900);
    // A modify of entryTTL refreshes too, with the same least value.
    for (asked, granted) in [("3000", 2990..=3000), ("10", 890..=900)] {
        let modify = ModifyRequest {
            object: dn.clone(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("entryTTL", [asked]),
            )],
        };
        client.modify(modify, Vec::new()).await.unwrap();
        let entry = read(&["entryTTL"]).await;
        assert!(granted.contains(&ttl(&entry)), "{asked}: {}", ttl(&entry));
        assert!(read(&[]).await.attribute("entryTTL").is_none());
    }
    let refused = client.ttl_refresh(&format!("CN=Users,{BASE}"), 1000).await.unwrap_err();
    assert_eq!(refused.result_code(), Some(ResultCode::OBJECT_CLASS_VIOLATION));
    client.unbind().unwrap();
}

/// A dynamic object goes when its time to live runs out, with what lies below it; a static entry stays. With
/// a shortest time to live of 1 second, so that the test can wait for it.
#[tokio::test]
async fn dynamic_objects_expire() {
    use ironldap_pdu::AddRequest;

    let server = Server::new(directory().with_dynamic_object_min_ttl(1), ServerConfig::default());
    let (port, _) = memory::serve(server.clone());
    let client = connect(port, admin()).await.unwrap();
    let dynamic = format!("CN=Dynamic,{BASE}");
    let add = |dn: String, classes: &'static [&'static str], ttl: Option<&'static str>| {
        let mut attributes = vec![PartialAttribute::new("objectClass", classes.iter().copied())];
        attributes.extend(ttl.map(|ttl| PartialAttribute::new("entryTTL", [ttl])));
        client.add(AddRequest { entry: dn, attributes }, Vec::new())
    };
    add(dynamic.clone(), &["container", "dynamicObject"], Some("1"))
        .await
        .unwrap();
    add(format!("CN=Child,{dynamic}"), &["contact"], None).await.unwrap();
    let exists = |dn: String| {
        let search = client.search(
            SearchRequest::new(dn, SearchScope::BaseObject, Filter::default()),
            Vec::new(),
        );
        async move { search.await.unwrap().collect().await.is_ok() }
    };
    assert!(exists(dynamic.clone()).await);

    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert!(!exists(dynamic.clone()).await);
    assert!(!exists(format!("CN=Child,{dynamic}")).await);
    assert!(exists(format!("CN=Users,{BASE}")).await);
    client.unbind().unwrap();
}

/// `LDAP_SERVER_SD_FLAGS_OID`, as on a domain controller: `nTSecurityDescriptor` comes back with only the parts
/// the flags name (the offsets of the others 0), and whole without the control.
#[tokio::test]
async fn security_descriptor_flags() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{SdFlags, SecurityInformation};

    // Self-relative, with an owner, a group, an empty SACL and an empty DACL.
    let mut descriptor = vec![1, 0, 0x14, 0x80];
    for offset in [20u32, 36, 48, 56] {
        descriptor.extend(offset.to_le_bytes());
    }
    descriptor.extend([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0]);
    descriptor.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    descriptor.extend([2, 0, 8, 0, 0, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]);
    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let modify = ModifyRequest {
        object: format!("CN=Users,{BASE}"),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("nTSecurityDescriptor", [descriptor.clone()]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let read = |flags: Option<SecurityInformation>| {
        let request = SearchRequest::new(format!("CN=Users,{BASE}"), SearchScope::BaseObject, Filter::default())
            .with_attributes(["nTSecurityDescriptor"]);
        let controls = flags
            .map(|flags| Control::from_value(&SdFlags { flags }, true).unwrap())
            .into_iter()
            .collect();
        let search = client.search(request, controls);
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            entries[0]
                .attribute("nTSecurityDescriptor")
                .unwrap()
                .first_value()
                .unwrap()
                .to_vec()
        }
    };
    let offsets = |sd: &[u8]| -> Vec<u32> {
        sd[4..20]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect()
    };
    assert_eq!(read(None).await, descriptor);
    let owner = read(Some(SecurityInformation::OWNER)).await;
    assert_eq!(offsets(&owner), [20, 0, 0, 0]);
    assert_eq!(owner.len(), 36);
    let usual = read(Some(
        SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::DACL,
    ))
    .await;
    assert_eq!(offsets(&usual), [20, 36, 0, 48]);
    client.unbind().unwrap();
}

/// Lazy commit and correlation IDs, critical, are accepted and change nothing, as on a domain controller.
#[tokio::test]
async fn lazy_commit_and_correlation_id() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{LazyCommit, SetCorrelationId};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let controls = vec![
        Control::from_value(&LazyCommit, true).unwrap(),
        Control::from_value(&SetCorrelationId { id: [7; 16] }, true).unwrap(),
    ];
    let request = ModifyRequest {
        object: format!("CN=Users,{BASE}"),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["lazy"]),
        )],
    };
    client.modify(request, controls).await.unwrap();
    let request = SearchRequest::new(format!("CN=Users,{BASE}"), SearchScope::BaseObject, Filter::default())
        .with_attributes(["description"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries[0].attribute("description").unwrap().values, [b"lazy".to_vec()]);
    client.unbind().unwrap();
}

/// The extended tree delete ([MS-ADTS] 3.1.1.3.4.1.31): at most so many objects per delete, the deepest first and
/// never the root before the end, with `adminLimitExceeded` until the subtree is gone.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn tree_delete_ex() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::TreeDeleteEx;

    let (server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let users = format!("CN=Users,{BASE}");
    let count = || server.with_directory(|d| d.subtree_len(&users));
    assert_eq!(count(), 9);
    let delete = |limit: u32| {
        let control = Control::from_value(
            &TreeDeleteEx {
                count_of_objects_to_delete: limit,
            },
            true,
        )
        .unwrap();
        client.delete(&users, vec![control])
    };
    // 0 means 2.
    let error = delete(0).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::ADMIN_LIMIT_EXCEEDED));
    assert_eq!(count(), 7);
    let error = delete(3).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::ADMIN_LIMIT_EXCEEDED));
    assert_eq!(count(), 4);
    delete(4).await.unwrap();
    assert_eq!(count(), 0);
    client.unbind().unwrap();
}

/// DirSync EX ([MS-ADTS] 3.1.1.3.4.1.29): as DirSync, and an attribute asked for as `name;dirSyncAlwaysReturn`
/// comes back with each changed entry even when it did not change; plain DirSync knows no such attribute.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn dirsync_ex() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{DirSyncExRequest, DirSyncRequest, DirSyncRequestValue, DirSyncResponse};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let sync = |cookie: Vec<u8>, ex: bool| {
        let client = client.clone();
        async move {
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
            let request = SearchRequest::new(
                BASE,
                SearchScope::WholeSubtree,
                Filter::parse("(objectClass=user)").unwrap(),
            )
            .with_attributes(["description", "cn;dirSyncAlwaysReturn"]);
            let (entries, done) = client
                .search(request, vec![control])
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            let response: DirSyncResponse = ironldap_pdu::find_control(&done.controls).unwrap().unwrap();
            (entries, response.cookie)
        }
    };
    // Every user has a cn: all come back the first time through DirSync EX, none through DirSync.
    let (entries, _) = sync(Vec::new(), false).await;
    assert!(entries.is_empty());
    let (entries, cookie) = sync(Vec::new(), true).await;
    assert_eq!(entries.len(), 8);

    let user = format!("CN=User1,CN=Users,{BASE}");
    let modify = ModifyRequest {
        object: user.clone(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let (entries, _) = sync(cookie.clone(), true).await;
    assert_eq!(names(&entries), std::slice::from_ref(&user));
    assert_eq!(entries[0].attribute("cn").unwrap().first_value(), Some(&b"User1"[..]));
    assert!(entries[0].attribute("description").is_some());
    let (entries, _) = sync(cookie, false).await;
    assert_eq!(names(&entries), [user]);
    assert!(entries[0].attribute("cn").is_none());
    client.unbind().unwrap();
}

/// `LDAP_SERVER_SET_OWNER_OID` on an add ([MS-ADTS] 3.1.1.3.4.1.34): the owner of the new object's security
/// descriptor, in one made for it or in the one given, whose other parts stay.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn set_owner() {
    use ironldap_pdu::ad::{SetOwner, sid_from_string};
    use ironldap_pdu::{AddRequest, Control, sddl};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let owner = |sid: &str| Control::from_value(&SetOwner { sid: sid.to_owned() }, true).unwrap();
    let add = |name: &str, descriptor: Option<Vec<u8>>, sid: &str| {
        let mut attributes = vec![PartialAttribute::new("objectClass", ["contact"])];
        attributes.extend(descriptor.map(|d| PartialAttribute::new("nTSecurityDescriptor", [d])));
        let request = AddRequest {
            entry: format!("CN={name},{BASE}"),
            attributes,
        };
        client.add(request, vec![owner(sid)])
    };
    let descriptor_of = |name: &str| {
        let request = SearchRequest::new(format!("CN={name},{BASE}"), SearchScope::BaseObject, Filter::default())
            .with_attributes(["nTSecurityDescriptor"]);
        let search = client.search(request, Vec::new());
        async move {
            let (entries, _) = search.await.unwrap().collect().await.unwrap();
            let value = entries[0]
                .attribute("nTSecurityDescriptor")
                .unwrap()
                .first_value()
                .unwrap();
            sddl::security_descriptor(value).unwrap()
        }
    };

    add("Alone", None, "S-1-5-32-544").await.unwrap();
    assert_eq!(descriptor_of("Alone").await, "O:BA");

    // A descriptor with owner SYSTEM, group SYSTEM and an empty DACL: the control's owner wins.
    let system = sid_from_string("S-1-5-18").unwrap();
    let mut given = vec![1, 0, 0x04, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0];
    given.extend_from_slice(&system);
    given.extend_from_slice(&system);
    given.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]);
    add("Given", Some(given), "S-1-5-32-545").await.unwrap();
    assert_eq!(descriptor_of("Given").await, "O:BUG:SYD:");

    let error = add("Bad", None, "not a SID").await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));
    client.unbind().unwrap();
}

/// Controls that change nothing the test server shows are accepted as critical, as on a domain controller.
#[tokio::test]
async fn accepted_controls() {
    use ironldap_pdu::Control;
    use ironldap_pdu::ad::{
        BypassQuota, ForceUpdate, LDAP_SERVER_SEARCH_HINTS_OID, RangeRetrievalNoErr, ShowDeactivatedLink,
        ThreadTraceOverride,
    };

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let controls = vec![
        Control::from_value(&ShowDeactivatedLink, true).unwrap(),
        Control::from_value(&RangeRetrievalNoErr, true).unwrap(),
        Control::from_value(&ThreadTraceOverride, true).unwrap(),
        Control::new(LDAP_SERVER_SEARCH_HINTS_OID, true, None),
    ];
    let request = SearchRequest::new(format!("CN=Group,{BASE}"), SearchScope::BaseObject, Filter::default());
    let (entries, _) = client.search(request, controls).await.unwrap().collect().await.unwrap();
    assert_eq!(entries.len(), 1);
    let modify = ModifyRequest {
        object: format!("CN=Group,{BASE}"),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["forced"]),
        )],
    };
    let controls = vec![
        Control::from_value(&ForceUpdate, true).unwrap(),
        Control::from_value(&BypassQuota, true).unwrap(),
    ];
    client.modify(modify, controls).await.unwrap();
    client.unbind().unwrap();
}

/// `LDAP_SERVER_GET_STATS_OID` ([MS-ADTS] 3.1.1.3.4.1.6), in the positional format of current domain
/// controllers and in the named one (`SO_EXTENDED_FMT`); `SO_ONLY_OPTIMIZE` returns no entries.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn get_stats() {
    use ironldap_pdu::ad::{GetStats, GetStatsFlags, GetStatsResponse, StatName, StatValue};
    use ironldap_pdu::{Control, find_control};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let search_with = |bits: Option<u32>| {
        let request = SearchRequest::new(
            format!("CN=Users,{BASE}"),
            SearchScope::SingleLevel,
            Filter::parse("(cn=User*)").unwrap(),
        )
        .with_attributes(["1.1"]);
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
    let value = |stats: &[ironldap_pdu::ad::Stat], name: StatName| {
        stats.iter().find(|s| s.name == name).map(|s| s.value.clone())
    };

    for bits in [None, Some(1), Some(0)] {
        let (entries, stats) = search_with(bits).await;
        assert_eq!(entries, 7);
        let tags: Vec<StatName> = stats.iter().map(|s| s.name.clone()).collect();
        let expected: Vec<StatName> = [1, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
            .into_iter()
            .map(StatName::Tag)
            .collect();
        assert_eq!(tags, expected);
        assert_eq!(value(&stats, StatName::Tag(5)), Some(StatValue::Integer(7)));
        // The Admin and the seven users are in the scope.
        assert_eq!(value(&stats, StatName::Tag(6)), Some(StatValue::Integer(8)));
        let filter = if bits == Some(0) {
            StatValue::Integer(0)
        } else {
            StatValue::String(b" (cn=User*) \0".to_vec())
        };
        assert_eq!(value(&stats, StatName::Tag(7)), Some(filter));
    }
    let (entries, stats) = search_with(Some(2)).await;
    assert_eq!(entries, 0);
    assert_eq!(value(&stats, StatName::Tag(5)), Some(StatValue::Integer(0)));
    let (entries, stats) = search_with(Some(5)).await;
    assert_eq!(entries, 7);
    assert_eq!(
        value(&stats, StatName::Name("Entries Returned".into())),
        Some(StatValue::Integer(7))
    );
    assert_eq!(
        value(&stats, StatName::Name("Used Filter".into())),
        Some(StatValue::String(b" (cn=User*) ".to_vec()))
    );
    let (_, stats) = search_with(Some(4)).await;
    assert_eq!(
        value(&stats, StatName::Name("Used Filter".into())),
        Some(StatValue::String(Vec::new()))
    );
    client.unbind().unwrap();
}

/// `LDAP_SERVER_UPDATE_STATS_OID` ([MS-ADTS] 3.1.1.3.4.1.30) on any operation: the invocation ID, and the highest
/// USN the operation allocated (0 for a search); the statistic IDs end with a NUL, as a domain controller sends
/// them.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn update_stats() {
    use ironldap_pdu::ad::{UpdateStats, UpdateStatsResponse};
    use ironldap_pdu::{AddRequest, Control, find_control};

    let config = ServerConfig {
        invocation_id: [7; 16],
        ..ServerConfig::default()
    };
    let (server, port) = start(config).await;
    let client = connect(port, admin()).await.unwrap();
    let control = || vec![Control::from_value(&UpdateStats, true).unwrap()];
    let stat = |response: &UpdateStatsResponse, id: &str| {
        response
            .stats
            .iter()
            .find(|s| s.stat_id == format!("{id}\0"))
            .map(|s| s.stat_value.clone())
            .unwrap()
    };

    let request = SearchRequest::new(BASE, SearchScope::BaseObject, Filter::default()).with_attributes(["1.1"]);
    let (_, done) = client
        .search(request, control())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let response: UpdateStatsResponse = find_control(&done.controls).unwrap().unwrap();
    assert_eq!(stat(&response, "1.2.840.113556.1.4.2209"), [7; 16]);
    assert_eq!(stat(&response, "1.2.840.113556.1.4.2208"), 0u64.to_le_bytes());

    let add = AddRequest {
        entry: format!("CN=Stats,{BASE}"),
        attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
    };
    let response = client.add(add, control()).await.unwrap();
    let response: UpdateStatsResponse = find_control(&response.controls).unwrap().unwrap();
    let usn = server.with_directory(|d| d.highest_usn());
    assert_eq!(stat(&response, "1.2.840.113556.1.4.2208"), usn.to_le_bytes());
    client.unbind().unwrap();
}

/// The quota of `CN=NTDS Quotas` ([MS-ADTS] 3.1.1.3.4.1.19): `msDS-QuotaUsed` counts the objects a SID owns, the
/// bound user's or the one `LDAP_SERVER_QUOTA_CONTROL_OID` names; `msDS-QuotaEffective` is -1, no quota.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn quota() {
    use ironldap_pdu::ad::{Quota, SetOwner, sid_from_string};
    use ironldap_pdu::{AddRequest, Control};

    let admin_sid = "S-1-5-21-1-2-3-500";
    let (server, port) = start(ServerConfig::default()).await;
    server.with_directory(|d| {
        let sid = sid_from_string(admin_sid).unwrap();
        d.modify(
            ADMIN,
            &[Change::new(
                ModifyOperation::Add,
                PartialAttribute::new("objectSid", [sid]),
            )],
        )
        .unwrap();
        d.add(
            &format!("CN=NTDS Quotas,{BASE}"),
            vec![PartialAttribute::new("objectClass", ["msDS-QuotaContainer"])],
        )
        .unwrap();
    });
    let client = connect(port, admin()).await.unwrap();
    let owned = |name: String, owner: &str| {
        let add = AddRequest {
            entry: format!("CN={name},{BASE}"),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        let control = Control::from_value(&SetOwner { sid: owner.to_owned() }, true).unwrap();
        client.add(add, vec![control])
    };
    for i in 0..3 {
        owned(format!("Mine{i}"), admin_sid).await.unwrap();
    }
    owned("Theirs".to_owned(), "S-1-5-32-544").await.unwrap();
    client.delete(format!("CN=Mine0,{BASE}"), Vec::new()).await.unwrap();

    let read = |sid: Option<&str>| {
        let request = SearchRequest::new(
            format!("CN=NTDS Quotas,{BASE}"),
            SearchScope::BaseObject,
            Filter::default(),
        )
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
                String::from_utf8(entries[0].attribute(name).unwrap().first_value().unwrap().to_vec()).unwrap()
            };
            (value("msDS-QuotaEffective"), value("msDS-QuotaUsed"))
        }
    };
    // Deleted objects count too.
    assert_eq!(read(None).await, ("-1".to_owned(), "3".to_owned()));
    assert_eq!(read(Some("S-1-5-32-544")).await, ("-1".to_owned(), "1".to_owned()));
    assert_eq!(read(Some("S-1-5-18")).await.1, "0");
    client.unbind().unwrap();
}

/// Batch requests ([MS-ADTS] 3.1.1.3.4.2.5), as a domain controller runs them: in order, the responses keeping
/// the request's message IDs; at the first failure the batch stops and its changes are undone, and still
/// succeeds; an operation other than search, modify, add and delete refuses the batch.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[tokio::test]
async fn batch_requests() {
    use ironldap_pdu::extended::BatchResponse;
    use ironldap_pdu::{
        AddRequest, AttributeValueAssertion, CompareRequest, DelRequest, ExtendedRequest, LdapMessage, ProtocolOp,
    };

    let (server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let add = |id: u32, name: &str| {
        let add = AddRequest {
            entry: format!("CN={name},{BASE}"),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        LdapMessage::new(id, ProtocolOp::AddRequest(add))
    };
    let search = LdapMessage::new(
        3,
        ProtocolOp::SearchRequest(
            SearchRequest::new(BASE, SearchScope::SingleLevel, Filter::parse("(cn=Batch*)").unwrap())
                .with_attributes(["cn"]),
        ),
    );
    let run = |messages: Vec<LdapMessage>| {
        let request = ExtendedRequest::batch(&messages).unwrap();
        let exchange = client.extended(request, Vec::new());
        async move {
            let (response, _) = exchange.await?;
            Ok::<_, ironldap_tokio::Error>(BatchResponse::decode(&response).unwrap().messages)
        }
    };
    let summary = |messages: &[LdapMessage]| -> Vec<(u32, &'static str)> {
        messages.iter().map(|m| (m.message_id, m.protocol_op.name())).collect()
    };

    let answers = run(vec![add(1, "Batch1"), add(2, "Batch2"), search.clone()])
        .await
        .unwrap();
    // The client's helper numbers the requests itself.
    let helper = client
        .batch(vec![(search.protocol_op.clone(), Vec::new())])
        .await
        .unwrap();
    assert_eq!(helper.failure(), None);
    assert!(helper.messages.iter().all(|m| m.message_id == 1));
    assert_eq!(
        summary(&answers),
        [
            (1, "AddResponse"),
            (2, "AddResponse"),
            (3, "SearchResultEntry"),
            (3, "SearchResultEntry"),
            (3, "SearchResultDone"),
        ]
    );

    // The duplicate add fails: Batch3 is undone, the search after it never runs.
    let answers = run(vec![add(1, "Batch3"), add(2, "Batch1"), search]).await.unwrap();
    assert_eq!(summary(&answers), [(1, "AddResponse"), (2, "AddResponse")]);
    let failure = BatchResponse {
        messages: answers.clone(),
    };
    assert_eq!(
        failure.failure().map(|(id, r)| (id, r.result_code)),
        Some((2, ResultCode::ENTRY_ALREADY_EXISTS))
    );
    let ProtocolOp::AddResponse(result) = &answers[1].protocol_op else {
        unreachable!()
    };
    assert_eq!(result.result_code, ResultCode::ENTRY_ALREADY_EXISTS);
    assert!(server.with_directory(|d| d.get(&format!("CN=Batch3,{BASE}")).is_none()));
    assert!(server.with_directory(|d| d.get(&format!("CN=Batch1,{BASE}")).is_some()));

    let compare = LdapMessage::new(
        4,
        ProtocolOp::CompareRequest(CompareRequest {
            entry: BASE.to_owned(),
            ava: AttributeValueAssertion::new("objectClass", b"domain".to_vec()),
        }),
    );
    let delete = LdapMessage::new(
        5,
        ProtocolOp::DelRequest(DelRequest {
            entry: format!("CN=Batch1,{BASE}"),
        }),
    );
    let error = run(vec![delete, compare]).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));
    assert!(server.with_directory(|d| d.get(&format!("CN=Batch1,{BASE}")).is_some()));
    assert!(run(Vec::new()).await.unwrap().is_empty());
    client.unbind().unwrap();
}

/// `LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID` on a modify DN: the test server has one domain, so it answers as a
/// domain controller does for a move inside its own domain (unwillingToPerform) and for one to a domain no DC
/// it reaches holds (noSuchObject). The rootDSE lists the controls it knows and the batch request.
#[tokio::test]
async fn cross_domain_move_and_root_dse() {
    use ironldap_pdu::ad::CrossDomainMoveTarget;
    use ironldap_pdu::{Control, ModifyDnRequest};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let control = Control::from_value(
        &CrossDomainMoveTarget {
            dc_name: "dc.other.example".to_owned(),
        },
        true,
    )
    .unwrap();
    let move_to = |superior: Option<&str>| ModifyDnRequest {
        entry: format!("CN=User1,CN=Users,{BASE}"),
        new_rdn: "CN=User1".to_owned(),
        delete_old_rdn: true,
        new_superior: superior.map(str::to_owned),
    };
    let error = client
        .modify_dn(move_to(None), vec![control.clone()])
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));
    let error = client
        .modify_dn(move_to(Some("CN=Users,DC=other,DC=example")), vec![control])
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));

    let root = client.root_dse().await.unwrap();
    for oid in [
        "1.2.840.113556.1.4.970",
        "1.2.840.113556.1.4.1852",
        "1.2.840.113556.1.4.2205",
        "1.2.840.113556.1.4.2090",
        "1.2.840.113556.1.4.2204",
        "1.2.840.113556.1.4.2255",
    ] {
        assert!(root.supported_controls.iter().any(|c| c == oid), "{oid}");
    }
    assert!(root.supported_extensions.iter().any(|e| e == "1.2.840.113556.1.4.2212"));
    client.unbind().unwrap();
}

/// Requests larger than the server accepts drop the connection without an answer, as Active Directory does: 256
/// KiB before a bind (`MaxPreAuthReceiveBuffer`), 10 MiB after (`MaxReceiveBuffer`). So does an unreadable one.
#[tokio::test]
async fn receive_buffer_limits() {
    use ironldap_pdu::{LdapMessage, ProtocolOp};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_server, port) = start(ServerConfig::default()).await;
    let compare = |len: usize| {
        ProtocolOp::CompareRequest(CompareRequest {
            entry: ADMIN.to_owned(),
            ava: AttributeValueAssertion::new("cn", vec![b'a'; len]),
        })
    };
    let code = |message: LdapMessage| match message.protocol_op {
        ProtocolOp::CompareResponse(result) => result.result_code,
        other => panic!("{other:?}"),
    };

    let anonymous = connect(port, Auth::None).await.unwrap();
    assert_eq!(
        code(anonymous.request(compare(200 * 1024), Vec::new()).await.unwrap()),
        ResultCode::COMPARE_FALSE
    );
    assert!(anonymous.request(compare(300 * 1024), Vec::new()).await.is_err());

    let bound = connect(port, admin()).await.unwrap();
    assert_eq!(
        code(bound.request(compare(300 * 1024), Vec::new()).await.unwrap()),
        ResultCode::COMPARE_FALSE
    );
    assert!(bound.request(compare(11 * 1024 * 1024), Vec::new()).await.is_err());

    let mut garbage = memory::connect(port).unwrap();
    garbage.write_all(&[0; 64]).await.unwrap();
    let mut read = [0; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), garbage.read(&mut read))
        .await
        .expect("the server keeps an unreadable connection open")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

/// A connection has at most five change notification searches, as on a domain controller
/// (`MaxNotificationPerConn`): the sixth ends with `adminLimitExceeded`, and abandoning one makes room.
#[tokio::test]
async fn notification_limit() {
    use std::time::Duration;

    use ironldap_pdu::Control;
    use ironldap_pdu::ad::Notification;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let watch = || {
        let request = SearchRequest::new(BASE, SearchScope::BaseObject, Filter::present("objectClass"));
        client.search(request, vec![Control::from_value(&Notification, true).unwrap()])
    };
    let mut watches = Vec::new();
    for _ in 0..5 {
        watches.push(watch().await.unwrap());
    }
    let error = watch().await.unwrap().collect().await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::ADMIN_LIMIT_EXCEEDED), "{error}");
    drop(watches.pop());
    // The abandon is handled before the next search, which runs.
    let mut search = watch().await.unwrap();
    let next = tokio::time::timeout(Duration::from_millis(300), search.next()).await;
    assert!(next.is_err(), "{next:?}");
}

/// A batch request returns at most `max_batch_return_messages` messages (1100, as a domain controller): one that
/// would return more fails as a whole with `sizeLimitExceeded`, and its changes are rolled back.
#[tokio::test]
async fn batch_message_limit() {
    use ironldap_pdu::ProtocolOp;

    let config = ServerConfig {
        max_batch_return_messages: 4,
        ..ServerConfig::default()
    };
    let (_server, port) = start(config).await;
    let client = connect(port, admin()).await.unwrap();
    let search = || {
        let request =
            SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::present("objectClass")).with_attributes(["1.1"]);
        (ProtocolOp::SearchRequest(request), Vec::new())
    };
    assert_eq!(client.batch(vec![search(), search()]).await.unwrap().messages.len(), 4);
    let error = client.batch(vec![search(), search(), search()]).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::SIZE_LIMIT_EXCEEDED), "{error}");

    let describe = |value: &str| {
        let request = ModifyRequest {
            object: ADMIN.to_owned(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", [value]),
            )],
        };
        (ProtocolOp::ModifyRequest(request), Vec::new())
    };
    let changes = vec![
        describe("1"),
        describe("2"),
        describe("3"),
        describe("4"),
        describe("5"),
    ];
    let error = client.batch(changes).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::SIZE_LIMIT_EXCEEDED), "{error}");
    let request = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::present("objectClass"))
        .with_attributes(["description"]);
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert!(entries[0].attribute("description").is_none(), "{:?}", entries[0]);
}

/// Paged results cookies as a domain controller's (see the live test `paged_cookies`).
#[tokio::test]
async fn paged_cookies() {
    use ironldap_pdu::controls::PagedResults;
    use ironldap_pdu::{Control, ProtocolOp, find_control};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let page = |filter: &str, size: u32, cookie: Vec<u8>, critical: bool| {
        let request =
            SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present(filter)).with_attributes(["1.1"]);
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

/// An exchange dropped before its final response abandons the request: more change notifications than a connection
/// may have at once, one after the other. One that times out goes on.
#[tokio::test]
async fn dropped_exchanges_are_abandoned() {
    use std::time::Duration;

    use ironldap_pdu::ad::Notification;
    use ironldap_pdu::{Control, ProtocolOp};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    for _ in 0..8 {
        let search = SearchRequest::new(BASE, SearchScope::BaseObject, Filter::present("objectClass"));
        let notification = vec![Control::from_value(&Notification, true).unwrap()];
        let mut exchange = client.send(ProtocolOp::SearchRequest(search), notification).unwrap();
        exchange.set_timeout(Some(Duration::from_millis(100)));
        for _ in 0..2 {
            let next = exchange.next().await;
            assert!(matches!(next, Err(ironldap_tokio::Error::Timeout)), "{next:?}");
        }
    }
    client.unbind().unwrap();
}

/// A batch that fails undoes its own changes, not those other connections made meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_rollback_keeps_other_changes() {
    use ironldap_pdu::{AddRequest, ProtocolOp};

    let (_server, port) = start(ServerConfig::default()).await;
    let batches = connect(port, admin()).await.unwrap();
    let adds = connect(port, admin()).await.unwrap();
    let add = |name: String| AddRequest {
        entry: format!("CN={name},{BASE}"),
        attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
    };
    let failing = tokio::spawn(async move {
        for _ in 0..100 {
            // The last one exists already.
            let mut requests: Vec<_> = (0..20).map(|i| add(format!("Undone{i}"))).collect();
            requests.push(add(String::from("Undone0")));
            let requests = requests
                .into_iter()
                .map(|request| (ProtocolOp::AddRequest(request), Vec::new()));
            batches.batch(requests.collect()).await.unwrap();
        }
    });
    let mut added = 0;
    while !failing.is_finished() {
        let request = AddRequest {
            entry: format!("CN=Kept{added},{BASE}"),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        adds.add(request, Vec::new()).await.unwrap();
        added += 1;
    }
    failing.await.unwrap();
    let count = async |filter: &str| {
        let request =
            SearchRequest::new(BASE, SearchScope::SingleLevel, Filter::parse(filter).unwrap()).with_attributes(["1.1"]);
        let mut search = adds.search_paged(request, 500, Vec::new());
        let mut count = 0;
        while search.next().await.unwrap().is_some() {
            count += 1;
        }
        count
    };
    assert_eq!(count("(cn=Kept*)").await, added);
    assert_eq!(count("(cn=Undone*)").await, 0);
}

/// The password cannot be read, nor guessed with a filter, a sort or a compare.
#[tokio::test]
async fn passwords_cannot_be_probed() {
    use ironldap_pdu::{AttributeValueAssertion, CompareRequest};

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    for filter in ["(userPassword=*)", "(userPassword=P*)", "(userPassword>=A)"] {
        let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse(filter).unwrap());
        let (entries, _) = client
            .search(request, Vec::new())
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        assert!(entries.is_empty(), "{filter}");
    }
    let compare = CompareRequest {
        entry: ADMIN.to_owned(),
        ava: AttributeValueAssertion::new("userPassword", PASSWORD),
    };
    let error = client.compare(compare, Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_ATTRIBUTE));
}

/// As a domain controller does: one control twice is a protocol error, critical or not and also with the same value,
/// unless the server does not know it. The first problem in the order of the controls is the answer.
#[tokio::test]
async fn doubled_controls() {
    use ironldap_pdu::Control;

    let (_server, port) = start(ServerConfig::default()).await;
    let client = connect(port, admin()).await.unwrap();
    let sd_flags = |critical| {
        let mut control = Control::from_value(
            &ironldap_pdu::ad::SdFlags {
                flags: ironldap_pdu::ad::SecurityInformation::OWNER,
            },
            true,
        )
        .unwrap();
        control.criticality = critical;
        control
    };
    let unknown = |critical| Control::new("1.2.3.4", critical, None);
    for (controls, expected) in [
        (vec![sd_flags(true)], None),
        (vec![sd_flags(true), sd_flags(true)], Some(ResultCode::PROTOCOL_ERROR)),
        (vec![sd_flags(false), sd_flags(false)], Some(ResultCode::PROTOCOL_ERROR)),
        (vec![unknown(false), unknown(false)], None),
        (
            vec![sd_flags(true), sd_flags(true), unknown(true)],
            Some(ResultCode::PROTOCOL_ERROR),
        ),
        (
            vec![unknown(true), sd_flags(true), sd_flags(true)],
            Some(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION),
        ),
    ] {
        let request = SearchRequest::new(BASE, SearchScope::BaseObject, Filter::present("objectClass"));
        let answer = client.search(request, controls.clone()).await.unwrap().collect().await;
        assert_eq!(answer.err().and_then(|e| e.result_code()), expected, "{controls:?}");
    }
}
