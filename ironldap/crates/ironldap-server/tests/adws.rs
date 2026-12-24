//! The client of Active Directory Web Services against the server, over TCP: objects, searches, errors.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_pdu::ad::LDAP_SERVER_TREE_DELETE_OID;
use ironldap_pdu::{
    AddRequest, Change, Control, Filter, ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute,
    SearchRequest, SearchScope,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::adws::{
    ActionError, AdwsClient, AdwsConfig, AdwsError, GroupKind, GroupScope, NameFormat, Object, OperationMasterRole,
};
use ironldap_tokio::connector::ResultLimits;
use ironldap_tokio::{Connector, Error};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const BASE: &str = "DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const GUID: &str = "03020100-0504-0706-0809-0a0b0c0d0e0f";

fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(
            BASE,
            [
                ("objectClass", vec![b"top".to_vec(), b"domainDNS".to_vec()]),
                ("objectGUID", vec![(0..16).collect()]),
            ],
        )
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    for i in 0..7 {
        directory = directory.with_entry(
            format!("CN=Group{i},{BASE}"),
            [
                ("objectClass", vec!["top".to_owned(), "group".to_owned()]),
                ("cn", vec![format!("Group{i}")]),
                ("member", (0..i).map(|n| format!("CN=User{n},{BASE}")).collect()),
            ],
        );
    }
    directory
}

/// A client whose connections go to the server in memory.
fn client(password: &str) -> AdwsClient {
    AdwsClient::new(config(password)).unwrap()
}

fn config(password: &str) -> AdwsConfig {
    config_of(directory(), password)
}

fn config_of(directory: Directory, password: &str) -> AdwsConfig {
    let server = Server::new(
        directory,
        ServerConfig {
            max_value_range: 5,
            ..ServerConfig::default()
        },
    );
    let credentials = Credentials::new("EXAMPLE\\admin", password).with_package(SspiPackage::Ntlm);
    let mut config = AdwsConfig::new("dc.example.com", credentials);
    config.connector = Some(Connector::new(move |_, _| {
        let (near, far) = tokio::io::duplex(1000);
        let server = server.clone();
        tokio::spawn(async move { server.serve_adws(far).await });
        async { Ok(near) }
    }));
    config
}

fn groups() -> SearchRequest {
    SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=group)").unwrap(),
    )
}

fn values(object: &Object, name: &str) -> Vec<String> {
    let attribute = object.entry.attribute(name).unwrap();
    attribute
        .values
        .iter()
        .map(|value| String::from_utf8(value.clone()).unwrap())
        .collect()
}

#[tokio::test]
async fn reads_objects() {
    let mut client = client(PASSWORD);
    let root = client.get("", &[], &[]).await.unwrap();
    assert_eq!(values(&root, "defaultNamingContext"), [BASE]);
    let domain = client.get(BASE, &[], &[]).await.unwrap();
    assert_eq!(
        (domain.class.as_str(), domain.guid.as_deref()),
        ("domainDNS", Some(GUID))
    );
    assert_eq!(domain.entry.object_name, BASE);
    assert_eq!(
        domain.entry.attribute("objectGUID").unwrap().values,
        [(0..16).collect::<Vec<u8>>()]
    );

    let group = client.get(&format!("CN=Group6,{BASE}"), &[], &[]).await.unwrap();
    assert_eq!(group.parent.as_deref(), Some(GUID));
    assert_eq!(group.rdn.as_deref(), Some("CN=Group6"));
    // More values than the server gives at once.
    assert_eq!(values(&group, "member;range=0-4").len(), 5);
    let names = ["member;range=5-*".to_owned(), "description".to_owned()];
    let rest = client.get(&group.entry.object_name, &names, &[]).await.unwrap();
    assert_eq!(values(&rest, "member;range=5-*"), [format!("CN=User5,{BASE}")]);
    assert_eq!(rest.entry.attributes.len(), 1, "{rest:?}");
    let by_guid = client.get(GUID, &["objectClass".to_owned()], &[]).await.unwrap();
    assert_eq!(by_guid.entry.object_name, BASE);
}

#[tokio::test]
async fn searches() {
    let mut client = client(PASSWORD);
    let mut request = groups();
    request.attributes = vec!["cn".to_owned()];
    let mut search = client
        .search(&request, Some(("cn", false)), Vec::new())
        .await
        .unwrap()
        .with_page_size(3);
    let mut found = Vec::new();
    let mut sizes = Vec::new();
    while let Some(page) = search.next_page().await.unwrap() {
        sizes.push(page.objects.len());
        found.extend(page.objects);
    }
    assert_eq!(sizes, [3, 3, 1]);
    assert_eq!(search.next_page().await.unwrap(), None);
    let names: Vec<_> = found.iter().flat_map(|object| values(object, "cn")).collect();
    assert_eq!(
        names,
        ["Group6", "Group5", "Group4", "Group3", "Group2", "Group1", "Group0"]
    );
    assert!(
        found
            .iter()
            .all(|object| object.class == "group" && object.entry.attributes.len() == 1)
    );

    // Searches that are given back do not count.
    for _ in 0..10 {
        let mut search = client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .with_page_size(1);
        search.next_page().await.unwrap();
        search.close().await.unwrap();
    }
    assert_eq!(
        client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .len(),
        7
    );
    for _ in 0..5 {
        client.search(&groups(), None, Vec::new()).await.unwrap();
    }
    let error = client.search(&groups(), None, Vec::new()).await.unwrap_err();
    assert!(
        error.to_string().starts_with("EnumerationContextLimitExceeded"),
        "{error}"
    );
}

#[tokio::test]
async fn stops_at_the_limits_of_the_client() {
    let mut config = config(PASSWORD);
    config.result_limits = ResultLimits {
        max_results: Some(4),
        max_bytes: None,
    };
    let mut client = AdwsClient::new(config).unwrap();
    for _ in 0..6 {
        let search = client
            .search(&groups(), None, Vec::new())
            .await
            .unwrap()
            .with_page_size(3);
        let error = search.collect().await.unwrap_err();
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    }
}

#[tokio::test]
async fn refuses() {
    let error = client("wrong").get("", &[], &[]).await.unwrap_err();
    assert!(
        matches!(error, Error::Adws(AdwsError::Refused(0x8009_030C))),
        "{error:?}"
    );

    let mut client = client(PASSWORD);
    let error = client.get(&format!("CN=Nobody,{BASE}"), &[], &[]).await.unwrap_err();
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(fault.subcode, "DestinationUnreachable");
    let directory = fault.directory_error().unwrap();
    assert_eq!((directory.result_code, directory.matched_dn.as_str()), (Some(32), BASE));
    client.get(BASE, &[], &[]).await.unwrap();

    let mut other = config(PASSWORD);
    other.directory_port = 3268;
    let error = AdwsClient::new(other).unwrap().get("", &[], &[]).await.unwrap_err();
    assert!(error.to_string().starts_with("InvalidInstance"), "{error}");
}

fn fault(error: &Error) -> (&str, Option<u32>) {
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    (
        &fault.subcode,
        fault.directory_error().and_then(|error| error.result_code),
    )
}

fn change(operation: ModifyOperation, name: &str, values: &[&[u8]]) -> Change {
    Change::new(
        operation,
        PartialAttribute::new(name, values.iter().map(|value| value.to_vec())),
    )
}

#[tokio::test]
async fn creates_changes_and_deletes() {
    let mut client = client(PASSWORD);
    let unit = AddRequest {
        entry: format!("OU=A\\, B,{BASE}"),
        attributes: vec![PartialAttribute::new("objectClass", ["organizationalUnit"])],
    };
    client.add(&unit, &[]).await.unwrap();
    let guid: Vec<u8> = (16..32).collect();
    let user = AddRequest {
        entry: format!("CN=John,{}", unit.entry),
        attributes: vec![
            PartialAttribute::new("objectClass", ["top", "user"]),
            PartialAttribute::new("otherTelephone", ["1", "2"]),
            PartialAttribute::new("objectGUID", [guid]),
        ],
    };
    let john = client.add(&user, &[]).await.unwrap();
    assert_eq!(john, "13121110-1514-1716-1819-1a1b1c1d1e1f");
    let error = client.add(&user, &[]).await.unwrap_err();
    assert_eq!(fault(&error), ("AlreadyExists", Some(68)));

    let mut request = ModifyRequest {
        object: john.clone(),
        changes: vec![
            change(ModifyOperation::Replace, "description", &[b"<text> & more"]),
            change(ModifyOperation::Delete, "otherTelephone", &[b"1"]),
            change(ModifyOperation::Add, "otherTelephone", &[b"3", b"4"]),
            change(ModifyOperation::Replace, "photo", &[&[0xFF, 0], b"text"]),
            change(ModifyOperation::Add, "data;binary", &[b"text"]),
        ],
    };
    client.modify(&request, &[]).await.unwrap();
    let found = client.get(&john, &[], &[]).await.unwrap();
    assert_eq!(found.entry.object_name, user.entry);
    assert_eq!(values(&found, "description"), ["<text> & more"]);
    assert_eq!(values(&found, "otherTelephone"), ["2", "3", "4"]);
    assert_eq!(values(&found, "data"), ["text"]);
    assert_eq!(
        found.entry.attribute("photo").unwrap().values,
        [vec![0xFF, 0], b"text".to_vec()]
    );

    // All of them, or none.
    request.changes = vec![
        change(ModifyOperation::Delete, "description", &[]),
        change(ModifyOperation::Delete, "otherTelephone", &[b"1"]),
    ];
    let error = client.modify(&request, &[]).await.unwrap_err();
    assert_eq!(fault(&error), ("InvalidRepresentation", Some(16)));
    assert_eq!(client.get(&john, &[], &[]).await.unwrap(), found);

    let mut name = ModifyDnRequest {
        entry: john.clone(),
        new_rdn: "CN=Jack".to_owned(),
        delete_old_rdn: true,
        new_superior: Some(GUID.to_owned()),
    };
    client.rename(&name, &[]).await.unwrap();
    let found = client.get(&john, &[], &[]).await.unwrap();
    assert_eq!(found.entry.object_name, format!("CN=Jack,{BASE}"));
    name.new_superior = Some(unit.entry.clone());
    client.rename(&name, &[]).await.unwrap();

    let error = client.delete(&unit.entry, &[]).await.unwrap_err();
    assert_eq!(fault(&error), ("UnwillingToPerform", Some(66)));
    client
        .delete(&unit.entry, &[Control::new(LDAP_SERVER_TREE_DELETE_OID, true, None)])
        .await
        .unwrap();
    let error = client.delete(&john, &[]).await.unwrap_err();
    assert_eq!(fault(&error), ("DestinationUnreachable", Some(32)));
}

/// What the web services cannot do is refused before anything is sent.
#[tokio::test]
async fn refuses_changes_that_only_ldap_has() {
    let mut client = client(PASSWORD);
    let mut request = ModifyRequest {
        object: BASE.to_owned(),
        changes: vec![change(ModifyOperation::Increment, "a", &[b"1"])],
    };
    client.modify(&request, &[]).await.unwrap_err();
    request.changes = vec![change(ModifyOperation::Add, "a;lang-fr", &[b"1"])];
    client.modify(&request, &[]).await.unwrap_err();
    let name = ModifyDnRequest {
        entry: BASE.to_owned(),
        new_rdn: "DC=other".to_owned(),
        delete_old_rdn: false,
        new_superior: None,
    };
    client.rename(&name, &[]).await.unwrap_err();
    let root = AddRequest {
        entry: "DC=other".to_owned(),
        attributes: Vec::new(),
    };
    client.add(&root, &[]).await.unwrap_err();
    // Its session is still there for others.
    client.get(BASE, &[], &[]).await.unwrap();
}

#[tokio::test]
async fn a_request_that_was_given_up_leaves_no_answer() {
    let mut client = client(PASSWORD);
    client.get("", &[], &[]).await.unwrap();
    tokio::select! {
        biased;
        answer = client.get(BASE, &[], &[]) => panic!("{answer:?}"),
        // The request was sent, and is not answered yet.
        () = std::future::ready(()) => {}
    }
    let root = client.get("", &[], &[]).await.unwrap();
    assert_eq!(root.entry.object_name, "");
}

/// A domain controller may close the connection before its refusal arrives.
#[tokio::test]
async fn a_connection_closed_during_the_authentication_is_a_refusal() {
    let mut config = config(PASSWORD);
    config.connector = Some(Connector::new(|_, _| {
        let (near, mut far) = tokio::io::duplex(1000);
        tokio::spawn(async move {
            // The answer to the preamble, then the first token.
            let mut bytes = [0; 1000];
            assert_ne!(far.read(&mut bytes).await.unwrap(), 0);
            far.write_all(&[0x0A]).await.unwrap();
            assert_ne!(far.read(&mut bytes).await.unwrap(), 0);
        });
        async { Ok(near) }
    }));
    let error = AdwsClient::new(config).unwrap().get("", &[], &[]).await.unwrap_err();
    assert!(matches!(error, Error::Adws(AdwsError::Refused(0))), "{error:?}");
}

/// The SID of an account of the test domain.
fn sid(rid: u32) -> Vec<u8> {
    let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for part in [21, 1, 2, 3, rid] {
        sid.extend(u32::to_le_bytes(part));
    }
    sid
}

type Attributes = Vec<(&'static str, Vec<Vec<u8>>)>;
type Texts<'a> = &'a [(&'static str, &'a [&'a str])];

/// The attributes of an entry, from text, with a GUID that `id` makes.
fn attributes(id: u8, texts: Texts<'_>) -> Attributes {
    let texts = texts.iter().map(|(name, values)| {
        let values = values.iter().map(|value| value.as_bytes().to_vec());
        (*name, values.collect())
    });
    texts.chain([("objectGUID", vec![vec![id; 16]])]).collect()
}

/// A forest of one domain and one domain controller, with groups in one another.
fn forest() -> Directory {
    const CONFIGURATION: &str = "CN=Configuration,DC=example,DC=com";
    const SETTINGS: &str = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,CN=Sites,CN=Configuration,DC=example,DC=com";
    let mut domain = attributes(
        1,
        &[
            ("objectClass", &["top", "domainDNS"]),
            ("fSMORoleOwner", &[SETTINGS]),
            ("msDS-Behavior-Version", &["7"]),
            ("msDS-LogonTimeSyncInterval", &["14"]),
            (
                "wellKnownObjects",
                &["B:32:A9D1CA15768811D1ADED00C04FD8D5CD:CN=Users,DC=example,DC=com"],
            ),
            (
                "gPLink",
                &["[LDAP://CN=one,DC=example,DC=com;0][LDAP://CN=two,DC=example,DC=com;2]"],
            ),
        ],
    );
    let mut domain_sid = sid(0);
    domain_sid.truncate(domain_sid.len() - 4);
    domain_sid[1] = 4;
    domain.push(("objectSid", vec![domain_sid]));
    let mut directory = Directory::new()
        .with_naming_context(BASE, domain)
        .with_naming_context(CONFIGURATION, attributes(2, &[("objectClass", &["configuration"])]));

    let accounts: [(&str, u32, Texts<'_>); 6] = [
        (
            "Admin",
            500,
            &[
                ("objectClass", &["user"]),
                ("sAMAccountName", &["admin"]),
                ("userPassword", &[PASSWORD]),
                ("primaryGroupID", &["513"]),
            ],
        ),
        (
            "DC1",
            1000,
            &[
                ("objectClass", &["computer"]),
                ("sAMAccountName", &["DC1$"]),
                ("operatingSystem", &["Test"]),
            ],
        ),
        (
            "Users",
            513,
            &[("objectClass", &["group"]), ("groupType", &["-2147483646"])],
        ),
        (
            "Inner",
            1001,
            &[
                ("objectClass", &["group"]),
                ("groupType", &["-2147483640"]),
                ("member", &["CN=Admin,DC=example,DC=com", "CN=Outer,DC=example,DC=com"]),
            ],
        ),
        (
            "Outer",
            1002,
            &[
                ("objectClass", &["group"]),
                ("groupType", &["-2147483644"]),
                (
                    "member",
                    &[
                        "CN=Inner,DC=example,DC=com",
                        "CN=DC1,DC=example,DC=com",
                        "CN=Gone,DC=example,DC=com",
                    ],
                ),
            ],
        ),
        (
            "Mail",
            1003,
            &[
                ("objectClass", &["group"]),
                ("groupType", &["2"]),
                ("member", &["CN=Admin,DC=example,DC=com"]),
            ],
        ),
    ];
    for (name, rid, texts) in accounts {
        let mut entry = attributes(u8::try_from(rid % 250).unwrap(), texts);
        entry.push(("objectSid", vec![sid(rid)]));
        directory = directory.with_entry(format!("CN={name},{BASE}"), entry);
    }
    let below_configuration: [(&str, Texts<'_>); 9] = [
        (
            "CN=Partitions",
            &[("fSMORoleOwner", &[SETTINGS]), ("uPNSuffixes", &["example.net"])],
        ),
        (
            "CN=EXAMPLE,CN=Partitions",
            &[
                ("objectClass", &["crossRef"]),
                ("systemFlags", &["3"]),
                ("nCName", &[BASE]),
                ("dnsRoot", &["example.com"]),
                ("nETBIOSName", &["EXAMPLE"]),
            ],
        ),
        ("CN=Sites", &[]),
        ("CN=Paris,CN=Sites", &[("objectClass", &["site"])]),
        ("CN=Servers,CN=Paris,CN=Sites", &[]),
        (
            "CN=DC1,CN=Servers,CN=Paris,CN=Sites",
            &[
                ("dNSHostName", &["dc1.example.com"]),
                ("serverReference", &["CN=DC1,DC=example,DC=com"]),
            ],
        ),
        (
            "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,CN=Sites",
            &[
                ("objectClass", &["nTDSDSA"]),
                ("options", &["1"]),
                ("msDS-HasDomainNCs", &[BASE]),
                ("msDS-hasMasterNCs", &[BASE, CONFIGURATION]),
            ],
        ),
        ("CN=Services", &[]),
        ("CN=Windows NT,CN=Services", &[]),
    ];
    for (i, (name, texts)) in below_configuration.into_iter().enumerate() {
        let entry = attributes(100 + u8::try_from(i).unwrap(), texts);
        directory = directory.with_entry(format!("{name},{CONFIGURATION}"), entry);
    }
    let service = format!("CN=Directory Service,CN=Windows NT,CN=Services,{CONFIGURATION}");
    let feature = attributes(
        120,
        &[
            ("objectClass", &["msDS-OptionalFeature"]),
            ("cn", &["Recycle Bin Feature"]),
            ("msDS-OptionalFeatureFlags", &["1"]),
        ],
    );
    let feature = feature.into_iter().chain([(
        "msDS-OptionalFeatureGUID",
        vec![vec![
            0xd8, 0xdc, 0x6d, 0x76, 0xd0, 0xac, 0x5e, 0x44, 0xf3, 0xb9, 0xa7, 0xf9, 0xb6, 0x74, 0x4f, 0x2a,
        ]],
    )]);
    directory
        .with_entry(service.as_str(), attributes(121, &[]))
        .with_entry(format!("CN=Optional Features,{service}"), attributes(122, &[]))
        .with_entry(
            format!("CN=Recycle Bin Feature,CN=Optional Features,{service}"),
            feature,
        )
}

fn forest_client() -> AdwsClient {
    AdwsClient::new(config_of(forest(), PASSWORD)).unwrap()
}

#[tokio::test]
async fn gives_members_and_groups() {
    let mut client = forest_client();
    let admin = format!("CN=Admin,{BASE}");
    let names = |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    let mut members = async |group: &str, recursive| {
        let group = format!("CN={group},{BASE}");
        let members = client.group_members(BASE, &group, recursive).await.unwrap();
        let mut found: Vec<_> = members.into_iter().map(|member| member.name).collect();
        found.sort();
        found
    };
    assert_eq!(members("Outer", false).await, names(&["DC1", "Inner"]));
    // Groups that are members of one another end.
    assert_eq!(members("Outer", true).await, names(&["Admin", "DC1"]));
    // By the primary group.
    assert_eq!(members("Users", false).await, names(&["Admin"]));

    let mut direct = client.direct_groups(BASE, &admin).await.unwrap();
    direct.sort_by(|a, b| a.name.cmp(&b.name));
    let direct: Vec<_> = direct
        .iter()
        .map(|group| (group.name.as_str(), group.scope, group.kind))
        .collect();
    assert_eq!(
        direct,
        [
            ("Inner", GroupScope::Universal, GroupKind::Security),
            ("Mail", GroupScope::Global, GroupKind::Distribution),
            ("Users", GroupScope::Global, GroupKind::Security),
        ]
    );
    let mut all = client.authorization_groups(BASE, &admin).await.unwrap();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    let all: Vec<_> = all
        .iter()
        .map(|group| (group.name.as_str(), group.sid.clone()))
        .collect();
    assert_eq!(
        all,
        [
            ("Inner", Some(sid(1001))),
            ("Outer", Some(sid(1002))),
            ("Users", Some(sid(513)))
        ]
    );

    for (partition, group) in [
        (BASE, "CN=Gone,DC=example,DC=com"),
        (BASE, &admin),
        ("DC=other", &admin),
    ] {
        let error = client.group_members(partition, group, false).await.unwrap_err();
        let Error::Adws(AdwsError::Fault(fault)) = error else {
            panic!("{error:?}");
        };
        assert_eq!(fault.subcode, "GetADGroupMemberFault");
        assert!(matches!(fault.action_error(), Some(ActionError::Other(_))), "{fault:?}");
    }
}

#[tokio::test]
async fn tells_the_topology() {
    let mut client = forest_client();
    let host = Some("dc1.example.com".to_owned());

    let domain = client.domain().await.unwrap();
    assert_eq!((domain.dn.as_str(), domain.level), (BASE, 7));
    assert_eq!(domain.netbios_name.as_deref(), Some("EXAMPLE"));
    assert_eq!(domain.controllers, ["dc1.example.com"]);
    assert_eq!((&domain.pdc_emulator, &domain.rid_master), (&host, &None));
    assert_eq!(domain.users_container.as_deref(), Some("CN=Users,DC=example,DC=com"));
    assert_eq!(
        domain.linked_group_policies,
        ["CN=one,DC=example,DC=com", "CN=two,DC=example,DC=com"]
    );
    let interval = domain.last_logon_replication_interval.unwrap();
    assert_eq!(interval.as_secs(), 14 * 86400);

    let forest = client.forest().await.unwrap();
    assert_eq!(forest.root_domain.as_deref(), Some("example.com"));
    assert_eq!(
        (&forest.domains[..], &forest.sites[..]),
        (&["example.com".to_owned()][..], &["Paris".to_owned()][..])
    );
    assert_eq!(
        (forest.domain_naming_master, forest.schema_master),
        (host.clone(), None)
    );
    assert_eq!(
        (forest.global_catalogs, forest.upn_suffixes),
        (vec!["dc1.example.com".to_owned()], vec!["example.net".to_owned()])
    );

    let controllers = client.domain_controllers().await.unwrap();
    let [controller] = &controllers[..] else {
        panic!("{controllers:?}")
    };
    assert_eq!(
        (controller.name.as_deref(), &controller.host_name),
        (Some("DC1"), &host)
    );
    assert_eq!(
        controller.roles,
        [
            OperationMasterRole::PdcEmulator,
            OperationMasterRole::DomainNamingMaster
        ]
    );
    assert_eq!(
        (controller.site.as_deref(), controller.os_name.as_deref()),
        (Some("Paris"), Some("Test"))
    );
    assert_eq!((controller.ldap_port, controller.partitions.len()), (389, 2));
    assert!(controller.is_enabled && controller.is_global_catalog && !controller.is_read_only);

    let features = client.optional_features().await.unwrap();
    assert_eq!(features.len(), 1);
    assert_eq!(features[0].guid, ironldap_pdu::ad::OptionalFeature::RECYCLE_BIN);
    assert!(features[0].enabled_scopes.is_empty());
}

#[tokio::test]
async fn translates_names() {
    let mut client = forest_client();
    let dn = r"CN=a/b\, c,OU=Paris,DC=example,DC=com".to_owned();
    let names = vec![dn, BASE.to_owned(), "nothing".to_owned()];
    let canonical = client
        .translate_names(names, NameFormat::DistinguishedName, NameFormat::CanonicalName)
        .await
        .unwrap();
    let canonical: Vec<_> = canonical
        .iter()
        .map(|name| (name.name.as_deref(), name.result))
        .collect();
    assert_eq!(
        canonical,
        [
            (Some("example.com/Paris/a\\/b, c"), 0),
            (Some("example.com/"), 0),
            (None, 2)
        ]
    );
    let names = vec!["example.com/admin".to_owned(), "example.com/Gone".to_owned()];
    let found = client
        .translate_names(names, NameFormat::CanonicalName, NameFormat::DistinguishedName)
        .await
        .unwrap();
    assert_eq!(found[0].name.as_deref(), Some("CN=Admin,DC=example,DC=com"));
    assert_eq!((&found[1].name, found[1].result), (&None, 2));
}

#[tokio::test]
async fn sets_and_changes_passwords() {
    let config = config_of(forest(), PASSWORD);
    let mut client = AdwsClient::new(config.clone()).unwrap();
    let admin = format!("CN=Admin,{BASE}");
    client.set_password(BASE, &admin, "Second-1").await.unwrap();
    client
        .change_password(BASE, &admin, "Second-1", "Third-\u{e9}<1")
        .await
        .unwrap();

    let error = client
        .change_password(BASE, &admin, "Second-1", "Fourth-1")
        .await
        .unwrap_err();
    assert!(!error.to_string().contains("Fourth"));
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(fault.subcode, "ChangePasswordFault");
    let error = fault.directory_error().unwrap();
    assert_eq!((error.result_code, error.win32_error), (Some(19), Some(0x56)));
    client
        .set_password(BASE, &format!("CN=Gone,{BASE}"), "Second-1")
        .await
        .unwrap_err();

    // The next session needs the new one.
    let mut config = config;
    assert!(AdwsClient::new(config.clone()).unwrap().domain().await.is_err());
    config.credentials.password = "Third-\u{e9}<1".to_owned();
    AdwsClient::new(config).unwrap().domain().await.unwrap();
}

#[tokio::test]
async fn moves_roles_and_enables_features() {
    let mut directory = forest();
    let partitions = format!("CN=Partitions,CN=Configuration,{BASE}");
    let schema = format!("CN=Schema,CN=Configuration,{BASE}");
    directory = directory.with_entry(schema, attributes(130, &[("objectClass", &["dMD"])]));
    let mut client = AdwsClient::new(config_of(directory, PASSWORD)).unwrap();

    client
        .transfer_operation_master_role_for_good(OperationMasterRole::PdcEmulator)
        .await
        .unwrap();
    // No one has this role: it can only be taken.
    let role = OperationMasterRole::SchemaMaster;
    let error = client.transfer_operation_master_role_for_good(role).await.unwrap_err();
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(fault.subcode, "MoveADOperationMasterRoleFault");
    assert_eq!(fault.directory_error().unwrap().result_code, Some(53));
    assert!(client.seize_operation_master_role_for_good(role).await.unwrap());
    assert_eq!(
        client.forest().await.unwrap().schema_master.as_deref(),
        Some("dc1.example.com")
    );
    assert!(!client.seize_operation_master_role_for_good(role).await.unwrap());

    let feature = ironldap_pdu::ad::OptionalFeature::RECYCLE_BIN;
    client
        .enable_optional_feature_for_good(BASE, feature)
        .await
        .unwrap_err();
    client
        .enable_optional_feature_for_good(&partitions, GUID)
        .await
        .unwrap_err();
    client.disable_optional_feature(&partitions, feature).await.unwrap_err();
    assert_eq!(
        client.optional_features().await.unwrap()[0].enabled_scopes,
        Vec::<String>::new()
    );
    client
        .enable_optional_feature_for_good(&partitions, feature)
        .await
        .unwrap();
    assert_eq!(
        client.optional_features().await.unwrap()[0].enabled_scopes,
        [partitions]
    );
}
