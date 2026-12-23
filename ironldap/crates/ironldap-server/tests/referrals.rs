//! Referral objects ([RFC 3296]) in the test server, and the client's referral follower across two servers:
//! a search that meets a referral object gets a continuation reference, an operation below one gets a
//! `referral` result, and ManageDsaIT makes the object a plain entry.
//!
//! [RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296

#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "common/memory.rs"]
mod memory;

use std::sync::Arc;

use ironldap_pdu::controls::ManageDsaIt;
use ironldap_pdu::{
    Change, Control, Filter, ModifyOperation, ModifyRequest, PartialAttribute, SearchRequest, SearchScope,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, ReferralFollower, SearchItem};

const BASE: &str = "DC=example,DC=com";
const REMOTE: &str = "OU=Remote,DC=example,DC=com";
const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
/// Where the referral object points: a name the follower maps to the second server.
const REMOTE_URL: &str = "ldap://remote.example.com:389/OU=Remote,DC=example,DC=com";

fn admin_entry(directory: Directory) -> Directory {
    directory.with_entry(
        ADMIN,
        [
            ("objectClass", vec!["user"]),
            ("cn", vec!["Admin"]),
            ("userPassword", vec![PASSWORD]),
        ],
    )
}

/// The first server: the naming context, a local user, and a referral object for `OU=Remote` with a stale
/// entry below it that searches must not see.
fn local() -> Directory {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(format!("CN=Near,CN=Users,{BASE}"), [("objectClass", vec!["user"])])
        .with_entry(
            REMOTE,
            [
                ("objectClass", vec!["referral", "extensibleObject"]),
                ("ref", vec![REMOTE_URL]),
            ],
        )
        .with_entry(format!("CN=Stale,{REMOTE}"), [("objectClass", vec!["user"])]);
    admin_entry(directory)
}

/// The second server, which holds `OU=Remote`.
fn remote() -> Directory {
    let directory = Directory::new()
        .with_naming_context(REMOTE, [("objectClass", vec!["organizationalUnit"])])
        .with_entry(format!("CN=Far,{REMOTE}"), [("objectClass", vec!["user"])]);
    admin_entry(directory)
}

async fn start(directory: Directory) -> u16 {
    let server = Server::new(directory, ServerConfig::default());
    let (port, _) = memory::serve(server);
    port
}

fn config(port: u16) -> ClientConfig {
    let mut config = memory::client_config(port).with_auth(Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    config
}

/// The entries' DNs, sorted, and the references of a search.
async fn search(
    client: &Client,
    base: &str,
    scope: SearchScope,
    controls: Vec<Control>,
) -> ironldap_tokio::Result<(Vec<String>, Vec<Vec<String>>)> {
    let request = SearchRequest::new(base, scope, Filter::parse("(objectClass=*)").unwrap()).with_attributes(["1.1"]);
    let mut search = client.search(request, controls).await?;
    let (mut entries, mut references) = (Vec::new(), Vec::new());
    while let Some(item) = search.next().await? {
        match item {
            SearchItem::Entry(entry) => entries.push(entry.object_name),
            SearchItem::Reference(urls) => references.push(urls),
        }
    }
    entries.sort();
    Ok((entries, references))
}

#[tokio::test]
async fn referral_objects() {
    let port = start(local()).await;
    let client = Client::connect(&config(port)).await.unwrap();

    // The referral object is a reference, with the search's scope; what lies below it is not searched.
    let (entries, references) = search(&client, BASE, SearchScope::WholeSubtree, Vec::new())
        .await
        .unwrap();
    let mut expected = vec![
        BASE.to_owned(),
        format!("CN=Users,{BASE}"),
        ADMIN.to_owned(),
        format!("CN=Near,CN=Users,{BASE}"),
    ];
    expected.sort();
    assert_eq!(entries, expected);
    assert_eq!(references, [vec![format!("{REMOTE_URL}??sub")]]);
    let (_, references) = search(&client, BASE, SearchScope::SingleLevel, Vec::new())
        .await
        .unwrap();
    assert_eq!(references, [vec![format!("{REMOTE_URL}??base")]]);

    // A search from below the object, and an update there, are referred with the URL's DN made longer.
    let far = format!("CN=Far,{REMOTE}");
    let expected = [String::from(
        "ldap://remote.example.com:389/CN=Far,OU=Remote,DC=example,DC=com",
    )];
    let error = search(&client, &far, SearchScope::BaseObject, Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.referrals().unwrap(), expected);
    let modify = ModifyRequest {
        object: far,
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["here"]),
        )],
    };
    let error = client.modify(modify, Vec::new()).await.unwrap_err();
    assert_eq!(error.referrals().unwrap(), expected);

    // Nor can an entry move there.
    let rename = |new_superior: &str| ironldap_pdu::ModifyDnRequest {
        entry: format!("CN=Near,CN=Users,{BASE}"),
        new_rdn: String::from("CN=Near"),
        delete_old_rdn: false,
        new_superior: Some(new_superior.to_owned()),
    };
    let below = format!("CN=Stale,{REMOTE}");
    for superior in [REMOTE, below.as_str()] {
        let error = client.modify_dn(rename(superior), Vec::new()).await.unwrap_err();
        let expected = ironldap_pdu::ResultCode::AFFECTS_MULTIPLE_DSAS;
        assert_eq!(error.result_code(), Some(expected), "{superior}: {error}");
    }

    // With ManageDsaIT, the referral object and what lies below it are plain entries.
    let manage = || vec![Control::from_value(&ManageDsaIt, true).unwrap()];
    let (entries, references) = search(&client, REMOTE, SearchScope::WholeSubtree, manage())
        .await
        .unwrap();
    assert_eq!(entries, [format!("CN=Stale,{REMOTE}"), REMOTE.to_owned()]);
    assert!(references.is_empty());
    client.modify_dn(rename(REMOTE), manage()).await.unwrap();
    client.unbind().unwrap();
}

/// The application gives each server its credentials, or refuses it before anything is sent.
#[tokio::test]
async fn follower_configures_each_server() {
    use std::sync::Mutex;

    let remote_port = start(remote()).await;
    let local_port = start(local()).await;
    let client = Client::connect(&config(local_port)).await.unwrap();
    for is_trusted in [true, false] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&seen);
        // The credentials of the template are of no use on the second server.
        let template = config(local_port).with_auth(Auth::Simple {
            name: ADMIN.to_owned(),
            password: String::from("wrong"),
        });
        let follower = ReferralFollower::new(template).with_configure(move |url, mut given| {
            shared.lock().unwrap().push(url.host.unwrap_or_default());
            async move {
                if !is_trusted {
                    return Err(ironldap_tokio::Error::Config(String::from("not this server")));
                }
                given.host = String::from("127.0.0.1");
                given.port = Some(remote_port);
                Ok(given.with_auth(config(remote_port).auth))
            }
        });
        // Twice: a connection is reused as it is.
        for _ in 0..2 {
            let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
            let found = follower.search(&client, request, Vec::new()).await.unwrap();
            let far = format!("CN=Far,{REMOTE}");
            assert_eq!(found.entries.iter().any(|e| e.object_name == far), is_trusted);
            assert_eq!(found.failed.len(), usize::from(!is_trusted), "{:?}", found.failed);
        }
        let expected = vec![String::from("remote.example.com"); if is_trusted { 1 } else { 2 }];
        assert_eq!(*seen.lock().unwrap(), expected);
    }
}

/// A server that does not answer keeps nobody from the others; two callers of one server share a connection.
#[tokio::test]
async fn follower_connects_to_several_at_once() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use ironldap_pdu::LdapUrl;

    let port = start(remote()).await;
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let follower = ReferralFollower::new(config(port)).with_configure(move |url, mut given| {
        let count = Arc::clone(&count);
        async move {
            if url.host.as_deref() == Some("silent.example.com") {
                core::future::pending::<()>().await;
            }
            count.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
            given.host = String::from("127.0.0.1");
            given.port = Some(port);
            Ok(given)
        }
    });
    let silent = LdapUrl::parse("ldap://silent.example.com").unwrap();
    let other = LdapUrl::parse("ldap://remote.example.com").unwrap();
    tokio::select! {
        biased;
        _ = follower.connect(&silent) => panic!("connected to a server that does not answer"),
        (first, second) = async { tokio::join!(follower.connect(&other), follower.connect(&other)) } => {
            first.unwrap();
            second.unwrap();
        }
    }
    assert_eq!(opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn follower_across_servers() {
    let local_port = start(local()).await;
    let remote_port = start(remote()).await;
    let client = Client::connect(&config(local_port)).await.unwrap();
    let follower = ReferralFollower::new(config(local_port)).with_address_map(Arc::new(move |host: &str, port| {
        if host == "remote.example.com" {
            (String::from("127.0.0.1"), remote_port)
        } else {
            (host.to_owned(), port)
        }
    }));

    // A subtree search: the local users, then the remote one through the reference.
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=user)").unwrap(),
    )
    .with_attributes(["1.1"]);
    let followed = follower.search(&client, request, Vec::new()).await.unwrap();
    let mut names: Vec<String> = followed.entries.iter().map(|e| e.object_name.clone()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            ADMIN.to_owned(),
            format!("CN=Far,{REMOTE}"),
            format!("CN=Near,CN=Users,{BASE}")
        ]
    );
    assert_eq!(followed.followed, [format!("{REMOTE_URL}??sub")]);
    assert!(followed.failed.is_empty());

    // A search whose base is below the referral object: referred, then answered by the remote server.
    let request = SearchRequest::new(
        format!("CN=Far,{REMOTE}"),
        SearchScope::BaseObject,
        Filter::parse("(objectClass=*)").unwrap(),
    );
    let followed = follower.search(&client, request, Vec::new()).await.unwrap();
    assert_eq!(followed.entries.len(), 1);
    assert!(followed.done.is_none());
    client.unbind().unwrap();
}

/// Servers that refer to each other: no server searches the same base twice, however the URLs are written.
#[tokio::test]
async fn referral_loops() {
    let near = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(REMOTE, [("objectClass", vec!["referral"]), ("ref", vec![REMOTE_URL])]);
    let near_port = start(admin_entry(near)).await;
    let config = config(near_port);
    let mut far = remote();
    for (i, url) in [
        format!("ldap://{}:{near_port}/{BASE}", config.host),
        format!("LDAP://{}.:{near_port}/dc=EXAMPLE, dc=com", config.host.to_uppercase()),
        format!("ldap://remote.example.com/{}", REMOTE.to_lowercase()),
        format!("ldap://REMOTE.example.com./{REMOTE}"),
    ]
    .into_iter()
    .enumerate()
    {
        far = far.with_entry(
            format!("OU=Back{i},{REMOTE}"),
            [("objectClass", vec![String::from("referral")]), ("ref", vec![url])],
        );
    }
    let far_port = start(far).await;
    let client = Client::connect(&config).await.unwrap();
    let near_host = config.host.clone();
    let follower = ReferralFollower::new(config).with_address_map(Arc::new(move |host: &str, port| {
        if host.to_lowercase().starts_with("remote") {
            (near_host.clone(), far_port)
        } else {
            (host.to_owned(), port)
        }
    }));
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let found = follower.search(&client, request, Vec::new()).await.unwrap();
    assert!(found.failed.is_empty(), "{:?}", found.failed);
    assert_eq!(found.followed, [format!("{REMOTE_URL}??sub")]);
    // The administrator is in the directory of both servers.
    let count = |name: &str| found.entries.iter().filter(|entry| entry.object_name == name).count();
    assert_eq!(
        [count(BASE), count(REMOTE), count(&format!("CN=Far,{REMOTE}"))],
        [1, 1, 1]
    );
}

/// Search scoping as on a domain controller: `LDAP_SERVER_DOMAIN_SCOPE_OID`, or the domain scope flag of
/// `LDAP_SERVER_SEARCH_OPTIONS_OID`, drops the continuation references; a subtree search from the empty base
/// is refused with `noSuchObject` unless the phantom root flag asks for every naming context.
#[tokio::test]
async fn search_scoping() {
    use ironldap_pdu::ResultCode;
    use ironldap_pdu::ad::{DomainScope, SearchOptions, SearchOptionsFlags};

    let port = start(local()).await;
    let client = Client::connect(&config(port)).await.unwrap();
    let options = |flags| vec![Control::from_value(&SearchOptions { flags }, true).unwrap()];

    let (all, references) = search(&client, BASE, SearchScope::WholeSubtree, Vec::new())
        .await
        .unwrap();
    assert_eq!(references.len(), 1);
    let domain_scope = vec![Control::from_value(&DomainScope, true).unwrap()];
    for controls in [domain_scope, options(SearchOptionsFlags::DOMAIN_SCOPE)] {
        let (entries, references) = search(&client, BASE, SearchScope::WholeSubtree, controls)
            .await
            .unwrap();
        assert_eq!(entries, all);
        assert!(references.is_empty());
    }

    let refused = search(&client, "", SearchScope::WholeSubtree, Vec::new())
        .await
        .unwrap_err();
    assert_eq!(refused.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    let (phantom, references) = search(
        &client,
        "",
        SearchScope::WholeSubtree,
        options(SearchOptionsFlags::PHANTOM_ROOT),
    )
    .await
    .unwrap();
    assert_eq!(phantom, all);
    assert_eq!(references.len(), 1);
    client.unbind().unwrap();
}

/// Alternatives of a reference: one that failed for an earlier reference does not hide the others, and the entries
/// of one that fails halfway do not come twice.
#[tokio::test]
async fn referral_alternatives() {
    use ironldap_pdu::ResultCode;

    let good = start(remote()).await;
    // Sends one entry, then fails.
    let halfway = Server::new(
        remote(),
        ServerConfig {
            size_limit: 1,
            ..ServerConfig::default()
        },
    );
    let (bad, _) = memory::serve(halfway);

    let mut directory = admin_entry(Directory::new().with_naming_context(BASE, [("objectClass", vec!["domain"])]));
    for name in ["one", "two"] {
        let urls = ["bad", name].map(|host| format!("ldap://{host}.example.com/OU=Remote,DC=example,DC=com"));
        directory = directory.with_entry(
            format!("OU={name},{BASE}"),
            [("objectClass", vec![String::from("referral")]), ("ref", urls.to_vec())],
        );
    }
    let local = start(directory).await;
    let client = Client::connect(&config(local)).await.unwrap();
    let follower = ReferralFollower::new(config(local)).with_address_map(Arc::new(move |host, _| {
        let port = if host.starts_with("bad") { bad } else { good };
        (String::from("127.0.0.1"), port)
    }));
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let found = follower.search(&client, request, Vec::new()).await.unwrap();
    assert!(found.failed.is_empty(), "{:?}", found.failed);
    assert_eq!(found.done.unwrap().result.result_code, ResultCode::SUCCESS);
    let mut far: Vec<&str> = found
        .entries
        .iter()
        .map(|e| e.object_name.as_str())
        .filter(|dn| dn.ends_with(REMOTE))
        .collect();
    far.sort_unstable();
    let expected = format!("CN=Far,{REMOTE}");
    // Both references, once each.
    assert_eq!(far, [expected.as_str(), expected.as_str(), REMOTE, REMOTE]);
}

/// What a server found before its size limit is kept, whichever alternative it is.
#[tokio::test]
async fn part_of_a_followed_search() {
    let halfway = Server::new(
        remote(),
        ServerConfig {
            size_limit: 1,
            ..ServerConfig::default()
        },
    );
    let (bad, _) = memory::serve(halfway);

    for hosts in [["bad", "none"], ["none", "bad"]] {
        let urls = hosts.map(|host| format!("ldap://{host}.example.com/{REMOTE}"));
        let directory = Directory::new()
            .with_naming_context(BASE, [("objectClass", vec!["domain"])])
            .with_entry(
                format!("OU=one,{BASE}"),
                [("objectClass", vec![String::from("referral")]), ("ref", urls.to_vec())],
            );
        let local = start(admin_entry(directory)).await;
        let client = Client::connect(&config(local)).await.unwrap();
        let follower = ReferralFollower::new(config(local)).with_address_map(Arc::new(move |host, _| {
            (String::from("127.0.0.1"), if host.starts_with("bad") { bad } else { 1 })
        }));
        let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
        let found = follower.search(&client, request, Vec::new()).await.unwrap();
        assert_eq!(found.failed.len(), 1, "{:?}", found.failed);
        let of_remote = found.entries.iter().filter(|e| e.object_name.ends_with(REMOTE));
        assert_eq!(of_remote.count(), 1, "{hosts:?}");
    }
}

/// The limits of the client, or of the template, are for the searches on all the servers together. Another server is
/// not tried for less.
#[tokio::test]
async fn limits_on_a_followed_search() {
    use ironldap_tokio::{Error, ResultLimits};

    let far = start(remote()).await;
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            format!("OU=one,{BASE}"),
            [
                ("objectClass", vec![String::from("referral")]),
                ("ref", vec![format!("ldap://far.example.com/{REMOTE}")]),
            ],
        );
    let template = config(start(admin_entry(directory)).await);
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    // The domain, the administrator, a reference, and the two entries of the other server.
    for (max_results, in_client) in [(5, true), (4, true), (4, false)] {
        let limits = ResultLimits {
            max_results: Some(max_results),
            max_bytes: None,
        };
        let mut own = template.clone();
        let mut followed = template.clone();
        if in_client {
            own.result_limits = limits;
        } else {
            followed.result_limits = limits;
        }
        let client = Client::connect(&own).await.unwrap();
        let follower = ReferralFollower::new(followed)
            .with_address_map(Arc::new(move |_: &str, _| (String::from("127.0.0.1"), far)));
        let found = follower.search(&client, request.clone(), Vec::new()).await;
        if max_results == 5 {
            let found = found.unwrap();
            assert_eq!(found.entries.len(), 4);
            assert!(found.failed.is_empty(), "{:?}", found.failed);
        } else {
            assert!(matches!(found, Err(Error::LimitExceeded(_))), "{found:?}");
        }
    }
}
