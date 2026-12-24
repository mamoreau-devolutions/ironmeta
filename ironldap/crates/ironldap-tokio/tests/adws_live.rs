//! Live tests of Active Directory Web Services (port 9389) against a domain controller. They only read.
//!
//! Skipped unless `IRONLDAP_TEST_SERVER`, `IRONLDAP_TEST_USER` (`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD` are set, as for
//! the LDAP ones. `IRONLDAP_TEST_ADWS_PORT` is the port when it is not 9389.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;

use ironldap_connector::{Credentials, SspiBackend, SspiPackage};
use ironldap_pdu::{Filter, SearchRequest, SearchScope, ValueRange};
use ironldap_tokio::adws::{ActionError, AdwsClient, AdwsConfig, AdwsError, GroupKind, NameFormat, Object};
use ironldap_tokio::{Auth, Client, ClientConfig, Error};

fn config(package: SspiPackage) -> Option<AdwsConfig> {
    let variable = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
    let server = variable("IRONLDAP_TEST_SERVER")?;
    let host = server.split(':').next().unwrap();
    let credentials = Credentials::new(variable("IRONLDAP_TEST_USER")?, variable("IRONLDAP_TEST_PASSWORD")?);
    let mut credentials = credentials.with_package(package);
    if package == SspiPackage::Kerberos {
        credentials.kdc_url = Some(format!("tcp://{host}:88"));
    }
    let mut config = AdwsConfig::new(host, credentials);
    if let Some(port) = variable("IRONLDAP_TEST_ADWS_PORT") {
        config.port = port.parse().unwrap();
    }
    Some(config)
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn text(object: &Object, name: &str) -> String {
    let values = &object.entry.attribute(name).unwrap().values;
    String::from_utf8(values[0].clone()).unwrap()
}

async fn naming_context(client: &mut AdwsClient) -> String {
    let root = client.get("", &[], &[]).await.unwrap();
    text(&root, "defaultNamingContext")
}

#[tokio::test]
async fn reads_objects() {
    let kinds = [
        (SspiPackage::Ntlm, SspiBackend::Portable),
        (SspiPackage::Kerberos, SspiBackend::Portable),
        #[cfg(windows)]
        (SspiPackage::Negotiate, SspiBackend::System),
    ];
    for (package, backend) in kinds {
        let Some(mut config) = config(package) else { return };
        config.credentials.backend = backend;
        let mut client = AdwsClient::new(config).unwrap();
        let domain = naming_context(&mut client).await;

        let all = client.get(&domain, &[], &[]).await.unwrap();
        assert_eq!(all.class, "domainDNS");
        assert_eq!(all.entry.object_name, domain);
        let some = client
            .get(all.guid.as_deref().unwrap(), &names(&["objectSid", "dc", "info"]), &[])
            .await
            .unwrap();
        assert_eq!(some.entry.object_name, domain);
        assert_eq!(some.guid, all.guid);
        assert_eq!(some.entry.attribute("dc"), all.entry.attribute("dc"));
        assert_eq!(some.entry.attribute("objectSid"), all.entry.attribute("objectSid"));
        assert!(some.entry.attribute("info").is_none());
    }
}

#[tokio::test]
async fn searches_like_ldap() {
    let Some(config) = config(SspiPackage::Ntlm) else {
        return;
    };
    let ldap = ClientConfig::new(&config.host).with_auth(Auth::Sasl(config.credentials.clone()));
    let mut client = AdwsClient::new(config).unwrap();
    let domain = naming_context(&mut client).await;
    let mut request = SearchRequest::new(
        domain,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=group)").unwrap(),
    );
    request.attributes = names(&[
        "cn",
        "groupType",
        "objectSid",
        "objectGUID",
        "whenCreated",
        "nTSecurityDescriptor",
    ]);

    let search = client.search(&request, Some(("cn", true)), Vec::new()).await.unwrap();
    let groups = search.with_page_size(10).collect().await.unwrap();
    assert!(groups.len() > 10, "{} groups", groups.len());
    assert!(
        groups
            .iter()
            .all(|object| object.class == "group" && object.guid.is_some())
    );

    // Every attribute of thousands of objects.
    let root = client.get("", &[], &[]).await.unwrap();
    let schema = text(&root, "schemaNamingContext");
    let filter = Filter::parse("(objectClass=*)").unwrap();
    let every = SearchRequest::new(schema, SearchScope::WholeSubtree, filter);
    let search = client.search(&every, None, Vec::new()).await.unwrap();
    let schema = search.collect().await.unwrap();
    assert!(schema.len() > 1000, "{} objects", schema.len());

    let ldap = Client::connect(&ldap).await.unwrap();
    for (request, found) in [(request, groups), (every, schema)] {
        let entries = ldap.search_paged(request, 500, Vec::new()).collect().await.unwrap();
        assert_eq!(entries.len(), found.len());
        let found: HashMap<_, _> = found.iter().map(|object| (&object.entry.object_name, object)).collect();
        for entry in entries {
            let object = found[&entry.object_name];
            for attribute in &entry.attributes {
                assert_eq!(
                    object.entry.attribute(&attribute.attr_type),
                    Some(attribute),
                    "{}",
                    entry.object_name
                );
            }
        }
    }
}

#[tokio::test]
async fn reads_ranges_and_gives_up_a_search() {
    let Some(config) = config(SspiPackage::Ntlm) else {
        return;
    };
    let mut client = AdwsClient::new(config).unwrap();
    let domain = naming_context(&mut client).await;
    let schema = client.get("", &[], &[]).await.unwrap();
    let schema = text(&schema, "schemaNamingContext");
    let range = ValueRange::sized(0, 5).describe("mayContain");
    let person = format!("CN=Organizational-Person,{schema}");
    let object = client.get(&person, &[range], &[]).await.unwrap();
    let (attribute, range) = object.entry.ranged_attribute("mayContain").unwrap();
    assert_eq!((attribute.values.len(), range.high), (5, Some(4)), "{object:?}");

    let filter = Filter::parse("(objectClass=*)").unwrap();
    let request = SearchRequest::new(domain, SearchScope::WholeSubtree, filter);
    let mut search = client
        .search(&request, None, Vec::new())
        .await
        .unwrap()
        .with_page_size(3);
    let page = search.next_page().await.unwrap().unwrap();
    assert_eq!(page.objects.len(), 3);
    search.close().await.unwrap();
}

#[tokio::test]
async fn tells_why_it_is_refused() {
    let Some(config) = config(SspiPackage::Ntlm) else {
        return;
    };
    let mut client = AdwsClient::new(config.clone()).unwrap();
    let error = client
        .get("CN=NoSuchObject,DC=example,DC=com", &[], &[])
        .await
        .unwrap_err();
    let Error::Adws(AdwsError::Fault(fault)) = &error else {
        panic!("{error:?}");
    };
    let directory = fault.directory_error().unwrap();
    assert_eq!(directory.result_code, Some(10), "{fault}");
    assert_eq!(directory.referrals.len(), 1);
    // The session goes on.
    let domain = naming_context(&mut client).await;
    let filter = Filter::parse("(cn=a)").unwrap();
    let mut request = SearchRequest::new(domain, SearchScope::WholeSubtree, filter);
    request.attributes = names(&["noSuchName"]);
    let error = client.search(&request, None, Vec::new()).await.unwrap_err();
    assert!(error.to_string().contains("noSuchName"), "{error}");

    // An account that does not exist, so that none is locked.
    let mut wrong = config;
    wrong.credentials = Credentials::new("no-such-account", "Wrong-Passw0rd").with_package(SspiPackage::Ntlm);
    let error = AdwsClient::new(wrong).unwrap().get("", &[], &[]).await.unwrap_err();
    assert!(
        matches!(error, Error::Adws(AdwsError::Refused(0x8009_030C | 0))),
        "{error:?}"
    );
}

/// The custom actions, against what LDAP says of the same objects.
#[tokio::test]
async fn runs_custom_actions() {
    let Some(config) = config(SspiPackage::Ntlm) else {
        return;
    };
    let host = config.host.clone();
    let mut client = AdwsClient::new(config).unwrap();
    let partition = naming_context(&mut client).await;

    let domain = client.domain().await.unwrap();
    assert_eq!(
        (domain.dn.as_str(), domain.class.as_str()),
        (partition.as_str(), "domainDNS")
    );
    let same = |other: &String| other.eq_ignore_ascii_case(&host);
    assert!(domain.controllers.iter().any(same));
    assert!(domain.sid.is_some() && domain.netbios_name.is_some() && domain.level > 0);
    let forest = client.forest().await.unwrap();
    assert!(forest.domains.contains(domain.dns_root.as_ref().unwrap()), "{forest:?}");
    assert!(!forest.sites.is_empty() && forest.global_catalogs.iter().any(same));

    let controllers = client.domain_controllers().await.unwrap();
    assert_eq!(
        controllers.len(),
        domain.controllers.len() + domain.read_only_controllers.len()
    );
    let own = controllers
        .iter()
        .find(|dc| dc.host_name.as_ref().is_some_and(same))
        .unwrap();
    assert!(own.is_enabled && own.ldap_port == 389 && own.site.is_some(), "{own:?}");
    assert!(own.partitions.contains(&partition));

    let features = client.optional_features().await.unwrap();
    assert!(features.iter().any(|feature| feature.name == "Recycle Bin Feature"));

    // Domain Admins, whose name depends on the language of the domain.
    let mut sid = domain.sid.clone().unwrap();
    sid[1] += 1;
    sid.extend(512_u32.to_le_bytes());
    let search = SearchRequest::new(
        &partition,
        SearchScope::WholeSubtree,
        Filter::eq("objectSid", sid.clone()),
    );
    let found = client
        .search(&search, None, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    let admins = &found[0].entry.object_name;
    let members = client.group_members(&partition, admins, true).await.unwrap();
    assert!(
        members
            .iter()
            .all(|member| member.class != "group" && member.sid.is_some())
    );
    let member = &members[0];
    let groups = client.authorization_groups(&partition, &member.dn).await.unwrap();
    assert!(
        groups
            .iter()
            .any(|group| group.dn == *admins && group.sid.as_ref() == Some(&sid) && group.kind == GroupKind::Security)
    );
    let direct = client.direct_groups(&partition, &member.dn).await.unwrap();
    assert!(!direct.is_empty());

    let canonical = client
        .translate_names(
            vec![member.dn.clone()],
            NameFormat::DistinguishedName,
            NameFormat::CanonicalName,
        )
        .await
        .unwrap();
    let name = canonical[0].name.clone().unwrap();
    let nobody = format!("{}/nobody of this name", domain.dns_root.as_ref().unwrap());
    let back = client
        .translate_names(
            vec![name, nobody],
            NameFormat::CanonicalName,
            NameFormat::DistinguishedName,
        )
        .await
        .unwrap();
    assert_eq!(
        (back[0].result, back[0].name.as_deref()),
        (0, Some(member.dn.as_str())),
        "{back:?}"
    );
    assert_eq!((back[1].result, &back[1].name), (2, &None), "{back:?}");

    let error = client
        .group_members(&partition, &format!("CN=nobody,{partition}"), false)
        .await
        .unwrap_err();
    let Error::Adws(AdwsError::Fault(fault)) = error else {
        panic!("{error:?}");
    };
    assert_eq!(fault.subcode, "GetADGroupMemberFault");
    assert!(matches!(fault.action_error(), Some(ActionError::Other(_))), "{fault:?}");
}
