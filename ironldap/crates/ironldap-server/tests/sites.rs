//! The sites of a forest, their subnets and links: read, created, changed and removed, over streams in memory.

#![allow(clippy::unwrap_used, clippy::panic)]

use ironldap_pdu::ad::{Schedule, SiteLink, SiteLinkOptions, SiteOptions, SiteSubnet, SiteTopology, SiteTransport};
use ironldap_pdu::{Filter, ResultCode, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, Error};

const CONFIGURATION: &str = "CN=Configuration,DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

/// The configuration that Windows makes for the first controller of a forest.
fn directory() -> Directory {
    let sites = format!("CN=Sites,{CONFIGURATION}");
    let transports = format!("CN=Inter-Site Transports,{sites}");
    let first = format!("CN=Default-First-Site-Name,{sites}");
    let mut directory = Directory::new()
        .with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])])
        .with_naming_context(CONFIGURATION, [("objectClass", vec!["configuration"])])
        .with_entry(ADMIN, [("userPassword", vec![PASSWORD])]);
    for (dn, class) in [
        (sites.clone(), "sitesContainer"),
        (format!("CN=Subnets,{sites}"), "subnetContainer"),
        (transports.clone(), "interSiteTransportContainer"),
        (format!("CN=IP,{transports}"), "interSiteTransport"),
        (format!("CN=SMTP,{transports}"), "interSiteTransport"),
        (format!("CN=Servers,{first}"), "serversContainer"),
    ] {
        directory = directory.with_entry(dn, [("objectClass", vec![class])]);
    }
    directory
        .with_entry(
            first.as_str(),
            [("objectClass", vec!["site"]), ("cn", vec!["Default-First-Site-Name"])],
        )
        .with_entry(
            format!("CN=NTDS Site Settings,{first}"),
            [
                ("objectClass", vec![b"nTDSSiteSettings".to_vec()]),
                ("options", vec![b"32".to_vec()]),
                ("schedule", vec![Schedule::always().to_bytes()]),
            ],
        )
        .with_entry(
            format!("CN=DC1,CN=Servers,{first}"),
            [
                ("objectClass", vec!["server"]),
                ("cn", vec!["DC1"]),
                ("dNSHostName", vec!["dc1.example.com"]),
                (
                    "serverReference",
                    vec!["CN=DC1,OU=Domain Controllers,DC=example,DC=com"],
                ),
            ],
        )
        .with_entry(
            format!("CN=DEFAULTIPSITELINK,CN=IP,{transports}"),
            [
                ("objectClass", vec!["siteLink"]),
                ("cn", vec!["DEFAULTIPSITELINK"]),
                ("siteList", vec![first.as_str()]),
                ("cost", vec!["100"]),
                ("replInterval", vec!["180"]),
            ],
        )
}

async fn connect() -> Client {
    let (stream, end) = tokio::io::duplex(64 * 1024);
    let config = ServerConfig {
        max_value_range: 2,
        ..ServerConfig::default()
    };
    let server = Server::new(directory(), config);
    tokio::spawn(async move { server.serve(end).await });
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    Client::connect_over(stream, &config)
        .await
        .expect("the server accepts the password")
}

fn code<T: core::fmt::Debug>(result: Result<T, Error>) -> ResultCode {
    match result.unwrap_err() {
        Error::Operation { result, .. } => result.result_code,
        other => panic!("{other}"),
    }
}

async fn count(client: &Client, below: &str) -> usize {
    let request = SearchRequest::new(below, SearchScope::WholeSubtree, Filter::present("objectClass"));
    client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap()
        .0
        .len()
}

#[tokio::test]
async fn a_forest_grows() {
    let client = connect().await;
    let first = client.site_topology().await.unwrap();
    assert_eq!(first.configuration_naming_context, CONFIGURATION);
    let site = &first.sites[0];
    let settings = site.settings.as_ref().unwrap();
    assert_eq!(settings.options, SiteOptions::GROUP_CACHING_ENABLED);
    assert_eq!(settings.schedule, Some(Schedule::always()));
    assert_eq!(site.servers[0].name, "DC1");
    assert_eq!(site.servers[0].dns_host_name.as_deref(), Some("dc1.example.com"));
    assert!(first.subnets.is_empty() && first.site_of("10.0.0.1".parse().unwrap()).is_none());
    let link = &first.links[0];
    assert_eq!(
        (link.cost, link.interval, link.transport),
        (100, 180, SiteTransport::Ip)
    );
    assert_eq!(link.sites, [site.dn.as_str()]);

    // More sites than the server gives at once.
    let mut link = link.clone();
    for name in ["Paris", "Lyon", "Québec"] {
        let mut site = ironldap_pdu::ad::Site::new(CONFIGURATION, name).unwrap();
        site.location = Some(format!("{name}/1"));
        client.create_site(&site, Some(&link)).await.unwrap();
        link.sites.push(site.dn);
    }
    let topology = client.site_topology().await.unwrap();
    assert_eq!(topology.sites.len(), 4);
    assert_eq!(topology.links, [link]);
    let paris = topology.site("paris").unwrap();
    assert_eq!(paris.location.as_deref(), Some("Paris/1"));
    assert!(paris.settings.is_some() && paris.servers.is_empty());

    let add = async |subnet: &str, site: Option<&str>| {
        let site = site.map(|name| topology.site(name).unwrap());
        let mut subnet = SiteSubnet::new(CONFIGURATION, subnet.parse().unwrap(), site);
        subnet.description = Some(String::from("made by a test"));
        client.add(subnet.add_request(), Vec::new()).await.unwrap();
    };
    add("10.0.0.0/8", Some("Paris")).await;
    add("10.1.0.0/16", Some("Lyon")).await;
    add("10.2.0.0/16", None).await;
    add("2001:db8::/32", Some("Québec")).await;
    let site_link = SiteLink {
        cost: 50,
        options: SiteLinkOptions::USE_NOTIFY,
        schedule: Some(Schedule::never()),
        ..SiteLink::new(
            CONFIGURATION,
            SiteTransport::Smtp,
            "Paris, Lyon",
            [paris, topology.site("Lyon").unwrap()],
        )
    };
    client.add(site_link.add_request(), Vec::new()).await.unwrap();

    let topology = client.site_topology().await.unwrap();
    for (address, site) in [
        ("10.9.0.1", Some("Paris")),
        ("10.1.2.3", Some("Lyon")),
        ("10.2.0.1", None),
        ("11.0.0.1", None),
        ("2001:db8:1::1", Some("Québec")),
    ] {
        let found = topology.site_of(address.parse().unwrap());
        assert_eq!(found.map(|site| site.name.as_str()), site, "{address}");
    }
    assert!(topology.links.contains(&site_link), "{:?}", topology.links);

    changes(&client, &topology).await;
    removals(&client, &topology).await;
}

async fn changes(client: &Client, topology: &SiteTopology) {
    let subnet = topology.subnets.iter().find(|subnet| subnet.site.is_none()).unwrap();
    let mut new = subnet.clone();
    assert_eq!(subnet.changes_to(&new), None);
    new.site = Some(topology.site("Lyon").unwrap().dn.clone());
    new.description = None;
    client
        .modify(subnet.changes_to(&new).unwrap(), Vec::new())
        .await
        .unwrap();

    let link = topology.links.iter().find(|link| link.name == "Paris, Lyon").unwrap();
    let mut new_link = link.clone();
    assert_eq!(link.changes_to(&new_link), None);
    new_link.interval = 15;
    new_link.schedule = None;
    new_link.options = SiteLinkOptions::empty();
    new_link.sites[0] = topology.site("Québec").unwrap().dn.clone();
    client
        .modify(link.changes_to(&new_link).unwrap(), Vec::new())
        .await
        .unwrap();

    let site = topology.site("Lyon").unwrap();
    let mut new_site = site.clone();
    new_site.description = Some(String::from("two rivers"));
    let settings = new_site.settings.as_mut().unwrap();
    settings.options = SiteOptions::GROUP_CACHING_ENABLED;
    settings.schedule = Some(Schedule::always());
    let request = site.settings.as_ref().unwrap().changes_to(settings).unwrap();
    client.modify(request, Vec::new()).await.unwrap();
    client
        .modify(site.changes_to(&new_site).unwrap(), Vec::new())
        .await
        .unwrap();

    let after = client.site_topology().await.unwrap();
    assert!(after.subnets.contains(&new));
    assert!(after.sites.contains(&new_site));
    let mut read = after.links.into_iter().find(|link| link.name == "Paris, Lyon").unwrap();
    read.sites.sort();
    new_link.sites.sort();
    assert_eq!(read, new_link);
}

async fn removals(client: &Client, topology: &SiteTopology) {
    let everything = count(client, CONFIGURATION).await;

    // One that exists; one whose link does not: nothing of it stays.
    let paris = topology.site("Paris").unwrap();
    assert_eq!(
        code(client.create_site(paris, None).await),
        ResultCode::ENTRY_ALREADY_EXISTS
    );
    let site = ironldap_pdu::ad::Site::new(CONFIGURATION, "Nice").unwrap();
    let mut link = topology.links[0].clone();
    link.dn = format!("CN=other,{CONFIGURATION}");
    assert_eq!(
        code(client.create_site(&site, Some(&link)).await),
        ResultCode::NO_SUCH_OBJECT
    );
    assert_eq!(count(client, CONFIGURATION).await, everything);

    // One that has a controller stays whole.
    let first = topology.site("Default-First-Site-Name").unwrap();
    assert_eq!(
        code(client.remove_site(&first.dn).await),
        ResultCode::NOT_ALLOWED_ON_NON_LEAF
    );
    assert_eq!(count(client, CONFIGURATION).await, everything);

    client.remove_site(&paris.dn).await.unwrap();
    client
        .delete(topology.subnets[0].dn.as_str(), Vec::new())
        .await
        .unwrap();
    client.delete(topology.links[0].dn.as_str(), Vec::new()).await.unwrap();
    assert_eq!(count(client, CONFIGURATION).await, everything - 5);
    assert!(client.site_topology().await.unwrap().site("Paris").is_none());
}
