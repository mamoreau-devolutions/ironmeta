//! Live tests against a Windows DNS server over TCP. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and stop early when the server does not
//! have the interface. The user needs the rights of a DNS administrator.
//!
//! The first only reads. The second also needs `IRONMSRPC_TEST_DNS_CHANGES=1`: it makes a zone of its own in a file,
//! `ironmsrpc-<random>.test`, changes records in that zone only, and deletes it. The server keeps the file,
//! `ironmsrpc-<random>.test.dns` in its `dns` folder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use ironmsrpc_dnsp::*;
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, Result, RpcClient, TcpTransport, epm, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

async fn connect() -> Option<DnsClient<TcpTransport>> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let credentials = Credentials::new(env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?);
    let port = match epm::map_tcp(&server, DNSSERVER).await {
        Ok(port) => port,
        Err(Error::EndpointNotFound) => return None,
        Err(error) => panic!("ept_map: {error}"),
    };
    let binder = sspi_binder(
        BindConfig::new(vec![DNSSERVER]),
        &credentials,
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = RpcClient::connect_tcp(&server, port, binder)
        .await
        .expect("bind DnsServer");
    Some(DnsClient::new(rpc).with_server_name(server))
}

#[tokio::test(flavor = "multi_thread")]
async fn read_zones_and_records() {
    let Some(dns) = connect().await else {
        return;
    };
    let info = dns.server_info().await.expect("ServerInfo");
    assert_eq!(info.structure_version, 2);
    let level = dns.query_dword(None, "LogLevel").await.expect("LogLevel");
    assert_eq!(level, info.log_level);

    let zones = dns
        .list_zones(ZoneFilter::new(zone_filter::CONFIGURED))
        .await
        .expect("EnumZones2");
    for zone in &zones {
        assert!(!zone.name().is_empty());
        let info = dns.zone_info(zone.name()).await.expect("ZoneInfo");
        assert_eq!(info.zone_type, u32::from(zone.zone_type));
        if info.zone_type != zone_type::PRIMARY {
            continue;
        }
        // Some pages of a zone that may be large.
        let mut pages = dns.record_pages(zone.name(), RecordQuery::new("@", RecordScope::Subtree));
        let mut has_soa = false;
        for _ in 0..20 {
            let Some(nodes) = pages.next().await.expect("R_DnssrvEnumRecords2") else {
                break;
            };
            for record in nodes.iter().flat_map(|node| &node.records) {
                has_soa |= record.record_type == record_type::SOA;
                // The data of the usual types has the layout that this crate expects.
                if matches!(
                    record.record_type,
                    record_type::A
                        | record_type::AAAA
                        | record_type::NS
                        | record_type::CNAME
                        | record_type::PTR
                        | record_type::SOA
                        | record_type::SRV
                        | record_type::MX
                        | record_type::TXT
                ) {
                    assert!(
                        !matches!(record.data, RecordData::Raw(_)),
                        "type {} without its layout",
                        record.record_type
                    );
                }
            }
        }
        assert!(has_soa, "no SOA record in a primary zone");
    }

    // Servers before Windows Server 2012 do not know the operation.
    match dns.trust_points(None).await {
        Ok(points) => {
            for point in points {
                let name = point.trust_point_name.expect("the name of a trust point");
                dns.trust_anchors(name).await.expect("EnumerateTrustAnchors");
            }
        }
        Err(Error::Status { .. }) => {}
        Err(error) => panic!("EnumerateTrustPoints: {error}"),
    }
}

/// Changes and reads records of the zone. It returns errors, so that the zone is deleted whatever happens.
async fn change_records(dns: &DnsClient<TcpTransport>, zone: &str) -> Result<()> {
    let info = dns.zone_info(zone).await?;
    assert_eq!((info.zone_type, info.use_database), (zone_type::PRIMARY, 0));

    let odd = "h\u{f4}te";
    let records = [
        ("host1", DnsRecord::a(3600, Ipv4Addr::new(192, 0, 2, 1))),
        ("alias", DnsRecord::cname(60, format!("host1.{zone}."))),
        ("@", DnsRecord::mx(60, 10, format!("host1.{zone}."))),
        ("text", DnsRecord::txt(60, ["one", "two words"])),
        ("a.sub", DnsRecord::a(60, Ipv4Addr::new(192, 0, 2, 2))),
        (odd, DnsRecord::a(60, Ipv4Addr::new(192, 0, 2, 3))),
    ];
    for (node, record) in &records {
        dns.add_record(zone, *node, record).await?;
    }
    let all = dns.records(zone, RecordQuery::new("@", RecordScope::Subtree)).await?;
    for (node, record) in &records {
        let name = DnsText::from(*node);
        let found = all.iter().find(|n| n.name.is_same_name(&name)).expect("the new node");
        assert!(found.records.iter().any(|r| r.data == record.data), "{node}: {found:?}");
    }

    let read = |node: &'static str| dns.records(zone, RecordQuery::new(node, RecordScope::Node));
    let host = read("host1").await?.remove(0).records.remove(0);
    assert_eq!((host.ttl, host.is_static()), (3600, true));
    let mut changed = host.clone();
    changed.data = RecordData::A(Ipv4Addr::new(192, 0, 2, 4));
    dns.replace_record(zone, "host1", &host, &changed).await?;
    let now = read("host1").await?.remove(0).records;
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].data, changed.data);
    dns.delete_record(zone, "host1", &now[0]).await?;
    let left = dns.records(zone, RecordQuery::new("@", RecordScope::Subtree)).await?;
    let name = DnsText::from("host1");
    assert!(!left.iter().any(|n| n.name.is_same_name(&name) && !n.records.is_empty()));
    // The record is gone, and the server does not say so.
    dns.delete_record(zone, "host1", &now[0]).await?;

    dns.delete_record_set(zone, "text", record_type::TXT).await?;
    dns.delete_node(zone, "sub", true).await?;
    let left = dns.records(zone, RecordQuery::new("@", RecordScope::Subtree)).await?;
    assert!(
        !left
            .iter()
            .any(|node| node.name.to_string().ends_with("sub") && !node.records.is_empty())
    );
    dns.pause_zone(zone).await?;
    assert_ne!(dns.zone_info(zone).await?.is_paused, 0);
    dns.resume_zone(zone).await
}

#[tokio::test(flavor = "multi_thread")]
async fn change_a_zone_of_its_own() {
    if env("IRONMSRPC_TEST_DNS_CHANGES").as_deref() != Some("1") {
        return;
    }
    let Some(dns) = connect().await else {
        return;
    };
    // The hasher of the standard library starts from random keys.
    let random = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), std::process::id());
    let zone = format!("ironmsrpc-{random:016x}.test");
    dns.create_zone(&NewZone::primary(zone.as_str(), ZoneStorage::File(None)))
        .await
        .expect("ZoneCreate");
    let dns = std::sync::Arc::new(dns);
    // In a task, so that a failed assertion does not leave the zone behind.
    let task = tokio::spawn({
        let (dns, zone) = (std::sync::Arc::clone(&dns), zone.clone());
        async move { change_records(&dns, &zone).await }
    });
    let result = task.await;
    dns.delete_zone(zone.as_str()).await.expect("DeleteZone");
    result.expect("the checks").expect("the calls");
    assert!(dns.zone_info(zone.as_str()).await.is_err());
}
