//! Live, read-only tests against a domain controller over TCP. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and stop early when the server
//! is not a domain controller (`drsuapi` is not registered with its endpoint mapper).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_drsr::{DRSUAPI, DrsClient, ext, name_error, name_format};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, epm, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn crack_names_and_list_domain_controllers() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let port = match epm::map_tcp(&server, DRSUAPI).await {
        Ok(port) => port,
        Err(Error::EndpointNotFound) => return,
        Err(error) => panic!("ept_map: {error}"),
    };
    let binder = sspi_binder(
        BindConfig::new(vec![DRSUAPI]),
        &Credentials::new(user.clone(), password),
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = ironmsrpc_tokio::RpcClient::connect_tcp(&server, port, binder)
        .await
        .expect("bind drsuapi");
    let drs = DrsClient::new(rpc);
    let binding = drs.bind().await.expect("IDL_DRSBind");
    assert_ne!(binding.server_extensions.flags() & ext::BASE, 0);

    // DOMAIN\user to a DN, and the DN back to DOMAIN\user, a UPN-ish canonical name and the GUID.
    let cracked = drs
        .crack_names(
            &binding,
            name_format::NT4_ACCOUNT,
            name_format::FQDN_1779,
            &[&user, r"NOSUCHDOMAIN\nobody"],
        )
        .await
        .expect("IDL_DRSCrackNames");
    assert_eq!(cracked[0].status, name_error::NO_ERROR, "{cracked:?}");
    let dn = cracked[0].name.clone().unwrap();
    let domain = cracked[0].domain.clone().unwrap();
    assert!(dn.starts_with("CN="), "{dn}");
    assert_ne!(cracked[1].status, name_error::NO_ERROR);
    for desired in [name_format::NT4_ACCOUNT, name_format::CANONICAL, name_format::UNIQUE_ID] {
        let back = drs
            .crack_names(&binding, name_format::FQDN_1779, desired, &[&dn])
            .await
            .expect("IDL_DRSCrackNames back");
        assert_eq!(back[0].status, name_error::NO_ERROR, "{desired}: {back:?}");
    }

    let dcs = drs
        .domain_controllers(&binding, &domain)
        .await
        .expect("IDL_DRSDomainControllerInfo");
    assert!(!dcs.is_empty());
    assert!(dcs.iter().any(|dc| dc.is_pdc), "{dcs:?}");
    assert!(
        dcs.iter()
            .all(|dc| dc.dns_host_name.is_some() && dc.site_name.is_some())
    );

    // The state of the replication; a domain with one domain controller has no partners.
    let domain_dn = dn
        .split(',')
        .filter(|part| part.starts_with("DC="))
        .collect::<Vec<_>>()
        .join(",");
    let partners = drs.replication_partners(&binding, None).await.expect("partners");
    drs.notified_partners(&binding, Some(&domain_dn))
        .await
        .expect("notified partners");
    drs.replication_failures(&binding).await.expect("failures");
    drs.replication_queue(&binding).await.expect("queue");
    let cursors = drs.replication_cursors(&binding, &domain_dn).await.expect("cursors");
    let changes = drs.attribute_changes(&binding, &dn).await.expect("attribute changes");
    let object_class = changes
        .iter()
        .find(|c| c.attribute == "objectClass")
        .expect("objectClass");
    assert!(object_class.version >= 1 && object_class.changed.is_some());
    let group = format!("CN=Administrators,CN=Builtin,{domain_dn}");
    let members = drs
        .value_changes(&binding, &group, Some("member"))
        .await
        .expect("value changes");
    assert!(
        members
            .iter()
            .any(|m| m.deleted.is_none() && m.change.attribute == "member")
    );
    assert!(partners.iter().all(|p| p.dsa.is_some() && !p.naming_context.is_empty()));
    assert!(cursors.iter().any(|c| c.usn > 0));

    drs.unbind(&binding).await.expect("IDL_DRSUnbind");
    drs.into_rpc().close().await.unwrap();
}
