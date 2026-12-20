//! Live tests against a domain member or controller over the `netlogon` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_nrpc::{NETLOGON, NetlogonClient, PIPE, dc_flags, dc_info_flags, trust_flags};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn locate_a_dc() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let domain = user.split('\\').next().unwrap().to_owned();
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = Binder::new(BindConfig::new(vec![NETLOGON])).unwrap();
    let netlogon = NetlogonClient::new(
        RpcClient::connect_pipe(&ipc, PIPE, binder)
            .await
            .expect("bind netlogon"),
    );

    let dc = netlogon
        .get_dc_name(
            None,
            None,
            dc_flags::DIRECTORY_SERVICE_REQUIRED | dc_flags::RETURN_DNS_NAME,
        )
        .await
        .expect("DsrGetDcNameEx2");
    assert!(dc.name.starts_with("\\\\"), "{dc:?}");
    assert!(
        dc.flags & dc_info_flags::DS != 0 && dc.flags & dc_info_flags::KDC != 0,
        "{dc:?}"
    );
    assert!(dc.domain_name.contains('.'), "a DNS domain name: {dc:?}");
    // The same domain by its NetBIOS name, with the NetBIOS names back.
    let flat = netlogon
        .get_dc_name(Some(&domain), None, dc_flags::IS_FLAT_NAME | dc_flags::RETURN_FLAT_NAME)
        .await
        .expect("DsrGetDcNameEx2 by NetBIOS name");
    assert!(flat.domain_name.eq_ignore_ascii_case(&domain), "{flat:?}");
    assert_eq!(flat.domain_guid, dc.domain_guid);

    let site = netlogon.site_name().await.expect("DsrGetSiteName");
    assert_eq!(site, dc.dc_site_name);

    let trusts = netlogon
        .domain_trusts(trust_flags::ALL)
        .await
        .expect("DsrEnumerateDomainTrusts");
    let primary = trusts
        .iter()
        .find(|t| t.flags & trust_flags::PRIMARY != 0)
        .expect("the primary domain");
    assert!(primary.netbios_name.eq_ignore_ascii_case(&domain), "{trusts:?}");
    assert!(primary.dns_name.eq_ignore_ascii_case(&dc.domain_name));
    assert!(primary.sid.as_ref().unwrap().to_string().starts_with("S-1-5-21-"));
    netlogon.into_rpc().close().await.unwrap();
}
