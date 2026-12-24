//! A live test against a Windows DHCP server over TCP. It does nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and stops early when the server does not
//! have the interface. It only reads.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_dhcpm::*;
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, TcpTransport, epm, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

async fn connect() -> Option<DhcpClient<TcpTransport>> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let credentials = Credentials::new(env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?);
    let port = match epm::map_tcp(&server, DHCPSRV).await {
        Ok(port) => port,
        Err(Error::EndpointNotFound) => return None,
        Err(error) => panic!("ept_map: {error}"),
    };
    let config = BindConfig::new(vec![DHCPSRV, DHCPSRV2]);
    let binder = sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
    let rpc = RpcClient::connect_tcp(&server, port, binder)
        .await
        .expect("bind dhcpsrv");
    Some(DhcpClient::new(rpc).with_server_name(server))
}

#[tokio::test(flavor = "multi_thread")]
async fn read_a_server() {
    let Some(dhcp) = connect().await else {
        return;
    };
    let version = dhcp.version().await.expect("R_DhcpGetVersion");
    assert!(version.major >= 5);
    dhcp.settings().await.expect("R_DhcpServerGetConfigV4");
    dhcp.statistics().await.expect("R_DhcpGetMibInfoV5");
    dhcp.bindings().await.expect("R_DhcpGetServerBindingInfo");
    dhcp.superscopes().await.expect("R_DhcpGetSuperScopeInfoV4");
    let definitions = dhcp.option_definitions(None).collect().await.expect("definitions");
    assert!(definitions.iter().any(|option| option.id == option_id::ROUTERS));
    dhcp.options(OptionLevel::Server).collect().await.expect("options");
    for scope in dhcp.scopes().await.expect("scopes") {
        dhcp.ranges(scope.address).await.expect("ranges");
        dhcp.exclusions(scope.address).await.expect("exclusions");
        dhcp.reservations(scope.address).collect().await.expect("reservations");
        dhcp.options(OptionLevel::Scope(scope.address))
            .collect()
            .await
            .expect("options of a scope");
        for lease in dhcp.leases(Some(scope.address)).collect().await.expect("leases") {
            assert_eq!(lease.scope(), scope.address);
        }
        dhcp.policies(Some(scope.address)).collect().await.expect("policies");
    }
    dhcp.policies(None).collect().await.expect("policies of the server");
    dhcp.filters(FilterList::Allow).collect().await.expect("filters");
    dhcp.failover_relationships().collect().await.expect("failover");
    dhcp.settings6(OptionLevel6::Server).await.expect("DHCPv6 settings");
    dhcp.statistics6().await.expect("DHCPv6 statistics");
    for scope in dhcp.scopes6().await.expect("IPv6 scopes") {
        dhcp.leases6(scope.prefix).collect().await.expect("IPv6 leases");
        dhcp.reservations6(scope.prefix)
            .collect()
            .await
            .expect("IPv6 reservations");
    }
}
