//! A live test against the firewall of a Windows computer over TCP. It does nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and stops early when the server does not
//! have the interface.
//!
//! It reads, and with `IRONMSRPC_TEST_FIREWALL_WRITE` set it also adds one rule, which is disabled and blocks inbound
//! traffic, changes it and deletes it. It never enables a rule and touches no other one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout)]

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use ironmsrpc_fasp::*;
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, TcpTransport, epm, sspi_binder};

/// No service has this port.
const UNUSED_PORT: u16 = 4;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

async fn bind(ndr64: bool) -> Option<RpcClient<TcpTransport>> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let credentials = Credentials::new(env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?);
    let port = match epm::map_tcp(&server, FASP).await {
        Ok(port) => port,
        Err(Error::EndpointNotFound) => {
            println!("skipped: the server does not let the firewall be managed over the network");
            return None;
        }
        Err(error) => panic!("ept_map: {error}"),
    };
    let config = BindConfig::new(vec![FASP])
        .with_ndr64(ndr64)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
    let rpc = RpcClient::connect_tcp(&server, port, binder).await.expect("bind");
    Some(rpc)
}

async fn read_store(firewall: &FirewallClient<TcpTransport>, kind: StoreKind) -> Vec<Rule> {
    let store = match firewall.open(kind, Access::READ).await {
        Err(Error::Status {
            status: error::FILE_NOT_FOUND,
            ..
        }) if kind == StoreKind::GROUP_POLICY_RESULT => {
            println!("{kind}: no group policy");
            return Vec::new();
        }
        result => result.expect("open"),
    };
    for profile in Profiles::EACH {
        let settings = firewall.profile_settings(&store, profile).await.expect("settings");
        println!("{kind} {profile}: {settings:?}");
    }
    let rules = firewall.rules(&store, &RuleFilter::default()).await.expect("rules");
    let odd = rules
        .iter()
        .filter(|rule| !rule.unseen().is_empty() || !rule.unknown().is_empty())
        .count();
    println!("{kind}: {} rules, {odd} not understood", rules.len());
    let reasons: BTreeSet<_> = rules
        .iter()
        .flat_map(|rule| rule.unseen().into_iter().chain(rule.unknown()))
        .collect();
    println!("{reasons:?}");
    firewall.close(store).await.expect("close");
    rules
}

async fn read(ndr64: bool) {
    let Some(rpc) = bind(ndr64).await else {
        return;
    };
    let firewall = FirewallClient::new(rpc).await.expect("version");
    println!(
        "version {:#x} of {:#x}, format {}",
        firewall.version(),
        firewall.server_version(),
        firewall.format()
    );
    let state = firewall.state().await.expect("state");
    println!("{state:?}");
    assert_eq!(state.len(), 3);
    let local = read_store(&firewall, StoreKind::LOCAL).await;
    assert!(
        local
            .iter()
            .all(|rule| !rule.id.is_empty() && rule.direction.name().is_some())
    );
    read_store(&firewall, StoreKind::GROUP_POLICY_RESULT).await;
    read_store(&firewall, StoreKind::DYNAMIC).await;

    let dynamic = firewall.open(StoreKind::DYNAMIC, Access::READ).await.expect("open");
    let filter = RuleFilter {
        direction: Some(Direction::INBOUND),
        enabled: Some(true),
        flags: ListFlags::INCLUDE_METADATA | ListFlags::RESOLVE_NAME,
        ..RuleFilter::default()
    };
    let rules = firewall.rules(&dynamic, &filter).await.expect("rules with metadata");
    assert!(rules.iter().any(|rule| rule.metadata.is_some()));
    println!(
        "{} networks",
        firewall.networks(&dynamic).await.expect("networks").len()
    );
    println!(
        "{} adapters",
        firewall.adapters(&dynamic).await.expect("adapters").len()
    );
    println!(
        "{} products",
        firewall.products(&dynamic).await.expect("products").len()
    );
    firewall.close(dynamic).await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn read_in_ndr20() {
    read(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_in_ndr64() {
    read(true).await;
}

/// The same rules in the structure of each version.
#[tokio::test(flavor = "multi_thread")]
async fn read_in_each_version() {
    let mut counts = Vec::new();
    for format in RuleFormat::ALL {
        let Some(rpc) = bind(true).await else {
            return;
        };
        let firewall = FirewallClient::with_lower_version(rpc, format.version())
            .await
            .expect("version");
        let store = firewall.open(StoreKind::LOCAL, Access::READ).await.expect("open");
        let rules = firewall.rules(&store, &RuleFilter::default()).await.expect("rules");
        let unseen = rules.iter().filter(|rule| !rule.unseen().is_empty()).count();
        println!("{}: {} rules, {unseen} not whole", firewall.format(), rules.len());
        counts.push(rules.len());
        firewall.close(store).await.expect("close");
    }
    assert!(counts.iter().all(|count| *count > 0));
}

async fn change(firewall: &FirewallClient<TcpTransport>, store: &PolicyStore, rule: &Rule) -> Result<(), RuleError> {
    firewall.add_rule(store, rule).await?;
    let mut stored = firewall.rule(store, &rule.id).await?.expect("the added rule");
    assert!(!stored.is_enabled());
    assert_eq!(stored.unseen(), Vec::<String>::new());
    assert_eq!((stored.direction, stored.action), (rule.direction, rule.action));
    assert_eq!(stored.protocol, rule.protocol);
    assert_eq!(stored.remote_addresses, rule.remote_addresses);
    assert_eq!(stored.profiles, rule.profiles);
    assert_eq!(stored.local_users, rule.local_users);
    assert_eq!(stored.application, rule.application);
    let twice = firewall.add_rule(store, rule).await;
    assert!(
        matches!(
            twice,
            Err(RuleError::Refused {
                status: error::ALREADY_EXISTS,
                ..
            })
        ),
        "{twice:?}"
    );

    stored.description = Some("changed".into());
    stored.protocol = Protocol::udp(UNUSED_PORT);
    firewall.set_rule(store, &stored).await?;
    let changed = firewall.rule(store, &rule.id).await?.expect("the changed rule");
    assert_eq!(changed.description.as_deref(), Some("changed"));
    assert_eq!(changed.protocol, stored.protocol);
    assert_eq!(changed.remote_addresses, rule.remote_addresses);
    assert!(!changed.is_enabled());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn add_change_and_delete_a_disabled_rule() {
    if env("IRONMSRPC_TEST_FIREWALL_WRITE").is_none() {
        return;
    }
    let Some(rpc) = bind(true).await else {
        return;
    };
    let firewall = FirewallClient::new(rpc).await.expect("version");
    let store = firewall.open(StoreKind::LOCAL, Access::READ_WRITE).await.expect("open");
    let before = firewall.rules(&store, &RuleFilter::default()).await.expect("rules");

    let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let id = format!("ironmeta-test-{unique}");
    let mut rule = Rule::new(&id, &id, Direction::INBOUND, Action::BLOCK);
    rule.profiles = Profiles::DOMAIN | Profiles::PUBLIC;
    rule.protocol = Protocol::tcp(UNUSED_PORT);
    // A documentation address.
    rule.remote_addresses.v4_subnets = vec![Ipv4Subnet {
        address: Ipv4Addr::new(192, 0, 2, 0),
        mask: Ipv4Addr::new(255, 255, 255, 0),
    }];
    rule.application = Some(r"C:\ironmeta-test\none.exe".into());
    assert!(!rule.is_enabled());

    // In a task, so that the rule is deleted when an assertion fails too.
    let firewall = std::sync::Arc::new(firewall);
    let task = {
        let firewall = std::sync::Arc::clone(&firewall);
        tokio::spawn(async move { change(&firewall, &store, &rule).await })
    };
    let result = task.await;
    let deleted = firewall.delete_rule(&store, &id).await;
    result.expect("assertions").expect("change");
    assert!(deleted.expect("delete"));
    assert!(!firewall.delete_rule(&store, &id).await.expect("delete again"));
    let after = firewall.rules(&store, &RuleFilter::default()).await.expect("rules");
    assert_eq!(after.len(), before.len());
    assert!(before.iter().all(|rule| after.contains(rule)));
    firewall.close(store).await.expect("close");
}
