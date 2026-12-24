//! A client that comes through both proxies, with an account that only they know.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../irongpo-tokio/tests/common/mod.rs"]
mod common;

use std::sync::Arc;

use common::*;
use irongpo_proxy::ReadOnlyPolicy;
use irongpo_tokio::core::*;
use irongpo_tokio::ldap::Connector;
use irongpo_tokio::ldap::connector::acceptor::NtlmUser;
use irongpo_tokio::ldap::pdu::{BindRequest, LdapResult, ResultCode};
use irongpo_tokio::ldap::proxy::{ClientSasl, ProxyConfig, terminate};
use irongpo_tokio::smb::connector::{Credentials, SspiPackage};
use irongpo_tokio::{Client, Config, Sysvol, smb};
use ironsmb_proxy::{InboundConfig, ntlm_users, reoriginate};
use ironsmb_server::User;
use tokio::net::{TcpListener, TcpStream};

const PROXY_PASSWORD: &str = "Of the proxy";

/// Starts both proxies in front of the servers that `server` leads to, and gives the settings of their clients.
async fn proxies(server: Config, policy: ReadOnlyPolicy) -> Config {
    let mut client = Config::new(CONTROLLER, "bob", PROXY_PASSWORD).with_package(SspiPackage::Ntlm);

    let mut to_server = ProxyConfig::new(server.ldap.clone());
    to_server.client_sasl = Some(ClientSasl::new("PROXY", "", vec![NtlmUser::new("bob", PROXY_PASSWORD)]));
    let to_server = Arc::new(to_server);
    let rules = policy.ldap();
    client.ldap.connector = Some(Connector::new(move |_, _| {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (to_server, rules) = (Arc::clone(&to_server), rules.clone());
        tokio::spawn(async move {
            let no_simple_binds = |_: &BindRequest| Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, ""));
            terminate(far, &to_server, no_simple_binds, rules).await
        });
        async move { Ok(near) }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    client.smb_address = Some(("127.0.0.1".into(), listener.local_addr().unwrap().port()));
    tokio::spawn(async move {
        let inbound = Arc::new(InboundConfig::new(ntlm_users(
            vec![User::new("bob", PROXY_PASSWORD)],
            "PROXY",
        )));
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (server, inbound, rules) = (server.clone(), Arc::clone(&inbound), policy.smb());
            tokio::spawn(async move {
                let (host, port) = server.smb_address.unwrap();
                let outbound = smb::Client::connect((host.as_str(), port), CONTROLLER, server.smb).await;
                let outbound = outbound.unwrap().authenticate(&server.smb_credentials).await.unwrap();
                reoriginate(stream, outbound, inbound, rules).await.map(drop)
            });
        }
    });
    client
}

#[tokio::test]
async fn one_policy_and_nothing_else() {
    let mut domain = Domain::new();
    // The server would let it.
    domain.is_writable = true;
    let (_server, config) = domain.start().await;
    let config = proxies(config, ReadOnlyPolicy::new("example.com", id(1)).unwrap()).await;
    let client = Client::connect(&config).await.unwrap();

    let policy = client.policy(id(1)).await.unwrap();
    assert_eq!(policy.container.display_name.as_deref(), Some("Default"));
    assert!(policy.permissions().unwrap().is_some());
    assert!(matches!(policy.sysvol, Sysvol::Found(_)));
    let files = client.files(&policy.container).await.unwrap();
    assert!(files.registry(Side::Machine).unwrap().is_some());

    // Other policies, and where they are linked.
    assert!(client.policy(id(2)).await.is_err());
    assert!(client.policies().await.map_or(true, |found| found.policies.len() <= 1));
    assert!(client.links(&format!("OU=Staff,{BASE}")).await.is_err());
    assert!(client.backup(id(1)).await.is_err());

    // Changes, in each half.
    for plan in [
        client.plan().rename(id(1), "Other").await.unwrap(),
        Plan {
            steps: vec![Step::WriteFile {
                path: format!(r"example.com\Policies\{}\gpt.ini", id(1)),
                data: Vec::new(),
            }],
            warnings: Vec::new(),
        },
    ] {
        assert_eq!(client.apply(&plan).await.unwrap_err().done, 0);
    }
    let again = client.policy(id(1)).await.unwrap();
    assert_eq!(again.container.display_name.as_deref(), Some("Default"));
    assert!(matches!(again.sysvol, Sysvol::Found(_)));

    // The files, by themselves.
    let (host, port) = config.smb_address.clone().unwrap();
    let stream = TcpStream::connect((host.as_str(), port)).await.unwrap();
    let connection = smb::Client::connect_stream(stream, CONTROLLER, config.smb.clone())
        .await
        .unwrap();
    let credentials = Credentials::new("bob", PROXY_PASSWORD).with_package(SspiPackage::Ntlm);
    let session = connection.authenticate(&credentials).await.unwrap();
    let share = session.tree_connect(&format!(r"\\{CONTROLLER}\SYSVOL")).await.unwrap();
    let path = |number| format!(r"example.com\Policies\{}\gpt.ini", id(number));
    assert!(!share.read_file(&path(1)).await.unwrap().is_empty());
    for path in [path(2), format!(r"{}\..\..\{}\gpt.ini", path(1), id(2))] {
        assert!(share.read_file(&path).await.is_err(), "{path}");
    }
    assert!(share.list_directory(r"example.com\Policies").await.is_err());
    let pipes = session.tree_connect(&format!(r"\\{CONTROLLER}\IPC$")).await.unwrap();
    assert!(pipes.read_file("lsarpc").await.is_err());
}

#[test]
fn names() {
    let policy = ReadOnlyPolicy::new("example.com", id(1)).unwrap();
    assert_eq!(policy.dn(), policy_dn(1));
    for domain in ["", "example..com", r"a\b", "a,DC=b", "a/b", "a b", "."] {
        assert!(ReadOnlyPolicy::new(domain, id(1)).is_err(), "{domain}");
    }
}
