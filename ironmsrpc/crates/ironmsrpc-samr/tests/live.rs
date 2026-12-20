//! Live, read-only tests against a Windows server over the `samr` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_samr::{PIPE, RID_ADMINISTRATOR, SAMR, SamClient, access, account};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn domains_and_users() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = Binder::new(BindConfig::new(vec![SAMR])).unwrap();
    let sam = SamClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind samr"));

    let server = sam
        .connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN)
        .await
        .expect("SamrConnect");
    let domains = sam
        .enumerate_domains(&server)
        .await
        .expect("SamrEnumerateDomainsInSamServer");
    assert!(domains.iter().any(|d| d == "Builtin"), "{domains:?}");
    let account_domain = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
    let sid = sam
        .lookup_domain(&server, account_domain)
        .await
        .expect("SamrLookupDomainInSamServer");
    assert!(sid.to_string().starts_with("S-1-5-21-"), "{sid}");
    let builtin = sam.lookup_domain(&server, "Builtin").await.expect("Builtin");
    assert_eq!(builtin.to_string(), "S-1-5-32");

    let domain = sam
        .open_domain(&server, &sid, access::DOMAIN_LIST_ACCOUNTS | access::DOMAIN_LOOKUP)
        .await
        .expect("SamrOpenDomain");
    let users = sam
        .enumerate_users(&domain, account::ALL)
        .await
        .expect("SamrEnumerateUsersInDomain");
    assert!(
        users.iter().any(|u| u.rid == RID_ADMINISTRATOR),
        "no RID 500 among {} users",
        users.len()
    );
    sam.close(&domain).await.expect("close the domain");
    sam.close(&server).await.expect("close the server");
    sam.into_rpc().close().await.unwrap();
}
