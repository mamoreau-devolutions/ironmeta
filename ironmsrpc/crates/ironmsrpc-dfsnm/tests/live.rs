//! Live, read-only tests against a Windows server that has the DFS namespace service, over the `netdfs` named pipe. They
//! do nothing unless `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.
//! The server may have no namespace. The `lab` module has the variables of a gateway.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use ironmsrpc_dfsnm::{Detail, DfsClient, NETDFS, NamespaceKind, PIPE, error};
use ironmsrpc_tokio::Error;
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::pdu::AuthLevel;
use lab::Lab;

/// `None` when there is nothing to enumerate, or no such name.
fn some<T>(result: Result<T, Error>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(Error::Status {
            status: error::NOT_FOUND | error::NO_MORE_ITEMS,
            ..
        }) => None,
        Err(error) => panic!("{error}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn read_namespaces() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    // The service of Windows knows no authentication of RPC, and takes that of SMB.
    let config = BindConfig::new(vec![NETDFS]).with_auth_level(AuthLevel::NONE);
    let dfs = DfsClient::new(pipes.connect(PIPE, config).await.expect("bind netdfs"));

    let version = dfs.version().await.expect("NetrDfsManagerGetVersion");
    assert!(version >= 4, "{version}");
    let versions = dfs.server_versions().await.expect("versions of the server");
    assert!(versions.domain_major >= 1);
    dfs.supported_versions().await.expect("versions of both");
    dfs.domain_versions().await.expect("versions of the domain");

    let roots = some(dfs.roots(&lab.server).collect().await).unwrap_or_default();
    show_count("roots", roots.len());
    let domain = lab
        .server
        .split_once('.')
        .map_or(lab.server.as_str(), |(_, domain)| domain);
    let names = some(dfs.domain_namespaces(domain).collect().await).unwrap_or_default();
    show_count("namespaces of the domain", names.len());
    for root in roots {
        for detail in [
            Detail::Path,
            Detail::Summary,
            Detail::Targets,
            Detail::Identity,
            Detail::Settings,
            Detail::Full,
        ] {
            let entries = dfs.entries(&root.path, detail).collect().await.expect("NetrDfsEnumEx");
            show_count("entries", entries.len());
            let first = entries.first().expect("the root itself");
            dfs.entry(&first.path, detail).await.expect("NetrDfsGetInfo");
        }
        dfs.generation(&root.path).await.expect("level 7");
        let version = dfs.namespace_version(&root.path).await.expect("level 50");
        if version.major >= 2 || root.kind == Some(NamespaceKind::Standalone) {
            for detail in [Detail::SettingsWithSecurity, Detail::FullWithSecurity] {
                let entries = dfs.entries(&root.path, detail).collect().await.expect("NetrDfsEnumEx");
                show_count("entries with security", entries.len());
                let last = entries.last().expect("the root itself");
                dfs.entry(&last.path, detail).await.expect("NetrDfsGetInfo");
            }
        }
        dfs.comment(&root.path).await.expect("level 100");
    }
    let missing = format!(r"\\{}\ironmsrpc-no-such-namespace", lab.server);
    match dfs.entry(&missing, Detail::Path).await {
        Err(Error::Status { status, .. }) => assert_eq!(status, error::NOT_FOUND),
        other => panic!("{other:?}"),
    }
    dfs.into_rpc().close().await.expect("close");
}

#[expect(clippy::print_stderr, reason = "counts, to see what the test has read")]
fn show_count(what: &str, count: usize) {
    eprintln!("{what}: {count}");
}
