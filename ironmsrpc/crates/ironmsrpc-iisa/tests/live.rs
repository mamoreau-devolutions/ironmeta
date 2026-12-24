//! Reads the IIS of a Windows server. Does nothing unless `IRONMSRPC_TEST_IIS_SERVER`, `IRONMSRPC_TEST_USER`
//! (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. With `IRONMSRPC_TEST_IIS_CHANGES=1` it also changes a section in
//! the memory of the server, to see that the calls are taken, and never commits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    unused_crate_dependencies
)]

use ironmsrpc_iisa::{APPHOST, IisAdmin, RunState};
use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::dcom::DcomClient;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn read_a_server() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_IIS_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let dcom = DcomClient::new(server, Credentials::new(user, password));
    let iis = IisAdmin::connect_read_only(&dcom).await.expect("the read-only manager");
    let pools = iis.application_pools().await.expect("the application pools");
    assert!(!pools.is_empty());
    let sites = iis.sites().await.expect("the sites");
    assert!(sites.iter().all(|site| site.id > 0));
    assert!(
        pools.iter().any(|pool| pool.state != RunState::Unknown),
        "no state is known"
    );
    let directories = iis.virtual_directories().await.expect("the virtual directories");
    assert!(directories.iter().all(|directory| directory.path.starts_with('/')));
    let uses = iis.identities().await.expect("the accounts");
    println!(
        "{} pools, {} sites, {} directories, {} accounts",
        pools.len(),
        sites.len(),
        directories.len(),
        uses.len()
    );

    if env("IRONMSRPC_TEST_IIS_CHANGES").as_deref() != Some("1") {
        return;
    }
    let iis = IisAdmin::connect(&dcom).await.expect("the writable manager");
    let documents = iis
        .section("system.webServer/defaultDocument", APPHOST)
        .await
        .expect("a section");
    let enabled = documents.property("enabled").await.unwrap();
    let before = enabled.value().await.unwrap().as_bool().expect("a boolean");
    enabled.set_value(&(!before).into()).await.expect("set a value");
    assert_eq!(enabled.value().await.unwrap().as_bool(), Some(!before));
    let files = documents
        .element("files")
        .await
        .unwrap()
        .collection()
        .await
        .unwrap()
        .unwrap();
    let count = files.len().await.unwrap();
    let file = files.create("add").await.expect("CreateNewElement");
    let name = file.property("value").await.unwrap();
    name.set_value(&"ironmsrpc-test.htm".into()).await.unwrap();
    files.add(&file, Some(0)).await.expect("AddElement");
    assert_eq!(files.len().await.unwrap(), count + 1);
    let first = files.item(0).await.unwrap();
    let name = first.property("value").await.unwrap().string_value().await.unwrap();
    assert_eq!(name, "ironmsrpc-test.htm");
    files.delete(0).await.expect("DeleteElement");
    assert_eq!(files.len().await.unwrap(), count);
}
