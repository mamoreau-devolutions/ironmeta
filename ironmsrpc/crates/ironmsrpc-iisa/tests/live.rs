//! Reads the IIS of a Windows server. Does nothing unless `IRONMSRPC_TEST_IIS_SERVER`, `IRONMSRPC_TEST_USER`
//! (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. With `IRONMSRPC_TEST_IIS_CHANGES=1` it also changes a section in
//! the memory of the server, to see that the calls are taken, and never commits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    unused_crate_dependencies
)]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_iisa::{APPHOST, APPLICATION_POOLS, ApplicationPool, IdentityPlace, IisAdmin, PoolIdentity, RunState};
use ironmsrpc_tokio::Error;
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

/// Everything about the pools, the sites and the accounts, to compare.
async fn reading(iis: &IisAdmin) -> Result<String, Error> {
    Ok(format!(
        "{:#?}\n{:#?}\n{:#?}\n{:#?}",
        iis.application_pools().await?,
        iis.sites().await?,
        iis.virtual_directories().await?,
        iis.identities().await?
    ))
}

async fn pool(dcom: &DcomClient, name: &str) -> Result<Option<ApplicationPool>, Error> {
    let pools = IisAdmin::connect_read_only(dcom).await?.application_pools().await?;
    Ok(pools.into_iter().find(|pool| pool.name.eq_ignore_ascii_case(name)))
}

/// Waits until the service has taken what was committed or asked.
async fn wait_for(dcom: &DcomClient, name: &str, state: RunState) -> Result<ApplicationPool, Error> {
    let mut last = None;
    for _ in 0..40 {
        last = pool(dcom, name).await?;
        if let Some(pool) = last.take_if(|pool| pool.state == state) {
            return Ok(pool);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("the pool did not become {state:?}: {last:?}");
}

/// Removes the pool of the test, if there is one.
async fn remove_pool(dcom: &DcomClient, name: &str) -> Result<(), Error> {
    let Some(found) = pool(dcom, name).await? else {
        return Ok(());
    };
    let iis = IisAdmin::connect(dcom).await?;
    if found.state == RunState::Started {
        iis.stop_pool(name).await?;
    }
    let pools = iis.section(APPLICATION_POOLS, APPHOST).await?;
    let pools = pools.collection().await?.expect("a collection");
    for index in 0..pools.len().await? {
        let item = pools.item(index).await?;
        if item
            .property("name")
            .await?
            .string_value()
            .await?
            .eq_ignore_ascii_case(name)
        {
            pools.delete(index).await?;
            return iis.commit().await;
        }
    }
    Ok(())
}

async fn use_pool(dcom: &DcomClient, name: &str) -> Result<(), Error> {
    let iis = IisAdmin::connect(dcom).await?;
    let pools = iis.section(APPLICATION_POOLS, APPHOST).await?;
    let pools = pools.collection().await?.expect("a collection");
    let new = pools.create("add").await?;
    new.property("name").await?.set_value(&name.into()).await?;
    // It stays stopped until the test starts it.
    new.property("autoStart").await?.set_value(&false.into()).await?;
    pools.add(&new, None).await?;
    assert_eq!(pool(dcom, name).await?, None, "not before the commit");
    iis.commit().await?;
    let created = wait_for(dcom, name, RunState::Stopped).await?;
    assert_eq!(
        (created.auto_start, created.identity),
        (false, PoolIdentity::ApplicationPoolIdentity)
    );

    // An account that does not exist, for a pool that does not run.
    let place = IdentityPlace::ApplicationPool(name.to_owned());
    let user = "ironwmi-test-nobody";
    for _ in 0..2 {
        let random = || RandomState::new().build_hasher().finish();
        let password = format!("{:016x}-{:016x}", random(), random());
        let iis = IisAdmin::connect(dcom).await?;
        if pool(dcom, name).await?.expect("the pool").identity == PoolIdentity::ApplicationPoolIdentity {
            iis.set_identity(&place, user, &password).await?;
        } else {
            iis.set_password(&place, &password).await?;
        }
        iis.commit().await?;
        let changed = wait_for(dcom, name, RunState::Stopped).await?;
        assert_eq!(changed.identity, PoolIdentity::SpecificUser(user.to_owned()));
        let iis = IisAdmin::connect(dcom).await?;
        assert!(
            iis.identities()
                .await?
                .iter()
                .any(|u| u.place == place && u.user_name == user)
        );
        let pools = iis.section(APPLICATION_POOLS, APPHOST).await?.collection().await?;
        for item in pools.expect("a collection").items().await? {
            if item.property("name").await?.string_value().await? == name {
                let written = item.element("processModel").await?.property("password").await?;
                assert!(
                    written.string_value().await? == password,
                    "another password was written"
                );
            }
        }
    }

    let iis = IisAdmin::connect(dcom).await?;
    iis.set_system_identity(name, &PoolIdentity::ApplicationPoolIdentity)
        .await?;
    iis.commit().await?;
    let changed = wait_for(dcom, name, RunState::Stopped).await?;
    assert_eq!(changed.identity, PoolIdentity::ApplicationPoolIdentity);

    let iis = IisAdmin::connect_read_only(dcom).await?;
    iis.start_pool(name).await?;
    wait_for(dcom, name, RunState::Started).await?;
    iis.recycle_pool(name).await?;
    wait_for(dcom, name, RunState::Started).await?;
    iis.stop_pool(name).await?;
    wait_for(dcom, name, RunState::Stopped).await?;
    iis.recycle_pool(name).await.expect_err("it is stopped");
    Ok(())
}

/// With `IRONMSRPC_TEST_IIS_POOL`, a name that starts with `ironwmi-test-` and that no pool has: creates an application pool
/// of that name, commits, changes, starts, recycles and stops it, and removes it, also when something fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_that_the_test_creates_and_removes() {
    let (Some(server), Some(user), Some(password), Some(name)) = (
        env("IRONMSRPC_TEST_IIS_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
        env("IRONMSRPC_TEST_IIS_POOL"),
    ) else {
        return;
    };
    assert!(name.starts_with("ironwmi-test-"), "a name for tests");
    let dcom = Arc::new(DcomClient::new(server, Credentials::new(user, password)));
    let iis = IisAdmin::connect_read_only(&dcom).await.unwrap();
    assert_eq!(pool(&dcom, &name).await.unwrap(), None, "the pool exists already");
    let before = reading(&iis).await.unwrap();

    // Its own task, for the pool to be removed after a panic too.
    let (client, pool_name) = (Arc::clone(&dcom), name.clone());
    let outcome = tokio::spawn(async move { use_pool(&client, &pool_name).await }).await;
    let mut removed = remove_pool(&dcom, &name).await;
    for _ in 0..3 {
        if removed.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        removed = remove_pool(&dcom, &name).await;
    }
    removed.expect("THE POOL OF THE TEST IS LEFT");
    assert_eq!(pool(&dcom, &name).await.unwrap(), None, "THE POOL OF THE TEST IS LEFT");
    let iis = IisAdmin::connect_read_only(&dcom).await.unwrap();
    assert!(
        reading(&iis).await.unwrap() == before,
        "the pools and sites are not as before"
    );
    outcome.expect("the steps").expect("the calls");
}
