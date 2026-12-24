//! Reads the policies of a real domain, and changes nothing: see the README.

#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stderr, clippy::print_stdout)]

use std::env::var;
use std::sync::Arc;

use irongpo_tokio::core::{Access, Outcome, Right, check_access};
use irongpo_tokio::ldap::DnsResolver;
use irongpo_tokio::smb::connector::SspiPackage;
use irongpo_tokio::{Client, Config, UserOptions, read_backup, write_backup};

#[tokio::test]
async fn policies_of_a_real_domain() {
    let (Ok(host), Ok(username), Ok(password)) = (
        var("IRONGPO_TEST_HOST"),
        var("IRONGPO_TEST_USERNAME"),
        var("IRONGPO_TEST_PASSWORD"),
    ) else {
        eprintln!("skipped: IRONGPO_TEST_HOST, IRONGPO_TEST_USERNAME and IRONGPO_TEST_PASSWORD are not set");
        return;
    };
    let mut config = Config::new(host, &username, &password);
    if let Ok(domain) = var("IRONGPO_TEST_DOMAIN") {
        config = config.in_domain(domain);
        if let (Ok(server), Some(locator)) = (var("IRONGPO_TEST_DNS"), &mut config.locator) {
            locator.resolver = Arc::new(DnsResolver {
                servers: Some(vec![server.parse().unwrap()]),
                ..DnsResolver::default()
            });
        }
    }
    if let Ok(package) = var("IRONGPO_TEST_PACKAGE") {
        config = config.with_package(package.parse::<SspiPackage>().unwrap());
    }
    if let Ok(backend) = var("IRONGPO_TEST_SSPI") {
        config = config.with_backend(backend.parse().unwrap());
    }
    if let Ok(url) = var("IRONGPO_TEST_KDC_URL") {
        config = config.with_kdc_url(&url);
    }
    if let Ok(certificate) = var("IRONGPO_TEST_KDC_PROXY_CA") {
        config = config.with_kdc_proxy_ca(std::fs::read(certificate).unwrap());
    }
    let client = Client::connect(&config).await.unwrap();

    let found = client.policies().await.unwrap();
    assert!(
        !found.policies.is_empty() && found.malformed.is_empty(),
        "{:?}",
        found.malformed
    );
    let place = tempfile::tempdir().unwrap();
    let mut files = 0;
    for policy in &found.policies {
        let versions = policy.versions().unwrap();
        assert_eq!(versions.directory, versions.sysvol);
        let permissions = policy.permissions().unwrap().unwrap();
        assert!(permissions.owner.is_some() && permissions.unknown_entries == 0);
        assert!(!permissions.accounts().is_empty());
        let id = policy.container.id().unwrap();
        let backup = client.backup(id).await.unwrap();
        files += backup.files.files().len();
        let folder = place.path().join(id.to_string());
        write_backup(&backup, &folder).await.unwrap();
        assert_eq!(read_backup(&folder).await.unwrap(), backup);
    }

    let user = username.rsplit('\\').next().unwrap().split('@').next().unwrap();
    let account = client.account(user).await.unwrap();
    let first = &found.policies[0].container;
    let access = check_access(
        first.security_descriptor.as_deref().unwrap(),
        &account.sids,
        Right::Read,
    );
    assert_eq!(access, Access::Granted);
    let computer = var("IRONGPO_TEST_COMPUTER").ok();
    let options = UserOptions {
        computer: computer.clone(),
        site: var("IRONGPO_TEST_SITE").ok(),
        loopback: None,
    };
    let count = |found: &irongpo_tokio::ResultingPolicies| {
        let policies = found.lists.iter().flat_map(|list| &list.applied.policies);
        policies.filter(|policy| policy.outcome == Outcome::Applies).count()
    };
    let of_user = count(&client.policies_of_user(user, &options).await.unwrap());
    let of_computer = match &computer {
        Some(computer) => {
            let found = client.policies_of_computer(computer, options.site.as_deref()).await;
            count(&found.unwrap())
        }
        None => 0,
    };
    let problems = client.problems().await.unwrap();
    println!("{} problems: {problems:?}", problems.len());
    println!(
        "{} policies with {files} files; {} containers with links; {of_user} apply to the user, {of_computer} to the computer",
        found.policies.len(),
        client.all_links().await.unwrap().len(),
    );
}
