//! Reads the policies of a real domain, and changes nothing without `IRONGPO_TEST_WRITE`: see the README.

#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stderr, clippy::print_stdout)]

use std::env::var;
use std::sync::Arc;

use irongpo_tokio::core::*;
use irongpo_tokio::ldap::DnsResolver;
use irongpo_tokio::smb::connector::SspiPackage;
use irongpo_tokio::{Client, Config, Error, Policy, Problem, UserOptions, read_backup, write_backup};

/// The domain to test with, and the user.
fn config() -> Option<(Config, String)> {
    let (Ok(host), Ok(username), Ok(password)) = (
        var("IRONGPO_TEST_HOST"),
        var("IRONGPO_TEST_USERNAME"),
        var("IRONGPO_TEST_PASSWORD"),
    ) else {
        eprintln!("skipped: IRONGPO_TEST_HOST, IRONGPO_TEST_USERNAME and IRONGPO_TEST_PASSWORD are not set");
        return None;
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
    Some((config, username))
}

#[tokio::test]
async fn policies_of_a_real_domain() {
    let Some((config, username)) = config() else { return };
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

/// The plan up to a step, as when the connection is lost there.
fn first(plan: &Plan, steps: usize) -> Plan {
    Plan {
        steps: plan.steps[..steps].to_vec(),
        warnings: Vec::new(),
    }
}

/// Has another tool look at the policy: `IRONGPO_TEST_CHECK` is a program that gets its identifier, and fails when it finds
/// something wrong.
fn check(id: Guid, stage: &str) {
    if let Ok(program) = var("IRONGPO_TEST_CHECK") {
        let result = std::process::Command::new(program)
            .arg(id.to_string())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&result.stdout);
        println!("{stage}: {}", text.trim());
        assert!(
            result.status.success(),
            "{stage}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

/// What is wrong with this policy. Others may have problems of their own.
async fn problems_of(client: &Client, wanted: Guid) -> Vec<Problem> {
    let mut problems = client.problems().await.unwrap();
    problems.retain(|problem| match problem {
        Problem::Apart { id, .. }
        | Problem::NoFiles { id }
        | Problem::NotReadable { id, .. }
        | Problem::OtherPermissions { id }
        | Problem::NoPolicy { id } => *id == wanted,
        _ => false,
    });
    problems
}

async fn descriptor(client: &Client, id: Guid) -> Vec<u8> {
    client.policy(id).await.unwrap().container.security_descriptor.unwrap()
}

/// Everything that is done with the policy, but to delete it.
async fn change(client: Client, id: Guid, plan: Plan, name: String, user: String) {
    // The first step is done without an answer.
    client.apply(&first(&plan, 1)).await.unwrap();
    assert_eq!(problems_of(&client, id).await, [Problem::NoFiles { id }]);
    client.resume(&plan, 0).await.unwrap();
    assert_eq!(problems_of(&client, id).await, []);
    check(id, "created");

    // Settings, with an interruption that is repaired and one that goes on.
    let setting = |value| {
        let entry = RegistryEntry::set(r"Software\Policies\Example", "Test", &RegistryValue::DWord(value));
        RegistryPolicy {
            entries: vec![entry.unwrap()],
        }
    };
    for (value, stop) in [(1, 1), (2, 2), (3, 0)] {
        let mut edit = client.plan().edit(id).await.unwrap();
        edit.set_registry(Side::Machine, &setting(value)).unwrap();
        let plan = edit.plan().unwrap();
        if stop == 0 {
            client.apply(&plan).await.unwrap();
        } else {
            client.apply(&first(&plan, stop)).await.unwrap();
            let sides = Side::Machine.into();
            assert_eq!(problems_of(&client, id).await, [Problem::Apart { id, sides }]);
            if stop == 1 {
                client.resume(&plan, 0).await.unwrap();
            } else {
                let repair = client.plan().repair(&Problem::Apart { id, sides }).await.unwrap();
                client.apply(&repair).await.unwrap();
                let stale = client.resume(&plan, stop).await.unwrap_err();
                assert!(matches!(*stale.error, Error::Changed(_)), "{stale}");
            }
        }
        assert_eq!(problems_of(&client, id).await, []);
    }
    check(id, "settings");

    let other = format!("{name} renamed");
    client
        .apply(&client.plan().rename(id, &other).await.unwrap())
        .await
        .unwrap();
    let half = client.plan().set_disabled(id, Side::User, true).await.unwrap();
    client.apply(&half).await.unwrap();
    let policy = client.policy(id).await.unwrap();
    assert_eq!(policy.container.display_name.as_deref(), Some(other.as_str()));
    assert!(policy.container.flags.is_disabled(Side::User) && !policy.container.flags.is_disabled(Side::Machine));

    // Only for "Domain Users", and still readable by computers.
    let sids = client.account(&user).await.unwrap().sids;
    let group = sids.into_iter().find(|sid| {
        let sid = sid.to_string();
        sid.starts_with("S-1-5-21-") && sid.ends_with("-513")
    });
    let users = "S-1-5-11".parse().unwrap();
    for (account, applies) in [(group.unwrap(), true), (users, false)] {
        let permission = Some((PermissionLevel::Read, applies));
        let plan = client.plan().set_permission(id, &account, permission).await.unwrap();
        let Step::SetSecurity { to, .. } = &plan.steps[0] else {
            panic!("{plan}");
        };
        // The step is done without an answer. The directory may write the list in its own way.
        client.apply(&first(&plan, 1)).await.unwrap();
        let now = descriptor(&client, id).await;
        println!(
            "the same bytes: {}, the same permissions: {}",
            now == *to,
            is_same_security(&now, to)
        );
        if !is_same_security(&now, to) {
            println!("written: {:#?}", Permissions::parse(to).unwrap());
            println!("read: {:#?}", Permissions::parse(&now).unwrap());
        }
        // To take only "Apply Group Policy" away says nothing about the files.
        let expected: &[Problem] = if applies {
            &[Problem::OtherPermissions { id }]
        } else {
            &[]
        };
        assert_eq!(problems_of(&client, id).await, expected);
        client.resume(&plan, 0).await.unwrap();
        assert_eq!(problems_of(&client, id).await, []);
        assert_eq!(
            client.plan().set_permission(id, &account, permission).await.unwrap(),
            Plan::default()
        );
    }
    check(id, "permissions");

    // A backup, other changes, and the backup over them.
    let place = tempfile::tempdir().unwrap();
    let folder = place.path().join("backup");
    write_backup(&client.backup(id).await.unwrap(), &folder).await.unwrap();
    let backup = read_backup(&folder).await.unwrap();
    let options = RestoreOptions::default();
    assert_eq!(
        client.plan().restore_over(id, &backup, &options).await.unwrap(),
        Plan::default()
    );
    let mut edit = client.plan().edit(id).await.unwrap();
    edit.set_registry(Side::Machine, &RegistryPolicy::default()).unwrap();
    edit.set_registry(Side::User, &setting(4)).unwrap();
    client.apply(&edit.plan().unwrap()).await.unwrap();
    let to_all = client
        .plan()
        .set_permission(id, &users_of_the_domain(&backup), None)
        .await
        .unwrap();
    client.apply(&to_all).await.unwrap();
    let plan = client.plan().restore_over(id, &backup, &options).await.unwrap();
    // Stopped after the permissions of the object.
    client.apply(&first(&plan, 2)).await.unwrap();
    assert_eq!(problems_of(&client, id).await.len(), 2);
    client.resume(&plan, 1).await.unwrap();
    assert_eq!(problems_of(&client, id).await, []);
    let now = client.backup(id).await.unwrap();
    let file = r"Machine\registry.pol";
    assert_eq!(now.files.get(file), backup.files.get(file));
    assert!(now.files.get(file).is_some() && now.files.get(r"User\registry.pol").is_none());
    assert_eq!(
        client.plan().restore_over(id, &backup, &options).await.unwrap(),
        Plan::default()
    );
    check(id, "restored");
}

/// The group that the policy is for.
fn users_of_the_domain(backup: &Backup) -> Sid {
    let accounts = Permissions::parse(&backup.container().unwrap().security_descriptor.unwrap())
        .unwrap()
        .accounts();
    accounts.into_iter().find(|account| account.applies).unwrap().sid
}

/// Deletes the policy, or what there is of it, and nothing else.
async fn delete(client: &Client, id: Guid) {
    match client.plan().delete(id).await {
        Ok(plan) => {
            // It has no links.
            assert_eq!(plan.steps.len(), 2, "{plan}");
            client.apply(&plan).await.unwrap();
        }
        Err(Error::NotFound(_)) => {
            let plan = client.plan().repair(&Problem::NoPolicy { id }).await.unwrap();
            client.apply(&plan).await.unwrap();
        }
        Err(error) => panic!("{id} is still there: {error}"),
    }
    assert!(matches!(client.policy(id).await, Err(Error::NotFound(_))));
    assert_eq!(problems_of(client, id).await, []);
}

/// Creates one policy, which is linked to nothing, changes it, and deletes it.
#[tokio::test(flavor = "multi_thread")]
async fn one_temporary_policy() {
    if var("IRONGPO_TEST_WRITE").is_err() {
        eprintln!("skipped: IRONGPO_TEST_WRITE is not set");
        return;
    }
    let Some((config, username)) = config() else { return };
    let client = Client::connect(&config).await.unwrap();
    let all = async |client: &Client| -> Vec<Policy> { client.policies().await.unwrap().policies };
    let (before, links) = (all(&client).await, client.all_links().await.unwrap());

    let user = username.rsplit('\\').next().unwrap().split('@').next().unwrap();
    let place = tempfile::tempdir().unwrap();
    let random = place.path().file_name().unwrap().to_string_lossy().into_owned();
    let name = format!("irongpo temporary test {random}");
    let (id, plan) = client.plan().create(&name).unwrap();
    println!("the temporary policy is {id}");
    let work = change(Client::connect(&config).await.unwrap(), id, plan, name, user.to_owned());
    // Also after a panic, and with a connection of its own.
    let result = tokio::spawn(work).await;
    delete(&Client::connect(&config).await.unwrap(), id).await;
    assert_eq!(all(&client).await, before);
    assert_eq!(client.all_links().await.unwrap(), links);
    println!("{id} is deleted, and the {} others are as before", before.len());
    result.unwrap();
}
