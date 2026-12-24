//! The policies of a domain on the test servers of ironldap and ironsmb.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::*;
use irongpo_tokio::core::*;
use irongpo_tokio::{Client, Error, Policy, Sysvol, UserOptions, read_backup, write_backup};

fn names(policies: &[Policy]) -> Vec<&str> {
    let names = policies.iter().map(|policy| policy.container.display_name.as_deref());
    names.map(Option::unwrap).collect()
}

/// The numbers of the policies that apply, the strongest first.
fn applied(list: &irongpo_tokio::PolicyList) -> Vec<u32> {
    let policies = list.applied.policies.iter();
    policies
        .filter(|policy| policy.outcome == Outcome::Applies)
        .map(|policy| {
            (1..100)
                .find(|number| is_same_dn(&policy_dn(*number), &policy.gpo_dn))
                .unwrap()
        })
        .collect()
}

#[tokio::test]
async fn policies_of_a_domain() {
    let mut domain = Domain::new();
    std::fs::write(domain.folder(3).join("gpt.ini"), "[General]\r\nVersion=2\r\n").unwrap();
    std::fs::remove_file(domain.folder(4).join("gpt.ini")).unwrap();
    std::fs::write(domain.folder(5).join("gpt.ini"), "[General]\r\nVersion=x\r\n").unwrap();
    domain.add_at(
        6,
        "Trap",
        (1, 1),
        &descriptor(&[11]),
        r"\\evil.example\sysvol\example.com\Policies\x",
    );
    domain.directory = std::mem::take(&mut domain.directory).with_entry(
        policy_dn(7),
        [
            ("objectClass", vec!["groupPolicyContainer"]),
            ("versionNumber", vec!["many"]),
        ],
    );
    let (_server, client) = domain.connect().await;
    assert_eq!(
        (client.controller().name.as_str(), client.controller().domain.as_str()),
        (CONTROLLER, "example.com")
    );
    assert_eq!(client.controller().sysvol.to_lowercase(), r"\\dc1.example.com\sysvol");

    let found = client.policies().await.unwrap();
    assert_eq!(
        names(&found.policies),
        ["Default", "Kiosk", "Off", "Site", "staff", "Trap"]
    );
    assert_eq!(found.malformed.len(), 1);
    assert_eq!(found.malformed[0].0, policy_dn(7));
    let agree: Vec<_> = found
        .policies
        .iter()
        .map(|policy| policy.versions().map(|versions| versions.directory == versions.sysvol))
        .collect();
    assert_eq!(agree, [Some(true), None, Some(false), None, Some(true), None]);
    assert_eq!(found.policies[1].sysvol, Sysvol::Missing);
    assert!(matches!(found.policies[3].sysvol, Sysvol::NotReadable(_)));
    assert_eq!(found.policies[5].sysvol, Sysvol::Elsewhere);

    let permissions = found.policies[4].permissions().unwrap().unwrap();
    assert_eq!(permissions.owner.as_ref().unwrap().to_string(), "S-1-5-32-544");
    let accounts = permissions.accounts();
    let levels: Vec<_> = accounts
        .iter()
        .map(|account| (account.sid.to_string(), account.level))
        .collect();
    assert_eq!(
        levels,
        [
            ("S-1-5-21-1-2-3-1200".to_owned(), PermissionLevel::None),
            ("S-1-5-11".to_owned(), PermissionLevel::Read),
            ("S-1-5-32-544".to_owned(), PermissionLevel::Full),
        ]
    );
    assert_eq!(client.policy(id(1)).await.unwrap(), found.policies[0]);
    assert!(matches!(client.policy(id(50)).await, Err(Error::NotFound(_))));
    assert!(matches!(
        client.files(&found.policies[5].container).await,
        Err(Error::NoFiles(_))
    ));
}

#[tokio::test]
async fn links_of_containers() {
    let (_server, client) = Domain::new().connect().await;
    let of_domain = client.links(client.domain_dn()).await.unwrap();
    assert_eq!((of_domain.kind, of_domain.links.links.len()), (ScopeKind::Domain, 1));
    let of_unit = client.links(&format!("ou=staff, {BASE}")).await.unwrap();
    assert_eq!(of_unit.kind, ScopeKind::OrganizationalUnit);
    assert!(of_unit.links.by_order().next().unwrap().1.is_disabled());
    let site = client.site_of("10.1.2.3".parse().unwrap()).await.unwrap().unwrap();
    let of_site = client.links(&site).await.unwrap();
    assert_eq!(client.links_of_site("HQ").await.unwrap(), of_site);
    assert_eq!((of_site.kind, of_site.links.links.len()), (ScopeKind::Site, 1));
    assert_eq!(client.site_of("192.0.2.1".parse().unwrap()).await.unwrap(), None);
    assert_eq!(client.all_links().await.unwrap().len(), 4);
    for site in ["Other", "HQ,CN=x", ""] {
        assert!(
            matches!(client.links_of_site(site).await, Err(Error::NotFound(_))),
            "{site}"
        );
    }
}

#[tokio::test]
async fn policies_that_apply() {
    let mut domain = Domain::new();
    let (server, client) = domain.connect().await;
    let computer = client.policies_of_computer("PC1$", Some("HQ")).await.unwrap();
    // The link to 99 leads to no policy, and the one of the site is for others.
    assert_eq!(applied(&computer.lists[0]), [4, 1]);
    assert_eq!(computer.lists[0].applied.policies.len(), 4);
    assert_eq!(computer.loopback.mode, Loopback::Replace);
    assert_eq!(computer.loopback.policy.as_deref(), Some(policy_dn(4).as_str()));

    // A user without a computer, on one with "replace", and with other modes.
    let of_user = async |client: &Client, computer: Option<&str>, loopback| {
        let options = UserOptions {
            computer: computer.map(str::to_owned),
            site: Some("HQ".into()),
            loopback,
        };
        let found = client.policies_of_user("alice", &options).await?;
        Ok::<_, Error>((found.loopback.mode, found.lists.iter().map(applied).collect::<Vec<_>>()))
    };
    let expected = (Loopback::Off, vec![vec![2, 1]]);
    assert_eq!(of_user(&client, None, None).await.unwrap(), expected);
    let expected = (Loopback::Replace, vec![vec![4, 1]]);
    assert_eq!(of_user(&client, Some("PC1$"), None).await.unwrap(), expected);
    let merged = (Loopback::Merge, vec![vec![4, 1], vec![2, 1]]);
    let merge = Some(Loopback::Merge);
    assert_eq!(of_user(&client, Some("PC1$"), merge).await.unwrap(), merged);
    assert!(of_user(&client, None, merge).await.is_err());
    assert!(matches!(client.account("nobody").await, Err(Error::NotFound(_))));
    drop((server, client));

    // The weaker policy says "merge" too, and counts when the stronger one says nothing.
    std::fs::remove_file(domain.folder(4).join("Machine/registry.pol")).unwrap();
    let (server, client) = domain.connect().await;
    assert_eq!(of_user(&client, Some("PC1$"), None).await.unwrap(), merged);
    drop((server, client));

    // A policy whose WMI filter only the computer can evaluate.
    domain.add(4, "Kiosk", (2, 7), &descriptor(&[11]), Some(2));
    let attributes = [
        ("objectClass", b"groupPolicyContainer".to_vec()),
        (
            "gPCFileSysPath",
            format!(r"\\example.com\sysvol\example.com\Policies\{}", id(4)).into_bytes(),
        ),
        ("gPCFunctionalityVersion", b"2".to_vec()),
        ("gPCWQLFilter", format!("[example.com;{};0]", id(77)).into_bytes()),
        ("versionNumber", b"131079".to_vec()),
        ("nTSecurityDescriptor", descriptor(&[11])),
    ];
    domain.directory = std::mem::take(&mut domain.directory)
        .with_entry(policy_dn(4), attributes.map(|(name, value)| (name, vec![value])));
    let (_server, client) = domain.connect().await;
    let computer = client.policies_of_computer("PC1$", None).await.unwrap();
    assert_eq!(applied(&computer.lists[0]), [1]);
    assert_eq!(computer.loopback.mode, Loopback::Merge);
    assert!(computer.loopback.is_uncertain);
}

#[tokio::test]
async fn backup_in_a_folder() {
    let domain = Domain::new();
    let folder = domain.folder(1);
    std::fs::create_dir_all(folder.join("User/Documents & more/Empty")).unwrap();
    std::fs::write(
        folder.join("User/Documents & more/a b.bin"),
        vec![7; 3 * 1024 * 1024 + 5],
    )
    .unwrap();
    std::fs::write(folder.join("User/none"), "").unwrap();
    let (_server, client) = domain.connect().await;
    let backup = client.backup(id(1)).await.unwrap();
    assert_eq!(backup.controller, CONTROLLER);
    assert_eq!(
        backup.container().unwrap(),
        client.backup(id(1)).await.unwrap().container().unwrap()
    );
    let versions = backup.versions().unwrap().unwrap();
    assert_eq!(versions.directory, versions.sysvol);
    assert_eq!(backup.links.len(), 1);
    assert_eq!((backup.links[0].container.as_str(), backup.links[0].order), (BASE, 1));
    assert_eq!(backup.files.files().len(), 4);
    assert!(backup.attributes.iter().any(|(name, _)| name == "nTSecurityDescriptor"));
    let settings = backup.files.registry(Side::Machine).unwrap().unwrap();
    assert_eq!(settings.loopback(), Some(Loopback::Merge));

    let place = tempfile::tempdir().unwrap();
    let target = place.path().join("backup");
    write_backup(&backup, &target).await.unwrap();
    assert_eq!(read_backup(&target).await.unwrap(), backup);
    assert_eq!(backup.files.folders().last().unwrap(), r"User\Documents & more\Empty");
    // Neither over another backup, nor from a folder that is none.
    assert!(matches!(write_backup(&backup, &target).await, Err(Error::Io(_))));
    std::fs::remove_file(target.join("backup.ini")).unwrap();
    assert!(matches!(read_backup(&target).await, Err(Error::Format(_))));
    assert!(matches!(client.backup(id(50)).await, Err(Error::NotFound(_))));
}

#[tokio::test]
async fn one_domain_controller() {
    // Another one has SYSVOL, and this one does not say that it does.
    let mut domain = Domain::new();
    domain.targets = vec![r"\dc2.example.com\SYSVOL".into()];
    let (_server, config) = domain.start().await;
    match Client::connect(&config).await {
        Err(Error::Controller(reason)) => assert!(reason.contains("dc2.example.com"), "{reason}"),
        other => panic!("{other:?}"),
    }

    let mut wrong = config.clone();
    wrong.smb_credentials.password.push('x');
    match Client::connect(&wrong).await {
        Err(Error::Smb(error)) => assert!(!error.to_string().contains(PASSWORD)),
        other => panic!("{other:?}"),
    }
    assert!(!format!("{config:?}").contains(PASSWORD));

    domain.targets = vec![r"\dc2.example.com\SYSVOL".into(), r"\DC1\sysvol".into()];
    let (_server, client) = domain.connect().await;
    assert_eq!(client.policies().await.unwrap().policies.len(), 5);
}
