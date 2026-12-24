//! Changes of policies on the test servers of ironldap and ironsmb, and their interruption at every step.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::*;
use irongpo_tokio::core::*;
use irongpo_tokio::{Client, Error, Problem, Sysvol};

fn writable() -> Domain {
    let mut domain = Domain::new();
    domain.is_writable = true;
    domain
}

/// The directory of a real domain gives an object the permissions of its class. That of the tests does not.
fn with_default_permissions(mut plan: Plan) -> Plan {
    for step in &mut plan.steps {
        if let Step::AddObject { dn, attributes } = step
            && dn.contains("CN=Policies,CN=System")
            && attributes.iter().any(|(name, _)| name == "versionNumber")
        {
            attributes.push(("nTSecurityDescriptor".to_owned(), descriptor(&[11])));
        }
    }
    plan
}

/// Gives the files of the fixture the permissions of their policies, as in a real domain.
async fn secure(client: &Client) {
    for number in 1..=5 {
        let problem = Problem::OtherPermissions { id: id(number) };
        client
            .apply(&client.plan().repair(&problem).await.unwrap())
            .await
            .unwrap();
    }
}

/// The plan up to a step, as when the connection is lost there.
fn first(plan: &Plan, steps: usize) -> Plan {
    Plan {
        steps: plan.steps[..steps].to_vec(),
        warnings: Vec::new(),
    }
}

fn setting(name: &str) -> RegistryPolicy {
    let entry = RegistryEntry::set(r"Software\Policies\Example", name, &RegistryValue::DWord(1)).unwrap();
    RegistryPolicy { entries: vec![entry] }
}

async fn problems(client: &Client) -> Vec<Problem> {
    // The fixture has a link to a policy that is not there.
    let mut problems = client.problems().await.unwrap();
    problems.retain(|problem| !matches!(problem, Problem::DeadLink { gpo, .. } if is_same_dn(gpo, &policy_dn(99))));
    problems
}

#[tokio::test]
async fn create_change_and_delete() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    let (id, plan) = client.plan().create("Ünique policy").unwrap();
    let plan = with_default_permissions(plan);
    assert!(client.plan().create(" ").is_err());
    client.apply(&plan).await.unwrap();
    let policy = client.policy(id).await.unwrap();
    assert_eq!(policy.container.display_name.as_deref(), Some("Ünique policy"));
    assert_eq!(policy.versions().unwrap().apart(), Sides::default());
    assert_eq!(policy.container.functionality_version, Some(2));
    assert_eq!(
        client.files(&policy.container).await.unwrap().folders(),
        ["Machine", "User"]
    );
    // The same plan again meets the object that it made.
    let again = client.apply(&plan).await.unwrap_err();
    assert!(again.done == 0 && matches!(*again.error, Error::Changed(_)));

    let mut edit = client.plan().edit(id).await.unwrap();
    assert_eq!(edit.plan().unwrap(), Plan::default());
    edit.set_registry(Side::Machine, &setting("One")).unwrap();
    let mut scripts = Scripts::default();
    scripts
        .set(
            ScriptEvent::Logon,
            &[Script {
                command: "hello.cmd".into(),
                parameters: String::new(),
            }],
        )
        .unwrap();
    edit.set_scripts(Side::User, Some(&scripts));
    edit.set_file(r"User\Scripts\Logon\hello.cmd", Some(b"echo".to_vec()))
        .unwrap();
    assert!(edit.set_file("gpt.ini", None).is_err() && edit.set_file(r"User\..\x", None).is_err());
    let plan = edit.plan().unwrap();
    let text = plan.to_string();
    assert!(text.starts_with("directory: change CN={"), "{text}");
    assert!(text.contains(r#"versionNumber from "0" to "65537""#), "{text}");
    assert!(
        text.contains(r"SYSVOL: create the folder example.com\Policies\"),
        "{text}"
    );
    assert!(text.lines().last().unwrap().contains(r"\gpt.ini, "), "{text}");
    client.apply(&plan).await.unwrap();

    let policy = client.policy(id).await.unwrap();
    let version = GpoVersion { machine: 1, user: 1 };
    assert_eq!(
        policy.versions(),
        Some(Versions {
            directory: version,
            sysvol: version
        })
    );
    assert!(policy.container.machine_extensions.contains(extension::REGISTRY));
    assert!(policy.container.user_extensions.contains(extension::SCRIPTS));
    let files = client.files(&policy.container).await.unwrap();
    assert_eq!(files.registry(Side::Machine).unwrap(), Some(setting("One")));
    assert_eq!(files.get(r"User\Scripts\Logon\hello.cmd"), Some(&b"echo"[..]));

    // One side only, and then without settings.
    let mut edit = client.plan().edit(id).await.unwrap();
    edit.set_registry(Side::Machine, &RegistryPolicy::default()).unwrap();
    client.apply(&edit.plan().unwrap()).await.unwrap();
    let policy = client.policy(id).await.unwrap();
    assert_eq!(policy.container.version, GpoVersion { machine: 2, user: 1 });
    assert!(policy.container.machine_extensions.list.is_empty());
    assert_eq!(
        client
            .files(&policy.container)
            .await
            .unwrap()
            .registry(Side::Machine)
            .unwrap(),
        None
    );

    client
        .apply(&client.plan().rename(id, "Other").await.unwrap())
        .await
        .unwrap();
    client
        .apply(&client.plan().set_disabled(id, Side::User, true).await.unwrap())
        .await
        .unwrap();
    let policy = client.policy(id).await.unwrap();
    assert_eq!(policy.container.display_name.as_deref(), Some("Other"));
    assert!(policy.container.flags.is_disabled(Side::User) && !policy.container.flags.is_disabled(Side::Machine));
    assert_eq!(policy.container.version, GpoVersion { machine: 2, user: 1 });

    let staff = format!("OU=Staff,{BASE}");
    for container in [BASE, &staff] {
        client
            .apply(&client.plan().link(container, id, 1).await.unwrap())
            .await
            .unwrap();
    }
    let plan = client.plan().delete(id).await.unwrap();
    assert_eq!(plan.steps.len(), 4);
    client.apply(&plan).await.unwrap();
    assert!(matches!(client.policy(id).await, Err(Error::NotFound(_))));
    assert_eq!(problems(&client).await, []);
    assert_eq!(client.links(&staff).await.unwrap().links.links.len(), 2);
}

#[tokio::test]
async fn links() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    let staff = format!("OU=Staff,{BASE}");
    let of_staff = async || {
        let links = client.links(&staff).await.unwrap().links;
        let links = links.by_order().map(|(_, link)| (link.gpo_id().unwrap(), link.options));
        links.collect::<Vec<_>>()
    };
    assert_eq!(of_staff().await, [(id(3), 1), (id(2), 0)]);
    let plan = client.plan();
    client.apply(&plan.link(&staff, id(4), 2).await.unwrap()).await.unwrap();
    assert_eq!(of_staff().await, [(id(3), 1), (id(4), 0), (id(2), 0)]);
    client
        .apply(&plan.move_link(&staff, id(2), 1).await.unwrap())
        .await
        .unwrap();
    client
        .apply(&plan.set_link_enforced(&staff, id(2), true).await.unwrap())
        .await
        .unwrap();
    client
        .apply(&plan.set_link_disabled(&staff, id(3), false).await.unwrap())
        .await
        .unwrap();
    assert_eq!(of_staff().await, [(id(2), 2), (id(3), 0), (id(4), 0)]);
    assert!(matches!(plan.link(&staff, id(4), 1).await, Err(Error::Refused(_))));
    assert!(matches!(plan.link(&staff, id(50), 1).await, Err(Error::NotFound(_))));
    assert!(matches!(plan.unlink(&staff, id(5)).await, Err(Error::NotFound(_))));

    // Two plans from the same state: the second one is refused.
    let (one, two) = (
        plan.unlink(&staff, id(2)).await.unwrap(),
        plan.unlink(&staff, id(3)).await.unwrap(),
    );
    client.apply(&one).await.unwrap();
    let refused = client.apply(&two).await.unwrap_err();
    assert!(refused.done == 0 && matches!(*refused.error, Error::Changed(_)));
    for number in [3, 4] {
        client
            .apply(&plan.unlink(&staff, id(number)).await.unwrap())
            .await
            .unwrap();
    }
    assert_eq!(of_staff().await, []);
    // The attribute is gone, and the one with a space can get a link.
    client.apply(&plan.link(&staff, id(4), 1).await.unwrap()).await.unwrap();
    let empty = format!("OU=Empty,{BASE}");
    client.apply(&plan.link(&empty, id(4), 9).await.unwrap()).await.unwrap();

    client
        .apply(&plan.set_blocks_inheritance(&staff, true).await.unwrap())
        .await
        .unwrap();
    assert!(blocks_inheritance(client.links(&staff).await.unwrap().options));
    assert_eq!(
        plan.set_blocks_inheritance(&staff, true).await.unwrap(),
        Plan::default()
    );
    client
        .apply(&plan.set_blocks_inheritance(&staff, false).await.unwrap())
        .await
        .unwrap();
    assert!(!blocks_inheritance(client.links(&staff).await.unwrap().options));
    let site = client.links_of_site("HQ").await.unwrap().dn;
    assert!(matches!(
        plan.set_blocks_inheritance(&site, true).await,
        Err(Error::Refused(_))
    ));
}

#[tokio::test]
async fn permissions() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    let level_of = async |sid: &Sid| {
        let permissions = client.policy(id(1)).await.unwrap().permissions().unwrap().unwrap();
        let accounts = permissions.accounts().into_iter();
        let found = accounts.into_iter().find(|account| account.sid == *sid);
        found.map(|account| (account.level, account.applies))
    };
    let users: Sid = "S-1-5-11".parse().unwrap();
    let group: Sid = "S-1-5-21-1-2-3-1200".parse().unwrap();
    assert_eq!(level_of(&users).await, Some((PermissionLevel::Read, true)));
    let plan = client.plan();
    let to_group = plan.set_permission(id(1), &group, Some((PermissionLevel::Read, true)));
    let to_group = to_group.await.unwrap();
    assert_eq!(to_group.warnings, []);
    client.apply(&to_group).await.unwrap();
    assert_eq!(level_of(&group).await, Some((PermissionLevel::Read, true)));

    // Without "Authenticated Users", computers cannot read the policy.
    let without = plan.set_permission(id(1), &users, None).await.unwrap();
    assert_eq!(without.warnings, [Warning::NotReadableByComputers]);
    let read_only = plan
        .set_permission(id(1), &users, Some((PermissionLevel::Read, false)))
        .await
        .unwrap();
    assert_eq!(read_only.warnings, []);
    client.apply(&read_only).await.unwrap();
    assert_eq!(level_of(&users).await, Some((PermissionLevel::Read, false)));
    let refused = client.apply(&without).await.unwrap_err();
    assert!(matches!(*refused.error, Error::Changed(_)));
    assert!(
        plan.set_permission(id(1), &users, Some((PermissionLevel::None, true)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn default_policies() {
    let mut domain = writable();
    let number = 1;
    let default = default_policy::DOMAIN;
    // The fixture numbers its policies: this one gets the identifier of the default policy.
    let path = format!(r"\\example.com\sysvol\example.com\Policies\{default}");
    let dn = format!("CN={default},CN=Policies,CN=System,{BASE}");
    domain.directory = std::mem::take(&mut domain.directory)
        .with_entry(
            dn.as_str(),
            [
                ("objectClass", vec![b"groupPolicyContainer".to_vec()]),
                ("displayName", vec![b"Default Domain Policy".to_vec()]),
                ("gPCFileSysPath", vec![path.into_bytes()]),
                ("versionNumber", vec![b"1".to_vec()]),
                ("nTSecurityDescriptor", vec![descriptor(&[11])]),
            ],
        )
        .with_entry(
            format!("OU=Default,{BASE}"),
            [
                ("objectClass", vec!["organizationalUnit".to_owned()]),
                ("gPLink", vec![format!("[LDAP://{dn};0]")]),
            ],
        );
    let policies = domain.folder(number).parent().unwrap().to_owned();
    std::fs::rename(domain.folder(number), policies.join(default.to_string())).unwrap();
    let (_server, client) = domain.connect().await;
    let unit = format!("OU=Default,{BASE}");
    let plan = client.plan();
    let refused = [
        plan.delete(default).await,
        plan.allow_default_policies().delete(default).await,
        plan.rename(default, "x").await,
        plan.edit(default).await.map(|_| Plan::default()),
        plan.unlink(&unit, default).await,
        plan.set_link_disabled(&unit, default, true).await,
        plan.repair(&Problem::NoPolicy { id: default }).await,
    ];
    for (index, result) in refused.into_iter().enumerate() {
        assert!(matches!(result, Err(Error::Refused(_))), "{index}");
    }
    let plan = plan.allow_default_policies();
    client.apply(&plan.rename(default, "x").await.unwrap()).await.unwrap();
    client.apply(&plan.unlink(&unit, default).await.unwrap()).await.unwrap();
}

/// Stops each kind of change after every step, and both goes on with the plan and repairs without it.
#[tokio::test]
async fn interruptions() {
    // Creation.
    let domain = writable();
    let (_server, client) = domain.connect().await;
    assert!(
        problems(&client)
            .await
            .contains(&Problem::OtherPermissions { id: id(1) })
    );
    secure(&client).await;
    assert_eq!(problems(&client).await, []);
    let steps = client.plan().create("x").unwrap().1.steps.len();
    for stop in 1..steps {
        let (id, plan) = client.plan().create("Half").unwrap();
        let plan = with_default_permissions(plan);
        client.apply(&first(&plan, stop)).await.unwrap();
        assert_eq!(client.policy(id).await.unwrap().sysvol, Sysvol::Missing);
        assert_eq!(problems(&client).await, [Problem::NoFiles { id }], "{stop}");
        if stop % 2 == 0 {
            // The step before may have been done without an answer.
            client.resume(&plan, stop - 1).await.unwrap();
        } else {
            let repair = client.plan().repair(&Problem::NoFiles { id }).await.unwrap();
            assert_eq!(repair.warnings, [Warning::MayBeOnItsWay]);
            client.apply(&repair).await.unwrap();
        }
        assert_eq!(problems(&client).await, [], "{stop}");
        assert_eq!(
            client.policy(id).await.unwrap().container.version,
            GpoVersion::default()
        );
    }

    // Settings.
    for stop in 1..3 {
        for resumes in [true, false] {
            let mut edit = client.plan().edit(id(2)).await.unwrap();
            edit.set_registry(Side::User, &setting(&format!("{stop}{resumes}")))
                .unwrap();
            let plan = edit.plan().unwrap();
            assert_eq!(plan.steps.len(), 3);
            client.apply(&first(&plan, stop)).await.unwrap();
            let problem = Problem::Apart {
                id: id(2),
                sides: Side::User.into(),
            };
            assert_eq!(problems(&client).await, std::slice::from_ref(&problem));
            if resumes {
                client.resume(&plan, stop - 1).await.unwrap();
                let files = client
                    .files(&client.policy(id(2)).await.unwrap().container)
                    .await
                    .unwrap();
                assert_eq!(
                    files.registry(Side::User).unwrap().as_ref(),
                    Some(edit.files().registry(Side::User).unwrap().as_ref().unwrap())
                );
            } else {
                client
                    .apply(&client.plan().repair(&problem).await.unwrap())
                    .await
                    .unwrap();
            }
            assert_eq!(problems(&client).await, []);
            assert_eq!(client.plan().repair(&problem).await.unwrap(), Plan::default());
        }
    }

    // Deletion: of the object and not the files, and of the links and nothing else.
    let plan = client.plan().delete(id(2)).await.unwrap();
    client.apply(&first(&plan, 1)).await.unwrap();
    assert_eq!(problems(&client).await, []);
    client.resume(&first(&plan, 2), 1).await.unwrap();
    assert_eq!(problems(&client).await, [Problem::NoPolicy { id: id(2) }]);
    let repair = client.plan().repair(&Problem::NoPolicy { id: id(2) }).await.unwrap();
    client.apply(&repair).await.unwrap();
    assert_eq!(problems(&client).await, []);

    // Permissions.
    let group = "S-1-5-21-1-2-3-1200".parse().unwrap();
    let plan = client
        .plan()
        .set_permission(id(3), &group, Some((PermissionLevel::Edit, false)));
    client.apply(&first(&plan.await.unwrap(), 1)).await.unwrap();
    let problem = Problem::OtherPermissions { id: id(3) };
    assert_eq!(problems(&client).await, std::slice::from_ref(&problem));
    client
        .apply(&client.plan().repair(&problem).await.unwrap())
        .await
        .unwrap();
    assert_eq!(problems(&client).await, []);

    // The link of the fixture to a policy that is not there.
    let dead = client.problems().await.unwrap();
    assert_eq!(dead.len(), 1);
    client
        .apply(&client.plan().repair(&dead[0]).await.unwrap())
        .await
        .unwrap();
    assert_eq!(client.problems().await.unwrap(), []);
}

#[tokio::test]
async fn files_that_are_gone() {
    let domain = writable();
    std::fs::remove_dir_all(domain.folder(4)).unwrap();
    let (_server, client) = domain.connect().await;
    let repair = client.plan().repair(&Problem::NoFiles { id: id(4) }).await.unwrap();
    assert_eq!(repair.warnings, [Warning::MayBeOnItsWay, Warning::SettingsLost]);
    client.apply(&repair).await.unwrap();
    let policy = client.policy(id(4)).await.unwrap();
    assert_eq!(policy.versions().unwrap().apart(), Sides::default());
    assert_ne!(policy.container.version, GpoVersion { machine: 2, user: 7 });
}

/// The connection was lost between making `gpt.ini` empty and writing it.
#[tokio::test]
async fn an_empty_gpt_ini() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    std::fs::write(domain.folder(4).join("gpt.ini"), "").unwrap();
    let found = problems(&client).await;
    assert!(
        matches!(found[..], [Problem::NotReadable { id: found, .. }] if found == id(4)),
        "{found:?}"
    );
    let repair = client.plan().repair(&found[0]).await.unwrap();
    assert_eq!(repair.warnings, [Warning::MayBeOnItsWay, Warning::FilesMayBeOld]);
    client.apply(&repair).await.unwrap();
    assert_eq!(problems(&client).await, []);
    let policy = client.policy(id(4)).await.unwrap();
    let files = client.files(&policy.container).await.unwrap();
    assert!(files.registry(Side::Machine).unwrap().is_some());
}

#[tokio::test]
async fn restore() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    let backup = client.backup(id(4)).await.unwrap();
    let options = RestoreOptions::default();

    // A new one, which needs no permissions from the directory.
    let (new, plan) = client.plan().restore(&backup, Some("Copy"), &options).await.unwrap();
    assert_eq!(plan.warnings, []);
    client.apply(&plan).await.unwrap();
    let copy = client.backup(new).await.unwrap();
    let container = copy.container().unwrap();
    assert_eq!(container.display_name.as_deref(), Some("Copy"));
    assert_eq!(container.version, GpoVersion { machine: 1, user: 0 });
    let file = r"Machine\registry.pol";
    assert_eq!(copy.files.get(file), backup.files.get(file));

    // Over the same one, after changes, with an interruption at every step.
    let group = "S-1-5-21-1-2-3-1200".parse().unwrap();
    for stop in 1..7 {
        let plan = client
            .plan()
            .set_permission(id(4), &group, Some((PermissionLevel::Full, true)));
        client.apply(&plan.await.unwrap()).await.unwrap();
        let mut edit = client.plan().edit(id(4)).await.unwrap();
        edit.set_registry(Side::Machine, &RegistryPolicy::default()).unwrap();
        edit.set_registry(Side::User, &setting("Other")).unwrap();
        client.apply(&edit.plan().unwrap()).await.unwrap();

        let plan = client.plan().restore_over(id(4), &backup, &options).await.unwrap();
        assert_eq!(plan.steps.len(), 6, "{plan}");
        client.apply(&first(&plan, stop.min(5))).await.unwrap();
        assert!(!problems(&client).await.is_empty());
        client.resume(&plan, stop - 1).await.unwrap();
        assert_eq!(problems(&client).await, []);
        let now = client.backup(id(4)).await.unwrap();
        assert_eq!(
            (now.files.get(file), now.files.get(r"User\registry.pol")),
            (backup.files.get(file), None)
        );
        let permissions = |backup: &Backup| backup.container().unwrap().security_descriptor.unwrap();
        assert!(is_same_security(&permissions(&now), &permissions(&backup)));
        assert_eq!(
            client.plan().restore_over(id(4), &backup, &options).await.unwrap(),
            Plan::default()
        );
    }
    let refused = client
        .plan()
        .restore_over(default_policy::DOMAIN, &backup, &options)
        .await;
    assert!(matches!(refused, Err(Error::Refused(_))));
}

/// A real directory adds an owner and what comes from above to the permissions that an object is made with.
#[tokio::test]
async fn resume_after_the_directory_completed_the_permissions() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    let backup = client.backup(id(4)).await.unwrap();
    let options = RestoreOptions::default();
    let (new, plan) = client.plan().restore(&backup, None, &options).await.unwrap();
    let mut completed = plan.steps[0].clone();
    let Step::AddObject { attributes, .. } = &mut completed else {
        panic!("{completed}");
    };
    let security = attributes.iter_mut().find(|(name, _)| name == "nTSecurityDescriptor");
    security.unwrap().1 = descriptor(&[11, 9]);
    let completed = Plan {
        steps: vec![completed],
        warnings: Vec::new(),
    };
    client.apply(&completed).await.unwrap();
    client.resume(&plan, 0).await.unwrap();
    assert_eq!(
        client.policy(new).await.unwrap().versions().unwrap().apart(),
        Sides::default()
    );
}

#[tokio::test]
async fn resume_after_somebody_else_changed_the_policy() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    let mut edit = client.plan().edit(id(2)).await.unwrap();
    edit.set_registry(Side::User, &setting("Old")).unwrap();
    let plan = edit.plan().unwrap();
    client.apply(&first(&plan, 1)).await.unwrap();
    let mut edit = client.plan().edit(id(2)).await.unwrap();
    edit.set_registry(Side::User, &setting("Newer")).unwrap();
    client.apply(&edit.plan().unwrap()).await.unwrap();

    let refused = client.resume(&plan, 1).await.unwrap_err();
    assert!(
        refused.done == 1 && matches!(*refused.error, Error::Changed(_)),
        "{refused}"
    );
    let policy = client.policy(id(2)).await.unwrap();
    let files = client.files(&policy.container).await.unwrap();
    assert_eq!(files.registry(Side::User).unwrap(), Some(setting("Newer")));
    assert_eq!(problems(&client).await, []);
}

/// The permissions of the files are only looked at in the folder of the policy, which must be the last to get them.
#[tokio::test]
async fn permissions_of_a_part_of_the_files() {
    let domain = writable();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    // More folders in each other than are looked at, so that it stops in between.
    let deep = domain
        .folder(3)
        .join("a\\".repeat(40).replace('\\', std::path::MAIN_SEPARATOR_STR));
    std::fs::create_dir_all(deep).unwrap();
    let group = "S-1-5-21-1-2-3-1200".parse().unwrap();
    let plan = client
        .plan()
        .set_permission(id(3), &group, Some((PermissionLevel::Edit, false)));
    let stopped = client.apply(&plan.await.unwrap()).await.unwrap_err();
    assert_eq!(stopped.done, 1);
    assert_eq!(problems(&client).await, [Problem::OtherPermissions { id: id(3) }]);
}

/// A comment on the policy is in its folder, but of no side.
#[tokio::test]
async fn restore_a_file_of_no_side() {
    let domain = writable();
    let comment = domain.folder(4).join("GPO.cmt");
    std::fs::write(&comment, "Old").unwrap();
    let (_server, client) = domain.connect().await;
    secure(&client).await;
    let backup = client.backup(id(4)).await.unwrap();
    std::fs::write(&comment, "New").unwrap();
    let version = client.policy(id(4)).await.unwrap().container.version;
    let plan = client
        .plan()
        .restore_over(id(4), &backup, &RestoreOptions::default())
        .await
        .unwrap();
    assert!(
        matches!(&plan.steps[..], [Step::WriteFile { path, .. }] if path.ends_with("GPO.cmt")),
        "{plan}"
    );
    client.apply(&plan).await.unwrap();
    assert_eq!(std::fs::read(&comment).unwrap(), b"Old");
    assert_eq!(client.policy(id(4)).await.unwrap().container.version, version);
}
