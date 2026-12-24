//! The attributes of policies in the directory, and which policies apply.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashSet;

use irongpo_core::*;

const DOMAIN: &str = "DC=example,DC=com";
const REGISTRY: &str = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]";
const SECURITY: &str = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]";

fn dn(id: u8) -> String {
    format!("CN={{00000000-0000-0000-0000-0000000000{id:02X}}},CN=Policies,CN=System,{DOMAIN}")
}

#[test]
fn links() {
    let text = format!("[LDAP://{};0][ldap://{};3][LDAP://{};258]", dn(1), dn(2), dn(3));
    let mut links: GpoLinks = text.parse().unwrap();
    assert_eq!(links.to_attribute().unwrap(), text.replace("ldap", "LDAP"));
    // The last one of the attribute has the order 1.
    let orders: Vec<_> = links
        .by_order()
        .map(|(order, link)| (order, link.gpo.clone()))
        .collect();
    assert_eq!(orders, [(1, dn(3)), (2, dn(2)), (3, dn(1))]);
    assert!(links.links[1].is_disabled() && links.links[2].is_enforced());
    assert_eq!(
        links.links[0].gpo_id(),
        "{00000000-0000-0000-0000-000000000001}".parse().ok()
    );

    let link = links.find_mut(&dn(3).to_lowercase().replace(',', ", ")).unwrap();
    link.set_enforced(false);
    link.set_disabled(true);
    assert_eq!(link.options, 257);
    links.insert(1, GpoLink::new(dn(4)));
    links.insert(99, GpoLink::new(dn(5)));
    links.insert(2, GpoLink::new(dn(6)));
    let orders: Vec<_> = links.by_order().map(|(_, link)| link.gpo.clone()).collect();
    assert_eq!(orders, [4, 6, 3, 2, 1, 5].map(dn));
    assert_eq!((links.remove(&dn(2)), links.remove(&dn(2))), (1, 0));

    for text in ["", " "] {
        assert_eq!(text.parse::<GpoLinks>().unwrap(), GpoLinks::default());
    }
    for text in [
        "x",
        "[LDAP://CN=a;0",
        "[LDAP://CN=a]",
        "[LDAP://CN=a;x]",
        "[LDAP://CN=a;-1]",
        "[CN=a;0]",
        "[LDAP://;0]",
        "[LDAP://CN=a;0]x",
        "[LDAP://CN=a;0;0]",
        "[[LDAP://CN=a;0]",
    ] {
        assert!(text.parse::<GpoLinks>().is_err(), "{text}");
    }
    let mut links = GpoLinks::default();
    links.insert(1, GpoLink::new("CN=a;0][LDAP://CN=b"));
    assert!(links.to_attribute().is_err());
}

#[test]
fn extensions() {
    let text = format!("{REGISTRY}{SECURITY}");
    let mut list: Extensions = text.parse().unwrap();
    assert_eq!(list.to_string(), text);
    assert!(list.contains(extension::REGISTRY) && !list.contains(extension::SCRIPTS));
    list.add(extension::SCRIPTS, extension::SCRIPTS_MACHINE_TOOL);
    list.add(extension::SCRIPTS, extension::SCRIPTS_MACHINE_TOOL);
    list.add(extension::REGISTRY, extension::SECURITY_TOOL);
    assert_eq!(
        list.to_string(),
        format!(
            "[{0}{{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}}{{D02B1F72-3407-48AE-BA88-E8213C6761F1}}]\
             [{{42B5FAAE-6536-11D2-AE5A-0000F87571E3}}{{40B6664F-4972-11D1-A7CA-0000F87571E3}}]{SECURITY}",
            extension::REGISTRY
        )
    );
    assert!(list.remove(extension::REGISTRY) && !list.remove(extension::REGISTRY));

    // A computer stops where the order ends: what comes later has no effect.
    let list: Extensions = format!("{SECURITY}{REGISTRY}").parse().unwrap();
    assert_eq!(list.seen().count(), 1);
    assert!(!list.contains(extension::REGISTRY));
    assert_eq!(" ".parse::<Extensions>().unwrap(), Extensions::default());
    for text in [
        "[]",
        "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}",
        "[{x}]",
        "x",
        "[{35378EAC-683F-11D2-A89A-00C04FBBCFAé}]",
    ] {
        assert!(text.parse::<Extensions>().is_err(), "{text}");
    }
}

#[test]
fn container() {
    let filter = "[example.com;{00000000-0000-0000-0000-0000000000AA};0]";
    let attributes: [(&str, &[u8]); 8] = [
        ("displayname", "Café".as_bytes()),
        ("versionNumber", b"-65535"),
        ("gPCFunctionalityVersion", b"2"),
        ("flags", b"6"),
        ("gPCMachineExtensionNames", REGISTRY.as_bytes()),
        ("gPCWQLFilter", filter.as_bytes()),
        ("gPCFileSysPath", br"\\example.com\sysvol\example.com\Policies\{1}"),
        ("new", b"\xFF"),
    ];
    let mut gpo = GroupPolicyContainer::from_attributes(dn(1), attributes).unwrap();
    assert_eq!(gpo.display_name.as_deref(), Some("Café"));
    assert_eq!(
        gpo.version,
        GpoVersion {
            machine: 1,
            user: 0xFFFF
        }
    );
    assert!(gpo.flags.is_disabled(Side::Machine) && !gpo.flags.is_disabled(Side::User));
    gpo.flags.set_disabled(Side::Machine, false);
    gpo.flags.set_disabled(Side::User, true);
    assert_eq!(gpo.flags, ContainerFlags(5));
    assert_eq!(gpo.wmi_filter.unwrap().to_string(), filter);
    assert_eq!(gpo.other, [("new".to_owned(), vec![0xFF])]);
    for (name, value) in [
        ("versionNumber", &b"x"[..]),
        ("flags", b""),
        ("displayName", b"\xFF"),
        ("gPCFileSysPath", br"\\a\b\..\c"),
        ("gPCWQLFilter", b"[a;b]"),
        ("gPCUserExtensionNames", b"[x]"),
    ] {
        assert!(
            GroupPolicyContainer::from_attributes("", [(name, value)]).is_err(),
            "{name}"
        );
    }
}

/// An entry: type, flags, mask, object, last part of the SID `S-1-5-n`.
type Entry = (u8, u8, u32, Option<u128>, u32);

const APPLY: u128 = 0xEDACFD8F_FFB3_11D1_B41D_00A0C968F939;
const READ: Entry = (0, 0, 0x20094, None, 11);
const GRANT: Entry = (5, 0, 0x100, Some(APPLY), 11);

fn descriptor(entries: &[Entry]) -> Vec<u8> {
    let mut list = Vec::new();
    for (kind, flags, mask, object, last) in entries {
        let mut entry = mask.to_le_bytes().to_vec();
        if let Some(object) = object {
            let [a, b, c, d, e, f, g, h, rest @ ..] = object.to_be_bytes();
            entry.extend([1, 0, 0, 0, d, c, b, a, f, e, h, g]);
            entry.extend(rest);
        }
        entry.extend([1, 1, 0, 0, 0, 0, 0, 5]);
        entry.extend(last.to_le_bytes());
        list.extend([*kind, *flags]);
        list.extend(u16::try_from(entry.len() + 4).unwrap().to_le_bytes());
        list.extend(entry);
    }
    let mut bytes = vec![1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 4, 0];
    bytes.extend(u16::try_from(list.len() + 8).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(list);
    bytes
}

fn sids(last: &[u32]) -> HashSet<Sid> {
    last.iter().map(|n| format!("S-1-5-{n}").parse().unwrap()).collect()
}

#[test]
fn access() {
    let me = sids(&[11, 500]);
    for (entries, access) in [
        (vec![GRANT], Access::Granted),
        (vec![], Access::NotGranted),
        // Another account, another right, only for what is below, all extended rights, everything.
        (vec![(5, 0, 0x100, Some(APPLY), 12)], Access::NotGranted),
        (vec![(5, 0, 0x100, Some(1), 11)], Access::NotGranted),
        (vec![(5, 0, 0x10, Some(APPLY), 11)], Access::NotGranted),
        (vec![(5, 0x0A, 0x100, Some(APPLY), 11)], Access::NotGranted),
        (vec![(0, 0, 0x100, None, 11)], Access::Granted),
        (vec![(0, 0, 0x1000_0000, None, 11)], Access::Granted),
        // The first one that is about it counts.
        (vec![(6, 0, 0x100, Some(APPLY), 500), GRANT], Access::Denied),
        (vec![GRANT, (6, 0, 0x100, Some(APPLY), 500)], Access::Granted),
        // Conditions, and entries that are not known.
        (vec![(9, 0, 0x100, None, 11)], Access::NotEvaluated),
        (vec![(9, 0, 0x100, None, 11), GRANT], Access::Granted),
        (vec![(0x0A, 0, 0x100, None, 11), GRANT], Access::NotEvaluated),
        (
            vec![(9, 0, 0x100, None, 11), (1, 0, 0x100, None, 11)],
            Access::NotEvaluated,
        ),
        (vec![(0x0A, 0, 0x100, None, 11)], Access::NotGranted),
        (vec![(0x55, 0, 0x100, None, 12), GRANT], Access::NotEvaluated),
        (vec![(2, 0, 0x100, None, 11)], Access::NotGranted),
    ] {
        assert_eq!(
            check_access(&descriptor(&entries), &me, Right::Apply),
            access,
            "{entries:?}"
        );
    }
    assert_eq!(check_access(&descriptor(&[READ]), &me, Right::Read), Access::Granted);
    // One property is not the policy.
    let property = descriptor(&[(5, 0, 0x10, Some(1), 11)]);
    assert_eq!(check_access(&property, &me, Right::Read), Access::NotGranted);
    // No list at all is for everybody.
    let mut open = descriptor(&[]);
    open[2] = 0;
    assert_eq!(check_access(&open, &me, Right::Apply), Access::Granted);

    // Cut anywhere, or with sizes that lie, it is never granted.
    let whole = descriptor(&[READ, GRANT]);
    for end in 0..whole.len() {
        assert_eq!(
            check_access(&whole[..end], &me, Right::Apply),
            Access::NotEvaluated,
            "{end}"
        );
    }
    for (offset, byte) in [(16, 0xFF), (22, 0xFF), (22, 7), (30, 0), (30, 0xFF), (0, 2), (3, 0)] {
        let mut forged = whole.clone();
        forged[offset] = byte;
        assert_eq!(
            check_access(&forged, &me, Right::Apply),
            Access::NotEvaluated,
            "{offset}"
        );
    }
    let mut short = descriptor(&[READ]);
    short[24] = 2;
    assert_eq!(check_access(&short, &me, Right::Apply), Access::NotEvaluated);
    for text in [
        "S-1",
        "S-1-5-x",
        "S-2-5-1",
        "S-1-5-4294967296",
        "S-1-281474976710656",
        "S-1-5-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1",
    ] {
        assert!(text.parse::<Sid>().is_err(), "{text}");
    }
}

fn gpo(id: u8) -> Gpo {
    let security = descriptor(&[READ, GRANT]);
    let attributes: [(&str, &[u8]); 3] = [
        ("versionNumber", b"65537"),
        ("gPCFunctionalityVersion", b"2"),
        ("nTSecurityDescriptor", &security),
    ];
    Gpo {
        container: GroupPolicyContainer::from_attributes(dn(id), attributes).unwrap(),
        sysvol_version: Some(GpoVersion { machine: 1, user: 1 }),
    }
}

fn scope(kind: ScopeKind, links: &[(u8, u32)], options: u32) -> Scope {
    let links = links
        .iter()
        .map(|(id, options)| GpoLink {
            gpo: dn(*id),
            options: *options,
        })
        .collect();
    Scope {
        kind,
        dn: String::new(),
        links: GpoLinks { links },
        options,
    }
}

fn target(side: Side) -> Target {
    Target {
        side,
        sids: sids(&[11, 500]),
        computer_sids: None,
    }
}

fn number(dn: &str) -> u8 {
    u8::from_str_radix(dn.get(38..40).unwrap(), 16).unwrap()
}

#[test]
fn scopes_of_a_target() {
    let scopes = scopes_of(r"CN=a\, b,CN=Users,OU=x\,DC=y, ou=z,DC=example,DC=com");
    assert_eq!(
        scopes,
        [
            (
                ScopeKind::OrganizationalUnit,
                r"OU=x\,DC=y,ou=z,DC=example,DC=com".into()
            ),
            (ScopeKind::OrganizationalUnit, "ou=z,DC=example,DC=com".into()),
            (ScopeKind::Domain, DOMAIN.into()),
        ]
    );
    assert_eq!(scopes_of("CN=a"), []);
}

#[test]
fn order_of_policies() {
    let gpos: Vec<_> = (1..=9).map(gpo).collect();
    let scopes = [
        scope(ScopeKind::OrganizationalUnit, &[(1, 0), (2, 0), (3, 2)], 0),
        // It blocks what comes from above.
        scope(ScopeKind::OrganizationalUnit, &[(4, 0), (5, 1)], 1),
        scope(ScopeKind::Domain, &[(6, 0), (7, 2), (8, 2), (1, 3)], 0),
        scope(ScopeKind::Site, &[(9, 2), (4, 0)], 0),
    ];
    let result = applied_policies(&scopes, &gpos, &target(Side::Machine));
    let order: Vec<_> = result
        .policies
        .iter()
        .map(|p| (number(&p.gpo_dn), p.scope, p.order))
        .collect();
    // Enforced ones first, from the farthest container; then the nearest container. In one, the last link is the strongest.
    assert_eq!(
        order,
        [
            (9, 3, 2),
            (8, 2, 2),
            (7, 2, 3),
            (3, 0, 1),
            (2, 0, 2),
            (1, 0, 3),
            (4, 1, 2)
        ]
    );
    assert!(result.policies.iter().all(|p| p.outcome == Outcome::Applies));
    let ignored: Vec<_> = result.ignored.iter().map(|l| (number(&l.gpo_dn), l.reason)).collect();
    assert_eq!(
        ignored,
        [
            (5, LinkIgnored::Disabled),
            (1, LinkIgnored::Disabled),
            (6, LinkIgnored::InheritanceBlocked(1)),
            (4, LinkIgnored::InheritanceBlocked(1)),
        ]
    );
}

#[test]
fn outcomes() {
    let check = |change: &dyn Fn(&mut Gpo), side| {
        let mut gpo = gpo(1);
        change(&mut gpo);
        let scopes = [scope(ScopeKind::Domain, &[(1, 0)], 0)];
        let mut target = target(side);
        target.computer_sids = (side == Side::User).then(|| sids(&[515]));
        applied_policies(&scopes, &[gpo], &target).policies[0].outcome.clone()
    };
    let machine = |change: &dyn Fn(&mut Gpo)| check(change, Side::Machine);
    let secure = |entries: &[Entry]| {
        let descriptor = descriptor(entries);
        machine(&|gpo| gpo.container.security_descriptor = Some(descriptor.clone()))
    };
    assert_eq!(machine(&|_| {}), Outcome::Applies);
    assert_eq!(
        machine(&|gpo| gpo.container.functionality_version = None),
        Outcome::Denied(Denial::FunctionalityVersion)
    );
    assert_eq!(
        machine(&|gpo| gpo.container.flags = ContainerFlags(2)),
        Outcome::Denied(Denial::SideDisabled)
    );
    assert_eq!(
        machine(&|gpo| gpo.container.flags = ContainerFlags(1)),
        Outcome::Applies
    );
    assert_eq!(secure(&[GRANT]), Outcome::Denied(Denial::NotReadable));
    assert_eq!(secure(&[READ]), Outcome::Denied(Denial::NotGranted));
    assert_eq!(
        secure(&[(1, 0, 0x100, None, 500), READ, GRANT]),
        Outcome::Denied(Denial::Denied)
    );
    assert_eq!(
        machine(&|gpo| gpo.container.dn = "CN=x".into()),
        Outcome::Denied(Denial::NotFound)
    );

    // The computer of the user cannot read it.
    assert_eq!(check(&|_| {}, Side::User), Outcome::Denied(Denial::NotReadable));
    let everybody = descriptor(&[READ, GRANT, (0, 0, 0x20094, None, 515)]);
    let change = |gpo: &mut Gpo| gpo.container.security_descriptor = Some(everybody.clone());
    assert_eq!(check(&change, Side::User), Outcome::Applies);

    // One place is enough to apply it, and one that is not known is not taken for 0.
    let old = |sysvol: Option<u16>| {
        machine(&move |gpo| {
            gpo.container.version = GpoVersion { machine: 0, user: 5 };
            gpo.sysvol_version = sysvol.map(|machine| GpoVersion { machine, user: 5 });
        })
    };
    assert_eq!(old(Some(0)), Outcome::Denied(Denial::Empty));
    assert_eq!(old(Some(1)), Outcome::Applies);
    assert_eq!(old(None), Outcome::NotEvaluated(vec![NotEvaluated::SysvolVersion]));

    let filter: WmiFilterLink = "[example.com;{00000000-0000-0000-0000-0000000000AA};0]"
        .parse()
        .unwrap();
    let with_filter = machine(&|gpo| {
        gpo.container.wmi_filter = Some(filter.clone());
        gpo.container.security_descriptor = None;
    });
    assert_eq!(
        with_filter,
        Outcome::NotEvaluated(vec![NotEvaluated::Security, NotEvaluated::WmiFilter(filter)])
    );
}

/// A long list of links is not slow, and the same policy twice is there twice.
#[test]
fn many_links() {
    let links: Vec<_> = (0..20_000).map(|i| (u8::try_from(i % 200).unwrap(), 0)).collect();
    let gpos: Vec<_> = (0..200).map(gpo).collect();
    let result = applied_policies(&[scope(ScopeKind::Domain, &links, 0)], &gpos, &target(Side::Machine));
    assert_eq!(result.policies.len(), 20_000);
}
