//! Live tests against a Windows server over the `samr` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. One
//! creates a disabled account `irt<pid>` in the server's account domain (the domain, on a domain controller) and
//! deletes it, only if `IRONMSRPC_TEST_CREATE_ACCOUNTS` is 1 too. Another one sets the password of the account that `IRONMSRPC_TEST_ACCOUNT` names. The others only read. The `lab` module has the variables of a gateway.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use ironmsrpc_lsa::{LSARPC, LsaClient};
use ironmsrpc_samr::{
    AccountKinds, AliasInfoUpdate, DomainInfoBuffer, PIPE, RID_ADMINISTRATOR, RID_DOMAIN_USERS, RpcUnicodeString, SAMR,
    SamClient, UserInfoUpdate, access, account, domain_information_class, rid, se_group, sid_type, status,
    user_account_control,
};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::pdu::AuthLevel;
use ironmsrpc_tokio::{Error, PipeTransport};
use lab::{Lab, Pipes};

/// Without RPC authentication, which SMB makes up for, and with it.
const LEVELS: [AuthLevel; 2] = [AuthLevel::NONE, AuthLevel::PKT_PRIVACY];

/// A samr client over the `samr` pipe.
async fn connect_samr(pipes: &Pipes, level: AuthLevel) -> SamClient<PipeTransport> {
    let config = BindConfig::new(vec![SAMR]).with_auth_level(level);
    SamClient::new(pipes.connect(PIPE, config).await.expect("bind samr"))
}

#[tokio::test(flavor = "multi_thread")]
async fn domains_and_users() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    for package in Lab::packages() {
        let pipes = lab.pipes(package).await.expect("IPC$");
        for level in LEVELS {
            read_domains_and_users(connect_samr(&pipes, level).await).await;
        }
    }
}

async fn read_domains_and_users(sam: SamClient<PipeTransport>) {
    assert!(sam.rpc().session_key().is_some(), "the session key of SMB");
    let rules = sam.password_rules().await.expect("the rules for passwords");
    assert!(rules.min_length <= 256, "{rules:?}");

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
        .open_domain(
            &server,
            &sid,
            access::DOMAIN_LIST_ACCOUNTS
                | access::DOMAIN_LOOKUP
                | access::DOMAIN_READ_PASSWORD_PARAMETERS
                | access::DOMAIN_READ_OTHER_PARAMETERS,
        )
        .await
        .expect("SamrOpenDomain");
    // The policies of the account domain, and its counts.
    let DomainInfoBuffer::Password(password) = sam
        .domain_information(&domain, domain_information_class::PASSWORD)
        .await
        .expect("SamrQueryInformationDomain2 password")
    else {
        panic!("password arm");
    };
    assert!(password.max_password_age.get() <= 0, "{password:?}");
    let DomainInfoBuffer::Lockout(lockout) = sam
        .domain_information(&domain, domain_information_class::LOCKOUT)
        .await
        .expect("SamrQueryInformationDomain2 lockout")
    else {
        panic!("lockout arm");
    };
    assert!(lockout.lockout_duration <= 0, "{lockout:?}");
    let DomainInfoBuffer::General(general) = sam
        .domain_information(&domain, domain_information_class::GENERAL)
        .await
        .expect("SamrQueryInformationDomain2 general")
    else {
        panic!("general arm");
    };
    assert_eq!(general.domain_name.0.as_deref(), Some(account_domain.as_str()));
    assert!(general.user_count > 0, "{general:?}");

    let users = sam
        .enumerate_users(&domain, account::ALL)
        .await
        .expect("SamrEnumerateUsersInDomain");
    assert!(
        users.iter().any(|u| u.rid == RID_ADMINISTRATOR),
        "no RID 500 among {} users",
        users.len()
    );
    let groups = sam
        .enumerate_groups(&domain)
        .await
        .expect("SamrEnumerateGroupsInDomain");
    assert!(
        groups.iter().any(|g| g.rid == RID_DOMAIN_USERS || g.name == "None"),
        "{groups:?}"
    );
    let _aliases = sam
        .enumerate_aliases(&domain)
        .await
        .expect("SamrEnumerateAliasesInDomain");

    // The administrator, by name and back by RID, and its groups.
    let administrator = &users.iter().find(|u| u.rid == RID_ADMINISTRATOR).unwrap().name;
    let found = sam
        .lookup_names(&domain, &[administrator.as_str(), "no-such-account-ironmsrpc"])
        .await
        .expect("SamrLookupNamesInDomain");
    assert_eq!(
        (found[0].rid, found[0].sid_type),
        (RID_ADMINISTRATOR, sid_type::USER),
        "{found:?}"
    );
    assert_eq!(found[1].sid_type, sid_type::UNKNOWN);
    let found = sam
        .lookup_ids(&domain, &[RID_ADMINISTRATOR, 0x7FFF_FFF0])
        .await
        .expect("SamrLookupIdsInDomain");
    assert_eq!(&found[0].name, administrator);
    assert_eq!(found[1].sid_type, sid_type::UNKNOWN);
    let user = sam
        .open_user(
            &domain,
            RID_ADMINISTRATOR,
            access::USER_LIST_GROUPS
                | access::USER_READ_GENERAL
                | access::USER_READ_PREFERENCES
                | access::USER_READ_LOGON
                | access::USER_READ_ACCOUNT,
        )
        .await
        .expect("SamrOpenUser");
    let information = sam.user_information(&user).await.expect("SamrQueryInformationUser2");
    assert_eq!(information.user_id, RID_ADMINISTRATOR);
    assert_eq!(information.user_name.0.as_deref(), Some(administrator.as_str()));
    assert_ne!(
        information.user_account_control & user_account_control::NORMAL_ACCOUNT,
        0
    );
    assert!(information.password_last_set.get() > 0, "{information:?}");
    assert!(information.logon_hours.units_per_week > 0);
    let memberships = sam.groups_for_user(&user).await.expect("SamrGetGroupsForUser");
    assert!(!memberships.is_empty());
    sam.close(&user).await.expect("close the user");

    // The administrator is a member of its primary group, and of the Administrators alias of Builtin.
    let group = sam
        .open_group(
            &domain,
            memberships[0].relative_id,
            access::GROUP_LIST_MEMBERS | access::GROUP_READ_INFORMATION,
        )
        .await
        .expect("SamrOpenGroup");
    let members = sam.group_members(&group).await.expect("SamrGetMembersInGroup");
    assert!(
        members.iter().any(|m| m.relative_id == RID_ADMINISTRATOR),
        "{members:?}"
    );
    let information = sam.group_information(&group).await.expect("SamrQueryInformationGroup");
    assert_eq!(information.member_count as usize, members.len(), "{information:?}");
    assert!(information.name.0.as_ref().is_some_and(|n| !n.is_empty()));
    sam.close(&group).await.expect("close the group");
    let administrator_sid = sid.with_rid(RID_ADMINISTRATOR);
    let builtin_domain = sam
        .open_domain(
            &server,
            &builtin,
            access::DOMAIN_LOOKUP | access::DOMAIN_GET_ALIAS_MEMBERSHIP,
        )
        .await
        .expect("SamrOpenDomain Builtin");
    let aliases = sam
        .alias_membership(&builtin_domain, std::slice::from_ref(&administrator_sid))
        .await
        .expect("SamrGetAliasMembership");
    assert!(aliases.contains(&rid::ALIAS_ADMINS), "{aliases:?}");
    let alias = sam
        .open_alias(
            &builtin_domain,
            rid::ALIAS_ADMINS,
            access::ALIAS_LIST_MEMBERS | access::ALIAS_READ_INFORMATION,
        )
        .await
        .expect("SamrOpenAlias");
    let members = sam.alias_members(&alias).await.expect("SamrGetMembersInAlias");
    assert!(members.contains(&administrator_sid), "{members:?}");
    let information = sam.alias_information(&alias).await.expect("SamrQueryInformationAlias");
    assert_eq!(information.member_count as usize, members.len(), "{information:?}");
    assert!(information.admin_comment.0.is_some(), "{information:?}");
    sam.close(&alias).await.expect("close the alias");
    sam.close(&builtin_domain).await.expect("close Builtin");
    sam.close(&domain).await.expect("close the domain");
    sam.close(&server).await.expect("close the server");
    sam.into_rpc().close().await.unwrap();
}

/// Sets the password of the local account `IRONMSRPC_TEST_ACCOUNT`, which is there for nothing else, to
/// `IRONMSRPC_TEST_ACCOUNT_PASSWORD`, which is not the one it has. The account logs in with it then, and not before.
#[tokio::test(flavor = "multi_thread")]
async fn set_a_password() {
    let (Some(lab), Some(name), Some(password)) = (
        Lab::from_env(),
        lab::env("IRONMSRPC_TEST_ACCOUNT"),
        lab::env("IRONMSRPC_TEST_ACCOUNT_PASSWORD"),
    ) else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let sam = connect_samr(&pipes, AuthLevel::NONE).await;
    let server = sam
        .connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN)
        .await
        .expect("SamrConnect");
    let domains = sam.enumerate_domains(&server).await.expect("domains");
    let machine = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
    let sid = sam.lookup_domain(&server, machine).await.expect("lookup");
    let domain = sam
        .open_domain(&server, &sid, access::DOMAIN_LOOKUP)
        .await
        .expect("SamrOpenDomain");
    let found = sam.lookup_names(&domain, &[&name]).await.expect("the account");
    let rid = found[0].rid;
    let user = sam
        .open_user(&domain, rid, access::USER_FORCE_PASSWORD_CHANGE)
        .await
        .expect("SamrOpenUser");

    let account = Lab {
        server: lab.server.clone(),
        user: format!("{machine}\\{name}"),
        password: password.clone(),
        gateway: None,
        injects: false,
    };
    assert!(
        account.pipes(AuthPackage::Ntlm).await.is_err(),
        "the account has the password already"
    );
    sam.set_password(&user, &password, false)
        .await
        .expect("SamrSetInformationUser2");
    assert!(
        account.pipes(AuthPackage::Ntlm).await.is_ok(),
        "the account logs in with its new password"
    );
    sam.into_rpc().close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn create_and_delete_a_user() {
    // It creates an account, so the variables of the lab alone are not enough.
    if lab::env("IRONMSRPC_TEST_CREATE_ACCOUNTS").as_deref() != Some("1") {
        return;
    }
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let sam = connect_samr(&pipes, AuthLevel::NONE).await;
    let server = sam
        .connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN)
        .await
        .expect("SamrConnect");
    let domains = sam.enumerate_domains(&server).await.expect("domains");
    let account_domain = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
    let sid = sam.lookup_domain(&server, account_domain).await.expect("lookup");
    let domain = sam
        .open_domain(
            &server,
            &sid,
            access::DOMAIN_CREATE_USER
                | access::DOMAIN_CREATE_ALIAS
                | access::DOMAIN_LOOKUP
                | access::DOMAIN_GET_ALIAS_MEMBERSHIP,
        )
        .await
        .expect("SamrOpenDomain");

    let name = format!("irt{}", std::process::id());
    let (user, rid) = sam
        .create_user(
            &domain,
            &name,
            user_account_control::NORMAL_ACCOUNT,
            access::USER_READ_GENERAL
                | access::USER_READ_PREFERENCES
                | access::USER_READ_LOGON
                | access::USER_READ_ACCOUNT
                | access::USER_WRITE_ACCOUNT
                | access::DELETE,
        )
        .await
        .expect("SamrCreateUser2InDomain");
    let again = sam
        .create_user(
            &domain,
            &name,
            user_account_control::NORMAL_ACCOUNT,
            access::USER_READ_GENERAL,
        )
        .await;
    let looked_up = sam.lookup_names(&domain, &[&name]).await;
    let commented = sam
        .set_user_information(
            &user,
            &UserInfoUpdate::AdminComment(RpcUnicodeString::from("ironmsrpc live test")),
        )
        .await;
    let named = sam
        .set_user_information(&user, &UserInfoUpdate::FullName(RpcUnicodeString::from("Test User")))
        .await;
    let controlled = sam
        .set_user_information(
            &user,
            &UserInfoUpdate::Control(
                user_account_control::NORMAL_ACCOUNT
                    | user_account_control::ACCOUNT_DISABLED
                    | user_account_control::DONT_EXPIRE_PASSWORD,
            ),
        )
        .await;
    let information = sam.user_information(&user).await;

    // An alias of the same domain, with the user added and removed.
    let user_sid = sid.with_rid(rid);
    let (alias, alias_rid) = sam
        .create_alias(
            &domain,
            &format!("{name}a"),
            access::ALIAS_ADD_MEMBER
                | access::ALIAS_REMOVE_MEMBER
                | access::ALIAS_LIST_MEMBERS
                | access::ALIAS_READ_INFORMATION
                | access::ALIAS_WRITE_ACCOUNT
                | access::DELETE,
        )
        .await
        .expect("SamrCreateAliasInDomain");
    let renamed = sam
        .set_alias_information(
            &alias,
            &AliasInfoUpdate::Name(RpcUnicodeString::from(format!("{name}b").as_str())),
        )
        .await;
    let described = sam
        .set_alias_information(
            &alias,
            &AliasInfoUpdate::AdminComment(RpcUnicodeString::from("ironmsrpc alias")),
        )
        .await;
    let alias_information = sam.alias_information(&alias).await;
    let added = sam.add_alias_member(&alias, &user_sid).await;
    let members = sam.alias_members(&alias).await;
    let membership = sam.alias_membership(&domain, std::slice::from_ref(&user_sid)).await;
    let removed = sam.remove_alias_member(&alias, &user_sid).await;
    let after = sam.alias_members(&alias).await;

    // A global group with the user added and removed. Only a domain controller has them: a member server denies
    // DOMAIN_CREATE_GROUP on its account domain.
    let group = match sam.open_domain(&server, &sid, access::DOMAIN_CREATE_GROUP).await {
        Err(Error::Status {
            status: status::ACCESS_DENIED,
            ..
        }) => None,
        groups => {
            let groups = groups.expect("SamrOpenDomain to create groups");
            let created = sam
                .create_group(
                    &groups,
                    &format!("{name}g"),
                    access::GROUP_ADD_MEMBER
                        | access::GROUP_REMOVE_MEMBER
                        | access::GROUP_LIST_MEMBERS
                        | access::DELETE,
                )
                .await;
            sam.close(&groups).await.expect("SamrCloseHandle");
            Some(created.map(|(group, _)| group))
        }
    };
    let group_checks = match group {
        None => None,
        Some(Err(e)) => Some(Err(e)),
        Some(Ok(group)) => {
            let added = sam
                .add_group_member(
                    &group,
                    rid,
                    se_group::MANDATORY | se_group::ENABLED_BY_DEFAULT | se_group::ENABLED,
                )
                .await;
            let members = sam.group_members(&group).await;
            let removed = sam.remove_group_member(&group, rid).await;
            let after = sam.group_members(&group).await;
            sam.delete_group(&group).await.expect("SamrDeleteGroup");
            Some(Ok((added, members, removed, after)))
        }
    };

    // Delete before checking, so that a failed check leaves nothing behind.
    sam.delete_alias(&alias).await.expect("SamrDeleteAlias");
    sam.delete_user(&user).await.expect("SamrDeleteUser");
    if let Some(checks) = group_checks {
        let (added, members, removed, after) = checks.expect("SamrCreateGroupInDomain");
        added.expect("SamrAddMemberToGroup");
        let members = members.expect("SamrGetMembersInGroup");
        assert_eq!(members.iter().map(|m| m.relative_id).collect::<Vec<_>>(), [rid]);
        removed.expect("SamrRemoveMemberFromGroup");
        assert!(after.expect("group members after removal").is_empty());
    }
    renamed.expect("SamrSetInformationAlias name");
    described.expect("SamrSetInformationAlias comment");
    let alias_information = alias_information.expect("SamrQueryInformationAlias");
    assert_eq!(alias_information.name.0, Some(format!("{name}b")));
    assert_eq!(alias_information.admin_comment.0.as_deref(), Some("ironmsrpc alias"));
    added.expect("SamrAddMemberToAlias");
    assert_eq!(members.expect("SamrGetMembersInAlias"), std::slice::from_ref(&user_sid));
    assert_eq!(membership.expect("SamrGetAliasMembership"), [alias_rid]);
    removed.expect("SamrRemoveMemberFromAlias");
    assert!(after.expect("members after removal").is_empty());

    assert!(
        matches!(
            again,
            Err(Error::Status {
                status: status::USER_EXISTS,
                ..
            })
        ),
        "{again:?}"
    );
    assert_eq!(looked_up.expect("SamrLookupNamesInDomain")[0].rid, rid);
    commented.expect("SamrSetInformationUser2 comment");
    named.expect("SamrSetInformationUser2 full name");
    controlled.expect("SamrSetInformationUser2 control");
    let information = information.expect("SamrQueryInformationUser2");
    assert_eq!(information.admin_comment.0.as_deref(), Some("ironmsrpc live test"));
    assert_eq!(information.full_name.0.as_deref(), Some("Test User"));
    assert_ne!(
        information.user_account_control & user_account_control::DONT_EXPIRE_PASSWORD,
        0
    );
    assert_eq!(information.user_name.0.as_deref(), Some(name.as_str()));
    assert_ne!(
        information.user_account_control & user_account_control::ACCOUNT_DISABLED,
        0
    );
    // A name nobody has is unknown.
    let gone = sam
        .lookup_names(&domain, &[&name])
        .await
        .expect("SamrLookupNamesInDomain");
    assert_eq!(gone[0].sid_type, sid_type::UNKNOWN, "{gone:?}");

    sam.close(&domain).await.expect("close the domain");
    sam.close(&server).await.expect("close the server");
    sam.into_rpc().close().await.unwrap();
}

/// Over the named pipe: a firewall may block the TCP port of samr.
#[tokio::test(flavor = "multi_thread")]
async fn finds_accounts() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    for level in LEVELS {
        find_accounts(&pipes, level).await;
    }
}

async fn find_accounts(pipes: &Pipes, level: AuthLevel) {
    fn sorted(rids: impl IntoIterator<Item = u32>) -> Vec<u32> {
        let mut rids: Vec<u32> = rids.into_iter().collect();
        rids.sort_unstable();
        rids
    }

    let sam = connect_samr(pipes, level).await;
    let server = sam
        .connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN)
        .await
        .expect("SamrConnect");
    let domains = sam.enumerate_domains(&server).await.expect("domains");
    let name = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
    let sid = sam.lookup_domain(&server, name).await.expect("lookup");
    let domain = sam
        .open_domain(&server, &sid, access::DOMAIN_LIST_ACCOUNTS)
        .await
        .expect("SamrOpenDomain");

    // The display information has the same users and groups as the enumerations, whatever the pages.
    let users = sam.display_users(&domain).read_all().await.expect("display users");
    assert!(
        users
            .iter()
            .all(|u| u.account_control & user_account_control::NORMAL_ACCOUNT != 0)
    );
    let normal = sam
        .enumerate_users(&domain, account::NORMAL_ACCOUNT)
        .await
        .expect("SamrEnumerateUsersInDomain");
    assert_eq!(
        sorted(users.iter().map(|u| u.rid)),
        sorted(normal.iter().map(|u| u.rid))
    );
    let shown = sam.display_groups(&domain).read_all().await.expect("display groups");
    let groups = sam
        .enumerate_groups(&domain)
        .await
        .expect("SamrEnumerateGroupsInDomain");
    assert_eq!(
        sorted(shown.iter().map(|g| g.rid)),
        sorted(groups.iter().map(|g| g.rid))
    );
    sam.close(&domain).await.expect("close the domain");
    sam.close(&server).await.expect("close the server");

    // By SID, by a part of the name, and in Builtin.
    let administrator_sid = sid.with_rid(RID_ADMINISTRATOR);
    let by_sid = sam
        .find_accounts(&administrator_sid.to_string(), AccountKinds::ALL, 100, None)
        .await
        .expect("by SID");
    assert!(by_sid.failures.is_empty(), "{by_sid:?}");
    let [administrator] = &by_sid.accounts[..] else {
        panic!("{by_sid:?}");
    };
    assert_eq!(
        (&administrator.sid, administrator.kind),
        (&administrator_sid, sid_type::USER)
    );
    assert!(administrator.is_disabled.is_some(), "{administrator:?}");
    let part: String = administrator.name.to_uppercase().chars().skip(1).collect();
    let by_name = sam
        .find_accounts(&format!(r"{name}\{part}"), AccountKinds::USERS, 100, None)
        .await
        .expect("by name");
    assert!(by_name.failures.is_empty(), "{by_name:?}");
    assert!(by_name.accounts.contains(administrator), "{by_name:?}");
    let aliases = sam
        .find_accounts(r"BUILTIN\", AccountKinds::ALIASES, 100, None)
        .await
        .expect("aliases");
    assert!(aliases.failures.is_empty(), "{aliases:?}");
    assert!(
        aliases
            .accounts
            .iter()
            .any(|a| a.sid.to_string() == "S-1-5-32-544" && a.description.is_some()),
        "{aliases:?}"
    );
    let first = sam.find_accounts("", AccountKinds::ALL, 1, None).await.expect("one");
    assert!(first.has_more, "{first:?}");

    // Everyone is of no domain of the server: with MS-LSAT only.
    let everyone = sam
        .find_accounts("S-1-1-0", AccountKinds::ALL, 100, None)
        .await
        .expect("without MS-LSAT");
    assert_eq!(everyone.failures.len(), 1, "{everyone:?}");
    let config = BindConfig::new(vec![LSARPC]).with_auth_level(level);
    let lsa = LsaClient::new(pipes.connect(ironmsrpc_lsa::PIPE, config).await.expect("bind lsarpc"));
    let everyone = sam
        .find_accounts("S-1-1-0", AccountKinds::ALL, 100, Some(&lsa))
        .await
        .expect("with MS-LSAT");
    assert!(everyone.failures.is_empty(), "{everyone:?}");
    let kinds: Vec<u32> = everyone.accounts.iter().map(|a| a.kind).collect();
    assert_eq!(kinds, [sid_type::WELL_KNOWN_GROUP]);
    lsa.into_rpc().close().await.unwrap();
    sam.into_rpc().close().await.unwrap();
}

/// The groups of the first administrator of a computer, whose name depends on the language, and of the user of the tests.
#[tokio::test(flavor = "multi_thread")]
async fn groups_of_accounts() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let sam = connect_samr(&pipes, AuthLevel::NONE).await;
    let config = BindConfig::new(vec![LSARPC]).with_auth_level(AuthLevel::NONE);
    let lsa = LsaClient::new(pipes.connect(ironmsrpc_lsa::PIPE, config).await.expect("lsarpc"));

    let access = access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN;
    let server = sam.connect(access).await.expect("SamrConnect");
    let domains = sam.enumerate_domains(&server).await.expect("the domains");
    let computer = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
    let sid = sam.lookup_domain(&server, computer).await.expect("its SID");
    let domain = sam
        .open_domain(&server, &sid, access::DOMAIN_LOOKUP)
        .await
        .expect("the domain");
    let named = sam.lookup_ids(&domain, &[RID_ADMINISTRATOR]).await.expect("the name");
    let name = format!(r"{computer}\{}", named.first().expect("a name").name);
    let account = sam
        .account_groups(&name)
        .await
        .expect("the groups")
        .expect("the account");
    assert_eq!(account.sid, sid.with_rid(RID_ADMINISTRATOR));
    let sids: Vec<String> = account.group_sids.iter().map(ToString::to_string).collect();
    for expected in ["S-1-5-32-544", "S-1-5-32-545", "S-1-5-114"] {
        assert!(sids.iter().any(|sid| sid == expected), "{expected} in {sids:?}");
    }

    // The user of the tests is of the domain, unless this is its controller.
    let identity = sam.logon_identity(&lsa).await.expect("the login");
    let (_, domain) = lsa.get_user_name().await.expect("the user");
    let is_local = domain.is_some_and(|d| d.eq_ignore_ascii_case(computer));
    assert_eq!(identity.is_some(), is_local);
}
