//! Live tests against a Windows server over the `samr` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. One
//! creates a disabled account `irt<pid>` in the server's account domain (the domain, on a domain controller) and
//! deletes it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_samr::{
    AliasInfoUpdate, DomainInfoBuffer, PIPE, RID_ADMINISTRATOR, RID_DOMAIN_USERS, RpcUnicodeString, SAMR, SamClient,
    UserInfoUpdate, access, account, domain_information_class, rid, se_group, sid_type, status, user_account_control,
};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{Error, PipeTransport, RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// A samr client over the `samr` pipe of the configured server, and the configured user name.
async fn connect() -> Option<(SamClient<PipeTransport>, String)> {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return None;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user.clone(), password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = Binder::new(BindConfig::new(vec![SAMR])).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind samr");
    Some((SamClient::new(rpc), user))
}

#[tokio::test(flavor = "multi_thread")]
async fn domains_and_users() {
    let Some((sam, _)) = connect().await else {
        return;
    };
    assert!(sam.rpc().session_key().is_some(), "the session key of SMB");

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

#[tokio::test(flavor = "multi_thread")]
async fn create_and_delete_a_user() {
    let Some((sam, _)) = connect().await else {
        return;
    };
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
    // A name nobody has maps to nothing.
    let gone = sam
        .lookup_names(&domain, &[&name])
        .await
        .expect("SamrLookupNamesInDomain");
    assert!(gone.is_empty(), "{gone:?}");

    sam.close(&domain).await.expect("close the domain");
    sam.close(&server).await.expect("close the server");
    sam.into_rpc().close().await.unwrap();
}
