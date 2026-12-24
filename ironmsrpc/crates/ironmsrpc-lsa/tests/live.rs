//! Live tests against a Windows server over the `lsarpc` named pipe; the only rights they change are those of
//! a SID of no real domain. They do nothing unless `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER`
//! (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, and change rights only if
//! `IRONMSRPC_TEST_CREATE_ACCOUNTS` is 1 too. The `lab` module has the variables of a gateway.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use ironmsrpc_lsa::{
    LSARPC, LsaClient, OPNUM_LOOKUP_NAMES, PIPE, PolicyInformation, RpcSid, access, information_class, lookup_level,
    lookup_names_response, lookup_names_stub, sid_type, status, system_access,
};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::pdu::AuthLevel;
use ironmsrpc_tokio::{Error, PipeTransport};
use lab::{Lab, Pipes};

/// An lsarpc client over its pipe.
async fn connect(pipes: &Pipes, level: AuthLevel) -> LsaClient<PipeTransport> {
    let config = BindConfig::new(vec![LSARPC]).with_auth_level(level);
    LsaClient::new(pipes.connect(PIPE, config).await.expect("bind lsarpc"))
}

/// Without RPC authentication, which SMB makes up for, and with it.
#[tokio::test(flavor = "multi_thread")]
async fn policy_and_lookups() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let account = lab.user.rsplit('\\').next().unwrap();
    for package in Lab::packages() {
        let pipes = lab.pipes(package).await.expect("IPC$");
        for level in [AuthLevel::NONE, AuthLevel::PKT_PRIVACY] {
            read_policy(connect(&pipes, level).await, account.to_owned()).await;
        }
    }
}

async fn read_policy(lsa: LsaClient<PipeTransport>, account: String) {
    let (name, _domain) = lsa.get_user_name().await.expect("LsarGetUserName");
    assert!(name.eq_ignore_ascii_case(&account), "{name}");

    let policy = lsa
        .open_policy(access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES)
        .await
        .expect("LsarOpenPolicy2");
    let PolicyInformation::AccountDomain(account_domain) = lsa
        .query_information(&policy, information_class::ACCOUNT_DOMAIN)
        .await
        .expect("account domain")
    else {
        panic!("not the account domain");
    };
    let domain_sid = account_domain.sid.expect("the account domain's SID");
    assert!(domain_sid.to_string().starts_with("S-1-5-21-"));

    // A request of many fragments streamed as it is marshaled (as an `[in]` pipe would be), and its response
    // read fragment by fragment: the same as the whole call.
    let many: Vec<&str> = std::iter::repeat_n(account.as_str(), 500).collect();
    let syntax = lsa.rpc().context(&LSARPC).unwrap().syntax;
    let stub = lookup_names_stub(syntax, &policy, &many, 1).unwrap();
    assert!(stub.len() > 3 * usize::from(lsa.rpc().association().max_xmit_frag()));
    let whole = lsa
        .rpc()
        .call(&LSARPC, OPNUM_LOOKUP_NAMES, None, &stub)
        .await
        .expect("whole");
    let mut call = lsa.rpc().start_call(&LSARPC, OPNUM_LOOKUP_NAMES, None).await.unwrap();
    let (head, tail) = stub.split_at(stub.len() / 8 * 4);
    for piece in head.chunks(1000) {
        call.send(piece).await.unwrap();
    }
    let mut response = call.finish(tail).unwrap();
    let mut streamed = Vec::new();
    let mut parts = 0;
    while let Some(part) = response.next().await.expect("streamed LsarLookupNames") {
        streamed.extend_from_slice(&part);
        parts += 1;
    }
    drop(response);
    assert!(parts > 1, "{parts} response fragments");
    assert_eq!(streamed, whole);
    let (translations, _) = lookup_names_response(syntax, &streamed, &many).unwrap();
    assert_eq!(translations.len(), 500);
    let primary = lsa
        .query_information(&policy, information_class::PRIMARY_DOMAIN)
        .await
        .expect("primary domain");
    assert!(matches!(primary, PolicyInformation::PrimaryDomain(_)));

    // The caller, a well-known group and an unknown name.
    let names = [account.as_str(), "Everyone", "no-such-account-ironmsrpc"];
    let translations = lsa
        .lookup_names(&policy, &names, lookup_level::WKSTA)
        .await
        .expect("LsarLookupNames");
    assert_eq!(translations.len(), 3);
    assert_eq!(translations[0].sid_type, sid_type::USER, "{translations:?}");
    assert_eq!(translations[1].sid.as_ref().unwrap().to_string(), "S-1-1-0");
    assert!(!translations[2].is_mapped());

    // Back again, with the domain's administrator.
    let caller = translations[0].sid.clone().unwrap();
    let sids = [caller, domain_sid.with_rid(500), RpcSid::new(5, vec![32, 544])];
    let names_v1 = lsa
        .lookup_sids(&policy, &sids, lookup_level::WKSTA)
        .await
        .expect("LsarLookupSids");
    assert!(names_v1[0].name.eq_ignore_ascii_case(&account), "{names_v1:?}");
    assert_eq!(names_v1[1].sid_type, sid_type::USER);
    assert_eq!(names_v1[2].sid_type, sid_type::ALIAS);
    assert_eq!(names_v1[2].name, "Administrators");

    // The same through LsarLookupNames3 and LsarLookupSids2, with whole SIDs.
    let names = [account.as_str(), "BUILTIN\\Administrators"];
    let translations = lsa
        .lookup_names3(&policy, &names, lookup_level::WKSTA)
        .await
        .expect("LsarLookupNames3");
    assert_eq!(translations[0].sid, Some(sids[0].clone()));
    assert_eq!(translations[1].sid.as_ref().unwrap().to_string(), "S-1-5-32-544");
    let back = lsa
        .lookup_sids2(&policy, &sids, lookup_level::WKSTA)
        .await
        .expect("LsarLookupSids2");
    assert_eq!(back, names_v1);

    // Administrators (S-1-5-32-544) hold SeBackupPrivilege everywhere; nobody holds SeCreateTokenPrivilege.
    let administrators = RpcSid::new(5, vec![32, 544]);
    let holders = lsa
        .accounts_with_right(&policy, "SeBackupPrivilege")
        .await
        .expect("LsarEnumerateAccountsWithUserRight");
    assert!(holders.contains(&administrators), "{holders:?}");
    let none = lsa
        .accounts_with_right(&policy, "SeCreateTokenPrivilege")
        .await
        .expect("a right nobody holds");
    assert!(none.is_empty(), "{none:?}");
    let unknown = lsa.accounts_with_right(&policy, "SeNoSuchRightIronmsrpc").await;
    assert!(
        matches!(
            unknown,
            Err(Error::Status {
                status: status::NO_SUCH_PRIVILEGE,
                ..
            })
        ),
        "{unknown:?}"
    );
    let rights = lsa
        .account_rights(&policy, &administrators)
        .await
        .expect("LsarEnumerateAccountRights");
    assert!(rights.iter().any(|r| r == "SeBackupPrivilege"), "{rights:?}");

    let accounts = lsa.accounts(&policy).await.expect("LsarEnumerateAccounts");
    assert!(accounts.contains(&administrators), "{accounts:?}");
    // The lab may have no trusts: check the call, and the fields of any trust it returns.
    let trusts = lsa
        .trusted_domains(&policy)
        .await
        .expect("LsarEnumerateTrustedDomainsEx");
    assert!(
        trusts.iter().all(|t| t.flat_name.0.is_some() && t.sid.is_some()),
        "{trusts:?}"
    );

    lsa.close(&policy).await.expect("LsarClose");
    lsa.into_rpc().close().await.unwrap();
}

/// Rights and an account object of a SID of no real domain.
#[tokio::test(flavor = "multi_thread")]
async fn rights_of_nobody() {
    // It creates an account, so the variables of the lab alone are not enough.
    if lab::env("IRONMSRPC_TEST_CREATE_ACCOUNTS").as_deref() != Some("1") {
        return;
    }
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let lsa = connect(&pipes, AuthLevel::NONE).await;
    let policy = lsa
        .open_policy(
            access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES | access::POLICY_CREATE_ACCOUNT,
        )
        .await
        .expect("LsarOpenPolicy2");

    // Rights given to, and taken from, a SID of a domain that does not exist: no real account is affected.
    let nobody = RpcSid::new(5, vec![21, 1, 2, std::process::id(), 1000]);
    let added = lsa
        .add_account_rights(&policy, &nobody, &["SeBatchLogonRight", "SeChangeNotifyPrivilege"])
        .await;
    let granted = lsa.account_rights(&policy, &nobody).await;
    let removed_one = lsa
        .remove_account_rights(&policy, &nobody, false, &["SeBatchLogonRight"])
        .await;
    let remaining = lsa.account_rights(&policy, &nobody).await;
    lsa.remove_account_rights(&policy, &nobody, true, &[])
        .await
        .expect("LsarRemoveAccountRights all");
    added.expect("LsarAddAccountRights");
    let mut granted = granted.expect("rights granted");
    granted.sort();
    assert_eq!(granted, ["SeBatchLogonRight", "SeChangeNotifyPrivilege"]);
    removed_one.expect("LsarRemoveAccountRights");
    assert_eq!(remaining.expect("rights remaining"), ["SeChangeNotifyPrivilege"]);
    let none = lsa.account_rights(&policy, &nobody).await.expect("rights after");
    assert!(none.is_empty(), "{none:?}");

    // The same SID's account object: created, given a logon right and a privilege, read back, deleted.
    let shutdown = lsa
        .privilege_value(&policy, "SeShutdownPrivilege")
        .await
        .expect("LsarLookupPrivilegeValue");
    assert_eq!(
        lsa.privilege_name(&policy, shutdown)
            .await
            .expect("LsarLookupPrivilegeName"),
        "SeShutdownPrivilege"
    );
    let no_such = lsa.privilege_value(&policy, "SeNoSuchPrivilege").await;
    assert!(
        matches!(
            no_such,
            Err(Error::Status {
                status: status::NO_SUCH_PRIVILEGE,
                ..
            })
        ),
        "{no_such:?}"
    );
    let account = lsa
        .create_account(
            &policy,
            &nobody,
            access::ACCOUNT_VIEW | access::ACCOUNT_ADJUST_SYSTEM_ACCESS | access::DELETE,
        )
        .await
        .expect("LsarCreateAccount");
    let set = lsa
        .set_system_access(&account, system_access::BATCH | system_access::DENY_NETWORK)
        .await;
    let added = lsa.add_account_rights(&policy, &nobody, &["SeShutdownPrivilege"]).await;
    let read_access = lsa.system_access(&account).await;
    let privileges = lsa.account_privileges(&account).await;
    lsa.delete_object(&account).await.expect("LsarDeleteObject");
    let reopened = lsa.open_account(&policy, &nobody, access::ACCOUNT_VIEW).await;
    set.expect("LsarSetSystemAccessAccount");
    added.expect("LsarAddAccountRights privilege");
    assert_eq!(
        read_access.expect("LsarGetSystemAccessAccount"),
        system_access::BATCH | system_access::DENY_NETWORK
    );
    let privileges = privileges.expect("LsarEnumeratePrivilegesAccount");
    assert_eq!(privileges.iter().map(|p| p.luid).collect::<Vec<_>>(), [shutdown]);
    assert!(
        matches!(
            reopened,
            Err(Error::Status {
                status: status::OBJECT_NAME_NOT_FOUND,
                ..
            })
        ),
        "{reopened:?}"
    );

    lsa.close(&policy).await.expect("LsarClose");
    lsa.into_rpc().close().await.unwrap();
}
