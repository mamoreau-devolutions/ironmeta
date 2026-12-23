//! The lsarpc calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax, RpcSid};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport, check_entries};

use crate::stubs::{
    LSARPC, Luid, LuidAndAttributes, OPNUM_ADD_ACCOUNT_RIGHTS, OPNUM_CLOSE, OPNUM_CREATE_ACCOUNT, OPNUM_DELETE_OBJECT,
    OPNUM_ENUMERATE_ACCOUNT_RIGHTS, OPNUM_ENUMERATE_ACCOUNTS, OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT,
    OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT, OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX, OPNUM_GET_SYSTEM_ACCESS_ACCOUNT,
    OPNUM_GET_USER_NAME, OPNUM_LOOKUP_NAMES, OPNUM_LOOKUP_NAMES3, OPNUM_LOOKUP_PRIVILEGE_NAME,
    OPNUM_LOOKUP_PRIVILEGE_VALUE, OPNUM_LOOKUP_SIDS, OPNUM_LOOKUP_SIDS2, OPNUM_OPEN_ACCOUNT, OPNUM_OPEN_POLICY2,
    OPNUM_QUERY_INFORMATION_POLICY, OPNUM_REMOVE_ACCOUNT_RIGHTS, OPNUM_SET_SYSTEM_ACCESS_ACCOUNT, PolicyInformation,
    Translation, TrustedDomainInformationEx, account_stub, add_account_rights_stub, enumerate_account_rights_response,
    enumerate_account_rights_stub, enumerate_accounts_response, enumerate_accounts_with_user_right_response,
    enumerate_accounts_with_user_right_stub, enumerate_privileges_account_response, enumerate_stub,
    enumerate_trusted_domains_ex_response, get_user_name_response, get_user_name_stub, handle_response, handle_stub,
    lookup_names_response, lookup_names_stub, lookup_names3_response, lookup_names3_stub,
    lookup_privilege_name_response, lookup_privilege_name_stub, lookup_privilege_value_response,
    lookup_privilege_value_stub, lookup_sids_response, lookup_sids_stub, lookup_sids2_response, lookup_sids2_stub,
    number_response, open_policy2_stub, query_information_policy_response, query_information_policy_stub,
    remove_account_rights_stub, set_system_access_account_stub, status, status_response,
};

/// An LSA client on a connection bound to [`LSARPC`].
#[derive(Debug)]
pub struct LsaClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == status::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

/// Lookups succeed when only some of the entries are translated.
fn check_lookup(operation: &'static str, status: u32) -> Result<()> {
    match status {
        status::SOME_NOT_MAPPED | status::NONE_MAPPED => Ok(()),
        status => check(operation, status),
    }
}

impl<T: Transport> LsaClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&LSARPC)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&LSARPC, opnum, None, &stub).await?))
    }

    /// `LsarOpenPolicy2`.
    pub async fn open_policy(&self, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_POLICY2, |s| open_policy2_stub(s, desired_access))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("LsarOpenPolicy2", status)?;
        Ok(handle)
    }

    /// `LsarClose`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CLOSE, |s| handle_stub(s, handle)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("LsarClose", status)
    }

    /// `LsarQueryInformationPolicy` for one of the [`information_class`](crate::information_class) values.
    pub async fn query_information(&self, policy: &ContextHandle, information_class: u16) -> Result<PolicyInformation> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_INFORMATION_POLICY, |s| {
                query_information_policy_stub(s, policy, information_class)
            })
            .await?;
        let (information, status) = query_information_policy_response(syntax, &stub)?;
        check("LsarQueryInformationPolicy", status)?;
        information.ok_or_else(|| Error::Protocol(String::from("LsarQueryInformationPolicy returned nothing")))
    }

    /// `LsarLookupNames`: a translation for each name (`name` or `DOMAIN\name`), in order.
    pub async fn lookup_names(&self, policy: &ContextHandle, names: &[&str], level: u16) -> Result<Vec<Translation>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_NAMES, |s| lookup_names_stub(s, policy, names, level))
            .await?;
        let (translations, status) = lookup_names_response(syntax, &stub, names)?;
        check_lookup("LsarLookupNames", status)?;
        Ok(translations)
    }

    /// `LsarLookupSids`: a translation for each SID, in order.
    pub async fn lookup_sids(&self, policy: &ContextHandle, sids: &[RpcSid], level: u16) -> Result<Vec<Translation>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_SIDS, |s| lookup_sids_stub(s, policy, sids, level))
            .await?;
        let (translations, status) = lookup_sids_response(syntax, &stub, sids)?;
        check_lookup("LsarLookupSids", status)?;
        Ok(translations)
    }

    /// `LsarGetUserName`: the caller's user name and domain name, as the server sees them.
    pub async fn get_user_name(&self) -> Result<(String, Option<String>)> {
        let (syntax, stub) = self.call(OPNUM_GET_USER_NAME, get_user_name_stub).await?;
        let (user, domain, status) = get_user_name_response(syntax, &stub)?;
        check("LsarGetUserName", status)?;
        Ok((user, domain))
    }

    /// `LsarLookupNames3`: like [`lookup_names`](Self::lookup_names), with the whole SIDs from the server
    /// (also those outside the referenced domains, such as forest lookups at [`lookup_level::GC`]).
    ///
    /// [`lookup_level::GC`]: crate::lookup_level::GC
    pub async fn lookup_names3(&self, policy: &ContextHandle, names: &[&str], level: u16) -> Result<Vec<Translation>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_NAMES3, |s| lookup_names3_stub(s, policy, names, level))
            .await?;
        let (translations, status) = lookup_names3_response(syntax, &stub, names)?;
        check_lookup("LsarLookupNames3", status)?;
        Ok(translations)
    }

    /// `LsarLookupSids2`: like [`lookup_sids`](Self::lookup_sids), with `LSA_CLIENT_REVISION_2`.
    pub async fn lookup_sids2(&self, policy: &ContextHandle, sids: &[RpcSid], level: u16) -> Result<Vec<Translation>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_SIDS2, |s| lookup_sids2_stub(s, policy, sids, level))
            .await?;
        let (translations, status) = lookup_sids2_response(syntax, &stub, sids)?;
        check_lookup("LsarLookupSids2", status)?;
        Ok(translations)
    }

    /// `LsarEnumerateAccountsWithUserRight`: the accounts that hold the privilege or logon right `right`
    /// (empty when none does), with [`POLICY_VIEW_LOCAL_INFORMATION`] and [`POLICY_LOOKUP_NAMES`] access.
    ///
    /// [`POLICY_VIEW_LOCAL_INFORMATION`]: crate::access::POLICY_VIEW_LOCAL_INFORMATION
    /// [`POLICY_LOOKUP_NAMES`]: crate::access::POLICY_LOOKUP_NAMES
    pub async fn accounts_with_right(&self, policy: &ContextHandle, right: &str) -> Result<Vec<RpcSid>> {
        let (syntax, stub) = self
            .call(OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT, |s| {
                enumerate_accounts_with_user_right_stub(s, policy, right)
            })
            .await?;
        let (sids, status) = enumerate_accounts_with_user_right_response(syntax, &stub)?;
        if status == status::NO_MORE_ENTRIES {
            return Ok(Vec::new());
        }
        check("LsarEnumerateAccountsWithUserRight", status)?;
        Ok(sids)
    }

    /// `LsarEnumerateAccountRights`: the privileges and logon rights given to `sid` itself (not through its
    /// groups); empty when it has none.
    pub async fn account_rights(&self, policy: &ContextHandle, sid: &RpcSid) -> Result<Vec<String>> {
        let (syntax, stub) = self
            .call(OPNUM_ENUMERATE_ACCOUNT_RIGHTS, |s| {
                enumerate_account_rights_stub(s, policy, sid)
            })
            .await?;
        let (rights, status) = enumerate_account_rights_response(syntax, &stub)?;
        if status == status::OBJECT_NAME_NOT_FOUND {
            return Ok(Vec::new());
        }
        check("LsarEnumerateAccountRights", status)?;
        Ok(rights)
    }

    /// Runs an LSA enumeration until `STATUS_NO_MORE_ENTRIES`.
    async fn enumerate<E>(
        &self,
        operation: &'static str,
        opnum: u16,
        policy: &ContextHandle,
        response: impl Fn(NdrSyntax, &[u8]) -> ironmsrpc_core::DecodeResult<(u32, Vec<E>, u32)>,
    ) -> Result<Vec<E>> {
        let mut entries = Vec::new();
        let mut context = 0;
        loop {
            let (syntax, stub) = self
                .call(opnum, |s| enumerate_stub(s, policy, context, 0x1_0000))
                .await?;
            let (next, page, status) = response(syntax, &stub)?;
            // A server that repeats a page would be asked for ever.
            let progressed = !page.is_empty() && next != context;
            entries.extend(page);
            check_entries(operation, entries.len())?;
            match status {
                status::NO_MORE_ENTRIES => return Ok(entries),
                status::SUCCESS | status::MORE_ENTRIES if progressed => context = next,
                status::SUCCESS => return Ok(entries),
                status => return Err(Error::Status { operation, status }),
            }
        }
    }

    /// `LsarEnumerateAccounts`: the SIDs of every account object (those given privileges or rights), with
    /// [`POLICY_VIEW_LOCAL_INFORMATION`](crate::access::POLICY_VIEW_LOCAL_INFORMATION) access.
    pub async fn accounts(&self, policy: &ContextHandle) -> Result<Vec<RpcSid>> {
        self.enumerate(
            "LsarEnumerateAccounts",
            OPNUM_ENUMERATE_ACCOUNTS,
            policy,
            enumerate_accounts_response,
        )
        .await
    }

    /// `LsarEnumerateTrustedDomainsEx`: the domains this one trusts or is trusted by, with
    /// [`POLICY_VIEW_LOCAL_INFORMATION`](crate::access::POLICY_VIEW_LOCAL_INFORMATION) access.
    pub async fn trusted_domains(&self, policy: &ContextHandle) -> Result<Vec<TrustedDomainInformationEx>> {
        self.enumerate(
            "LsarEnumerateTrustedDomainsEx",
            OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX,
            policy,
            enumerate_trusted_domains_ex_response,
        )
        .await
    }

    /// `LsarAddAccountRights`: grants privileges and logon rights (such as `SeBatchLogonRight`) to `sid`,
    /// creating its account object, with [`POLICY_CREATE_ACCOUNT`](crate::access::POLICY_CREATE_ACCOUNT)
    /// access.
    pub async fn add_account_rights(&self, policy: &ContextHandle, sid: &RpcSid, rights: &[&str]) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_ADD_ACCOUNT_RIGHTS, |s| {
                add_account_rights_stub(s, policy, sid, rights)
            })
            .await?;
        check("LsarAddAccountRights", status_response(syntax, &stub)?)
    }

    /// `LsarRemoveAccountRights`: takes `rights` from `sid`; with `all`, takes every right and deletes the
    /// account object.
    pub async fn remove_account_rights(
        &self,
        policy: &ContextHandle,
        sid: &RpcSid,
        all: bool,
        rights: &[&str],
    ) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_REMOVE_ACCOUNT_RIGHTS, |s| {
                remove_account_rights_stub(s, policy, sid, all, rights)
            })
            .await?;
        check("LsarRemoveAccountRights", status_response(syntax, &stub)?)
    }

    /// `LsarCreateAccount` (with [`POLICY_CREATE_ACCOUNT`](crate::access::POLICY_CREATE_ACCOUNT) on the
    /// policy): an account object for `sid`, which holds its privileges and logon rights.
    pub async fn create_account(
        &self,
        policy: &ContextHandle,
        sid: &RpcSid,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        self.account("LsarCreateAccount", OPNUM_CREATE_ACCOUNT, policy, sid, desired_access)
            .await
    }

    /// `LsarOpenAccount`: the account object of `sid` (`STATUS_OBJECT_NAME_NOT_FOUND` when it holds nothing).
    pub async fn open_account(
        &self,
        policy: &ContextHandle,
        sid: &RpcSid,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        self.account("LsarOpenAccount", OPNUM_OPEN_ACCOUNT, policy, sid, desired_access)
            .await
    }

    async fn account(
        &self,
        operation: &'static str,
        opnum: u16,
        policy: &ContextHandle,
        sid: &RpcSid,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(opnum, |s| account_stub(s, policy, sid, desired_access))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check(operation, status)?;
        Ok(handle)
    }

    /// `LsarEnumeratePrivilegesAccount` (with [`ACCOUNT_VIEW`](crate::access::ACCOUNT_VIEW)): the account's
    /// privileges, by LUID.
    pub async fn account_privileges(&self, account: &ContextHandle) -> Result<Vec<LuidAndAttributes>> {
        let (syntax, stub) = self
            .call(OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT, |s| handle_stub(s, account))
            .await?;
        let (set, status) = enumerate_privileges_account_response(syntax, &stub)?;
        check("LsarEnumeratePrivilegesAccount", status)?;
        Ok(set.map(|set| set.privileges).unwrap_or_default())
    }

    /// `LsarGetSystemAccessAccount` (with [`ACCOUNT_VIEW`](crate::access::ACCOUNT_VIEW)): the account's
    /// [`system_access`](crate::system_access) bits.
    pub async fn system_access(&self, account: &ContextHandle) -> Result<u32> {
        let (syntax, stub) = self
            .call(OPNUM_GET_SYSTEM_ACCESS_ACCOUNT, |s| handle_stub(s, account))
            .await?;
        let (access, status) = number_response(syntax, &stub)?;
        check("LsarGetSystemAccessAccount", status)?;
        Ok(access)
    }

    /// `LsarSetSystemAccessAccount` (with
    /// [`ACCOUNT_ADJUST_SYSTEM_ACCESS`](crate::access::ACCOUNT_ADJUST_SYSTEM_ACCESS)): replaces the account's
    /// logon rights.
    pub async fn set_system_access(&self, account: &ContextHandle, system_access: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_SYSTEM_ACCESS_ACCOUNT, |s| {
                set_system_access_account_stub(s, account, system_access)
            })
            .await?;
        check("LsarSetSystemAccessAccount", status_response(syntax, &stub)?)
    }

    /// `LsarDeleteObject` (with [`DELETE`](crate::access::DELETE)): deletes the account object, with its
    /// privileges and rights, and closes its handle.
    pub async fn delete_object(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE_OBJECT, |s| handle_stub(s, handle)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("LsarDeleteObject", status)
    }

    /// `LsarLookupPrivilegeValue`: the LUID of a privilege on this server (`SeShutdownPrivilege`, ...).
    pub async fn privilege_value(&self, policy: &ContextHandle, name: &str) -> Result<Luid> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_PRIVILEGE_VALUE, |s| {
                lookup_privilege_value_stub(s, policy, name)
            })
            .await?;
        let (luid, status) = lookup_privilege_value_response(syntax, &stub)?;
        check("LsarLookupPrivilegeValue", status)?;
        Ok(luid)
    }

    /// `LsarLookupPrivilegeName`: the name of a privilege's LUID.
    pub async fn privilege_name(&self, policy: &ContextHandle, luid: Luid) -> Result<String> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_PRIVILEGE_NAME, |s| {
                lookup_privilege_name_stub(s, policy, luid)
            })
            .await?;
        let (name, status) = lookup_privilege_name_response(syntax, &stub)?;
        check("LsarLookupPrivilegeName", status)?;
        Ok(name.and_then(|n| n.0).unwrap_or_default())
    }
}
