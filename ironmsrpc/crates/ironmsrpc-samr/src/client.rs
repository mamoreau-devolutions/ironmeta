//! The read-only samr calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax, RpcSid};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    Entry, EnumerationResponse, GroupMembership, LookedUp, OPNUM_CLOSE_HANDLE, OPNUM_CONNECT,
    OPNUM_ENUMERATE_ALIASES_IN_DOMAIN, OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER, OPNUM_ENUMERATE_GROUPS_IN_DOMAIN,
    OPNUM_ENUMERATE_USERS_IN_DOMAIN, OPNUM_GET_GROUPS_FOR_USER, OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER,
    OPNUM_LOOKUP_IDS_IN_DOMAIN, OPNUM_LOOKUP_NAMES_IN_DOMAIN, OPNUM_OPEN_DOMAIN, OPNUM_OPEN_USER, SAMR, connect_stub,
    enumerate_domains_stub, enumerate_stub, enumerate_users_stub, get_groups_for_user_response, handle_response,
    handle_stub, lookup_domain_response, lookup_domain_stub, lookup_ids_response, lookup_ids_stub,
    lookup_names_response, lookup_names_stub, open_domain_stub, open_user_stub, status,
};

/// How much an enumeration call asks for at once.
const PREFERRED_LENGTH: u32 = 0x1_0000;

/// A SAM client on a connection bound to [`SAMR`].
#[derive(Debug)]
pub struct SamClient<T: Transport> {
    rpc: RpcClient<T>,
}

/// Lookups succeed when only some of the entries are found; the missing ones say so in their type.
fn check_lookup(operation: &'static str, status: u32) -> Result<()> {
    match status {
        status::SOME_NOT_MAPPED | status::NONE_MAPPED => Ok(()),
        status => check(operation, status),
    }
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == status::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> SamClient<T> {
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
        let syntax = self.rpc.context(&SAMR)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&SAMR, opnum, None, &stub).await?))
    }

    /// `SamrConnect`.
    pub async fn connect(&self, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self.call(OPNUM_CONNECT, |s| connect_stub(s, desired_access)).await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("SamrConnect", status)?;
        Ok(handle)
    }

    /// `SamrCloseHandle`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CLOSE_HANDLE, |s| handle_stub(s, handle)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("SamrCloseHandle", status)
    }

    async fn enumerate(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl Fn(NdrSyntax, u32) -> EncodeResult<Vec<u8>>,
    ) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let mut context = 0;
        loop {
            let (syntax, response) = self.call(opnum, |s| stub(s, context)).await?;
            let response = EnumerationResponse::from_stub(syntax, &response)?;
            let progressed = !response.entries.is_empty();
            entries.extend(response.entries);
            match response.status {
                status::SUCCESS => return Ok(entries),
                status::MORE_ENTRIES if progressed => context = response.context,
                status => return Err(Error::Status { operation, status }),
            }
        }
    }

    /// `SamrEnumerateDomainsInSamServer`: the domain names (the account domain and `Builtin`).
    pub async fn enumerate_domains(&self, server: &ContextHandle) -> Result<Vec<String>> {
        let entries = self
            .enumerate(
                "SamrEnumerateDomainsInSamServer",
                OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
                |s, c| enumerate_domains_stub(s, server, c, PREFERRED_LENGTH),
            )
            .await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    /// `SamrLookupDomainInSamServer`: the SID of a domain.
    pub async fn lookup_domain(&self, server: &ContextHandle, name: &str) -> Result<RpcSid> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER, |s| {
                lookup_domain_stub(s, server, name)
            })
            .await?;
        let (sid, status) = lookup_domain_response(syntax, &stub)?;
        check("SamrLookupDomainInSamServer", status)?;
        sid.ok_or_else(|| Error::Protocol(String::from("SamrLookupDomainInSamServer returned no SID")))
    }

    /// `SamrOpenDomain`.
    pub async fn open_domain(
        &self,
        server: &ContextHandle,
        domain: &RpcSid,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_DOMAIN, |s| {
                open_domain_stub(s, server, desired_access, domain)
            })
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("SamrOpenDomain", status)?;
        Ok(handle)
    }

    /// `SamrEnumerateUsersInDomain`: RIDs and names of the user accounts matching `user_account_control`.
    pub async fn enumerate_users(&self, domain: &ContextHandle, user_account_control: u32) -> Result<Vec<Entry>> {
        self.enumerate("SamrEnumerateUsersInDomain", OPNUM_ENUMERATE_USERS_IN_DOMAIN, |s, c| {
            enumerate_users_stub(s, domain, c, user_account_control, PREFERRED_LENGTH)
        })
        .await
    }

    /// `SamrEnumerateGroupsInDomain`: RIDs and names of the domain's (global) groups.
    pub async fn enumerate_groups(&self, domain: &ContextHandle) -> Result<Vec<Entry>> {
        self.enumerate(
            "SamrEnumerateGroupsInDomain",
            OPNUM_ENUMERATE_GROUPS_IN_DOMAIN,
            |s, c| enumerate_stub(s, domain, c, PREFERRED_LENGTH),
        )
        .await
    }

    /// `SamrEnumerateAliasesInDomain`: RIDs and names of the domain's aliases (local groups).
    pub async fn enumerate_aliases(&self, domain: &ContextHandle) -> Result<Vec<Entry>> {
        self.enumerate(
            "SamrEnumerateAliasesInDomain",
            OPNUM_ENUMERATE_ALIASES_IN_DOMAIN,
            |s, c| enumerate_stub(s, domain, c, PREFERRED_LENGTH),
        )
        .await
    }

    /// `SamrLookupNamesInDomain`: a RID and type for each name (at most 1000), in order; names that are not
    /// found have [`sid_type::UNKNOWN`](crate::sid_type::UNKNOWN).
    pub async fn lookup_names(&self, domain: &ContextHandle, names: &[&str]) -> Result<Vec<LookedUp>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_NAMES_IN_DOMAIN, |s| lookup_names_stub(s, domain, names))
            .await?;
        let (found, status) = lookup_names_response(syntax, &stub, names)?;
        check_lookup("SamrLookupNamesInDomain", status)?;
        Ok(found)
    }

    /// `SamrLookupIdsInDomain`: a name and type for each RID (at most 1000), in order.
    pub async fn lookup_ids(&self, domain: &ContextHandle, rids: &[u32]) -> Result<Vec<LookedUp>> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_IDS_IN_DOMAIN, |s| lookup_ids_stub(s, domain, rids))
            .await?;
        let (found, status) = lookup_ids_response(syntax, &stub, rids)?;
        check_lookup("SamrLookupIdsInDomain", status)?;
        Ok(found)
    }

    /// `SamrOpenUser`.
    pub async fn open_user(&self, domain: &ContextHandle, rid: u32, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_USER, |s| open_user_stub(s, domain, desired_access, rid))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("SamrOpenUser", status)?;
        Ok(handle)
    }

    /// `SamrGetGroupsForUser`: the user's global group memberships (with [`USER_LIST_GROUPS`] access).
    ///
    /// [`USER_LIST_GROUPS`]: crate::access::USER_LIST_GROUPS
    pub async fn groups_for_user(&self, user: &ContextHandle) -> Result<Vec<GroupMembership>> {
        let (syntax, stub) = self.call(OPNUM_GET_GROUPS_FOR_USER, |s| handle_stub(s, user)).await?;
        let (groups, status) = get_groups_for_user_response(syntax, &stub)?;
        check("SamrGetGroupsForUser", status)?;
        Ok(groups)
    }
}
