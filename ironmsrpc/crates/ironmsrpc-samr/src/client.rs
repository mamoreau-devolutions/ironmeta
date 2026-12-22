//! The samr calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax, RpcSid};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::password::{EncryptedPassword, UserPassword};
use crate::stubs::{
    AliasGeneralInformation, AliasInfoBuffer, AliasInfoUpdate, DomainInfoBuffer, Entry, EnumerationResponse,
    GroupGeneralInformation, GroupInfoBuffer, GroupMembership, LookedUp, MAX_LOOKUP, OPNUM_ADD_MEMBER_TO_ALIAS,
    OPNUM_ADD_MEMBER_TO_GROUP, OPNUM_CLOSE_HANDLE, OPNUM_CONNECT, OPNUM_CREATE_ALIAS_IN_DOMAIN,
    OPNUM_CREATE_GROUP_IN_DOMAIN, OPNUM_CREATE_USER2_IN_DOMAIN, OPNUM_DELETE_ALIAS, OPNUM_DELETE_GROUP,
    OPNUM_DELETE_USER, OPNUM_ENUMERATE_ALIASES_IN_DOMAIN, OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
    OPNUM_ENUMERATE_GROUPS_IN_DOMAIN, OPNUM_ENUMERATE_USERS_IN_DOMAIN, OPNUM_GET_ALIAS_MEMBERSHIP,
    OPNUM_GET_GROUPS_FOR_USER, OPNUM_GET_MEMBERS_IN_ALIAS, OPNUM_GET_MEMBERS_IN_GROUP,
    OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER, OPNUM_LOOKUP_IDS_IN_DOMAIN, OPNUM_LOOKUP_NAMES_IN_DOMAIN, OPNUM_OPEN_ALIAS,
    OPNUM_OPEN_DOMAIN, OPNUM_OPEN_GROUP, OPNUM_OPEN_USER, OPNUM_QUERY_INFORMATION_ALIAS,
    OPNUM_QUERY_INFORMATION_DOMAIN2, OPNUM_QUERY_INFORMATION_GROUP, OPNUM_QUERY_INFORMATION_USER2,
    OPNUM_REMOVE_MEMBER_FROM_ALIAS, OPNUM_REMOVE_MEMBER_FROM_GROUP, OPNUM_SET_INFORMATION_ALIAS,
    OPNUM_SET_INFORMATION_USER2, SAMR, UserAllInformation, UserInfoUpdate, add_member_to_group_stub, alias_member_stub,
    connect_stub, create_alias_response, create_alias_stub, create_user2_response, create_user2_stub,
    enumerate_domains_stub, enumerate_stub, enumerate_users_stub, get_alias_membership_response,
    get_alias_membership_stub, get_groups_for_user_response, get_members_in_alias_response,
    get_members_in_group_response, handle_response, handle_stub, lookup_domain_response, lookup_domain_stub,
    lookup_ids_response, lookup_ids_stub, lookup_names_response, lookup_names_stub, open_account_stub,
    open_domain_stub, open_user_stub, query_general_information_stub, query_information_alias_response,
    query_information_domain2_response, query_information_domain2_stub, query_information_group_response,
    query_information_user2_response, query_information_user2_stub, remove_member_from_group_stub,
    set_information_alias_stub, set_information_user2_stub, status, status_response,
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
                // Without a new context, the server would send the same page for ever.
                status::MORE_ENTRIES if progressed && response.context != context => context = response.context,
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

    /// `SamrLookupNamesInDomain`: a RID and type for each name, in order; names that are not
    /// found have [`sid_type::UNKNOWN`](crate::sid_type::UNKNOWN).
    pub async fn lookup_names(&self, domain: &ContextHandle, names: &[&str]) -> Result<Vec<LookedUp>> {
        let mut all = Vec::with_capacity(names.len());
        for names in names.chunks(MAX_LOOKUP) {
            let (syntax, stub) = self
                .call(OPNUM_LOOKUP_NAMES_IN_DOMAIN, |s| lookup_names_stub(s, domain, names))
                .await?;
            let (found, status) = lookup_names_response(syntax, &stub, names)?;
            check_lookup("SamrLookupNamesInDomain", status)?;
            all.extend(found);
        }
        Ok(all)
    }

    /// `SamrLookupIdsInDomain`: a name and type for each RID, in order.
    pub async fn lookup_ids(&self, domain: &ContextHandle, rids: &[u32]) -> Result<Vec<LookedUp>> {
        let mut all = Vec::with_capacity(rids.len());
        for rids in rids.chunks(MAX_LOOKUP) {
            let (syntax, stub) = self
                .call(OPNUM_LOOKUP_IDS_IN_DOMAIN, |s| lookup_ids_stub(s, domain, rids))
                .await?;
            let (found, status) = lookup_ids_response(syntax, &stub, rids)?;
            check_lookup("SamrLookupIdsInDomain", status)?;
            all.extend(found);
        }
        Ok(all)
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

    async fn open_account(
        &self,
        operation: &'static str,
        opnum: u16,
        domain: &ContextHandle,
        rid: u32,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(opnum, |s| open_account_stub(s, domain, desired_access, rid))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check(operation, status)?;
        Ok(handle)
    }

    /// `SamrOpenGroup`.
    pub async fn open_group(&self, domain: &ContextHandle, rid: u32, desired_access: u32) -> Result<ContextHandle> {
        self.open_account("SamrOpenGroup", OPNUM_OPEN_GROUP, domain, rid, desired_access)
            .await
    }

    /// `SamrOpenAlias`.
    pub async fn open_alias(&self, domain: &ContextHandle, rid: u32, desired_access: u32) -> Result<ContextHandle> {
        self.open_account("SamrOpenAlias", OPNUM_OPEN_ALIAS, domain, rid, desired_access)
            .await
    }

    /// `SamrGetMembersInGroup`: the RIDs (in the group's domain) of the group's members, with
    /// [`GROUP_LIST_MEMBERS`] access.
    ///
    /// [`GROUP_LIST_MEMBERS`]: crate::access::GROUP_LIST_MEMBERS
    pub async fn group_members(&self, group: &ContextHandle) -> Result<Vec<GroupMembership>> {
        let (syntax, stub) = self.call(OPNUM_GET_MEMBERS_IN_GROUP, |s| handle_stub(s, group)).await?;
        let (members, status) = get_members_in_group_response(syntax, &stub)?;
        check("SamrGetMembersInGroup", status)?;
        Ok(members)
    }

    /// `SamrGetMembersInAlias`: the SIDs of the alias's members, which can be from any domain, with
    /// [`ALIAS_LIST_MEMBERS`] access.
    ///
    /// [`ALIAS_LIST_MEMBERS`]: crate::access::ALIAS_LIST_MEMBERS
    pub async fn alias_members(&self, alias: &ContextHandle) -> Result<Vec<RpcSid>> {
        let (syntax, stub) = self.call(OPNUM_GET_MEMBERS_IN_ALIAS, |s| handle_stub(s, alias)).await?;
        let (members, status) = get_members_in_alias_response(syntax, &stub)?;
        check("SamrGetMembersInAlias", status)?;
        Ok(members)
    }

    /// `SamrGetAliasMembership`: the RIDs of the aliases of `domain` that directly hold any of `sids`, with
    /// [`DOMAIN_GET_ALIAS_MEMBERSHIP`] access.
    ///
    /// [`DOMAIN_GET_ALIAS_MEMBERSHIP`]: crate::access::DOMAIN_GET_ALIAS_MEMBERSHIP
    pub async fn alias_membership(&self, domain: &ContextHandle, sids: &[RpcSid]) -> Result<Vec<u32>> {
        let (syntax, stub) = self
            .call(OPNUM_GET_ALIAS_MEMBERSHIP, |s| {
                get_alias_membership_stub(s, domain, sids)
            })
            .await?;
        let (aliases, status) = get_alias_membership_response(syntax, &stub)?;
        check("SamrGetAliasMembership", status)?;
        Ok(aliases)
    }

    /// `SamrQueryInformationUser2` at `UserAllInformation`: what the user handle's access lets the caller read
    /// (`USER_READ_GENERAL`, `USER_READ_PREFERENCES`, `USER_READ_LOGON`, `USER_READ_ACCOUNT`).
    pub async fn user_information(&self, user: &ContextHandle) -> Result<UserAllInformation> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_INFORMATION_USER2, |s| query_information_user2_stub(s, user))
            .await?;
        let (information, status) = query_information_user2_response(syntax, &stub)?;
        check("SamrQueryInformationUser2", status)?;
        information.ok_or_else(|| Error::Protocol(String::from("SamrQueryInformationUser2 returned nothing")))
    }

    /// `SamrQueryInformationDomain2` for a [`domain_information_class`](crate::domain_information_class): the
    /// password policy needs `DOMAIN_READ_PASSWORD_PARAMETERS`, the others `DOMAIN_READ_OTHER_PARAMETERS`.
    pub async fn domain_information(&self, domain: &ContextHandle, class: u16) -> Result<DomainInfoBuffer> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_INFORMATION_DOMAIN2, |s| {
                query_information_domain2_stub(s, domain, class)
            })
            .await?;
        let (information, status) = query_information_domain2_response(syntax, &stub)?;
        check("SamrQueryInformationDomain2", status)?;
        information.ok_or_else(|| Error::Protocol(String::from("SamrQueryInformationDomain2 returned nothing")))
    }

    /// `SamrQueryInformationGroup` at `GroupGeneralInformation`, with
    /// [`GROUP_READ_INFORMATION`](crate::access::GROUP_READ_INFORMATION) access.
    pub async fn group_information(&self, group: &ContextHandle) -> Result<GroupGeneralInformation> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_INFORMATION_GROUP, |s| {
                query_general_information_stub(s, group)
            })
            .await?;
        let (information, status) = query_information_group_response(syntax, &stub)?;
        check("SamrQueryInformationGroup", status)?;
        let GroupInfoBuffer::General(information) =
            information.ok_or_else(|| Error::Protocol(String::from("SamrQueryInformationGroup returned nothing")))?;
        Ok(information)
    }

    /// `SamrQueryInformationAlias` at `AliasGeneralInformation`, with
    /// [`ALIAS_READ_INFORMATION`](crate::access::ALIAS_READ_INFORMATION) access.
    pub async fn alias_information(&self, alias: &ContextHandle) -> Result<AliasGeneralInformation> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_INFORMATION_ALIAS, |s| {
                query_general_information_stub(s, alias)
            })
            .await?;
        let (information, status) = query_information_alias_response(syntax, &stub)?;
        check("SamrQueryInformationAlias", status)?;
        let AliasInfoBuffer::General(information) =
            information.ok_or_else(|| Error::Protocol(String::from("SamrQueryInformationAlias returned nothing")))?;
        Ok(information)
    }

    /// `SamrCreateUser2InDomain` (with [`DOMAIN_CREATE_USER`](crate::access::DOMAIN_CREATE_USER) on the
    /// domain): a new, disabled account of `account_type` (such as
    /// [`user_account_control::NORMAL_ACCOUNT`](crate::user_account_control::NORMAL_ACCOUNT)); its handle and
    /// RID.
    pub async fn create_user(
        &self,
        domain: &ContextHandle,
        name: &str,
        account_type: u32,
        desired_access: u32,
    ) -> Result<(ContextHandle, u32)> {
        let (syntax, stub) = self
            .call(OPNUM_CREATE_USER2_IN_DOMAIN, |s| {
                create_user2_stub(s, domain, name, account_type, desired_access)
            })
            .await?;
        let (handle, _granted, rid, status) = create_user2_response(syntax, &stub)?;
        check("SamrCreateUser2InDomain", status)?;
        Ok((handle, rid))
    }

    /// `SamrDeleteUser` (with [`DELETE`](crate::access::DELETE) access): deletes the account and closes its
    /// handle.
    pub async fn delete_user(&self, user: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE_USER, |s| handle_stub(s, user)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("SamrDeleteUser", status)
    }

    /// `SamrCreateAliasInDomain` (with [`DOMAIN_CREATE_ALIAS`](crate::access::DOMAIN_CREATE_ALIAS) on the
    /// domain): a new alias (a domain-local group on a domain controller); its handle and RID.
    pub async fn create_alias(
        &self,
        domain: &ContextHandle,
        name: &str,
        desired_access: u32,
    ) -> Result<(ContextHandle, u32)> {
        let (syntax, stub) = self
            .call(OPNUM_CREATE_ALIAS_IN_DOMAIN, |s| {
                create_alias_stub(s, domain, name, desired_access)
            })
            .await?;
        let (handle, rid, status) = create_alias_response(syntax, &stub)?;
        check("SamrCreateAliasInDomain", status)?;
        Ok((handle, rid))
    }

    /// `SamrDeleteAlias` (with [`DELETE`](crate::access::DELETE) access): deletes the alias and closes its
    /// handle.
    pub async fn delete_alias(&self, alias: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE_ALIAS, |s| handle_stub(s, alias)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("SamrDeleteAlias", status)
    }

    /// `SamrAddMemberToAlias` (with [`ALIAS_ADD_MEMBER`](crate::access::ALIAS_ADD_MEMBER) access).
    pub async fn add_alias_member(&self, alias: &ContextHandle, member: &RpcSid) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_ADD_MEMBER_TO_ALIAS, |s| alias_member_stub(s, alias, member))
            .await?;
        check("SamrAddMemberToAlias", status_response(syntax, &stub)?)
    }

    /// `SamrRemoveMemberFromAlias` (with [`ALIAS_REMOVE_MEMBER`](crate::access::ALIAS_REMOVE_MEMBER) access).
    pub async fn remove_alias_member(&self, alias: &ContextHandle, member: &RpcSid) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_REMOVE_MEMBER_FROM_ALIAS, |s| alias_member_stub(s, alias, member))
            .await?;
        check("SamrRemoveMemberFromAlias", status_response(syntax, &stub)?)
    }

    /// `SamrSetInformationUser2`: changes the full name, the description or the account control bits, with
    /// [`USER_WRITE_ACCOUNT`](crate::access::USER_WRITE_ACCOUNT) access.
    pub async fn set_user_information(&self, user: &ContextHandle, update: &UserInfoUpdate) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_INFORMATION_USER2, |s| {
                set_information_user2_stub(s, user, update)
            })
            .await?;
        check("SamrSetInformationUser2", status_response(syntax, &stub)?)
    }

    /// `SamrSetInformationUser2`: sets the password of a user, without the old one, with
    /// [`USER_FORCE_PASSWORD_CHANGE`](crate::access::USER_FORCE_PASSWORD_CHANGE) access. The user has to change an
    /// `expired` one at the next logon.
    ///
    /// The password is encrypted with the session key of SMB: this needs a named pipe
    /// ([`RpcClient::connect_pipe`]) in an SMB session that is neither anonymous nor a guest's, and fails without
    /// sending anything otherwise. The server needs the AES encryption of passwords, which Windows has since its
    /// updates of July 2021.
    pub async fn set_password(&self, user: &ContextHandle, password: &str, expired: bool) -> Result<()> {
        let key = self.rpc.session_key().ok_or_else(|| {
            Error::Protocol("a password is only set over a named pipe with an SMB session key".into())
        })?;
        let update = UserInfoUpdate::Password(UserPassword {
            password: EncryptedPassword::encrypt(password, key.as_bytes())?,
            password_expired: expired,
        });
        self.set_user_information(user, &update).await
    }

    /// `SamrSetInformationAlias`: renames an alias or changes its description, with
    /// [`ALIAS_WRITE_ACCOUNT`](crate::access::ALIAS_WRITE_ACCOUNT) access.
    pub async fn set_alias_information(&self, alias: &ContextHandle, update: &AliasInfoUpdate) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_INFORMATION_ALIAS, |s| {
                set_information_alias_stub(s, alias, update)
            })
            .await?;
        check("SamrSetInformationAlias", status_response(syntax, &stub)?)
    }

    /// `SamrCreateGroupInDomain` (with [`DOMAIN_CREATE_GROUP`](crate::access::DOMAIN_CREATE_GROUP) on the
    /// domain): a new global group, on a domain controller; its handle and RID.
    pub async fn create_group(
        &self,
        domain: &ContextHandle,
        name: &str,
        desired_access: u32,
    ) -> Result<(ContextHandle, u32)> {
        let (syntax, stub) = self
            .call(OPNUM_CREATE_GROUP_IN_DOMAIN, |s| {
                create_alias_stub(s, domain, name, desired_access)
            })
            .await?;
        let (handle, rid, status) = create_alias_response(syntax, &stub)?;
        check("SamrCreateGroupInDomain", status)?;
        Ok((handle, rid))
    }

    /// `SamrDeleteGroup` (with [`DELETE`](crate::access::DELETE) access): deletes the group, which must have
    /// no members, and closes its handle.
    pub async fn delete_group(&self, group: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE_GROUP, |s| handle_stub(s, group)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("SamrDeleteGroup", status)
    }

    /// `SamrAddMemberToGroup` (with [`GROUP_ADD_MEMBER`](crate::access::GROUP_ADD_MEMBER) access): adds an
    /// account of the group's domain by RID, with [`se_group`](crate::se_group) attributes.
    pub async fn add_group_member(&self, group: &ContextHandle, member: u32, attributes: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_ADD_MEMBER_TO_GROUP, |s| {
                add_member_to_group_stub(s, group, member, attributes)
            })
            .await?;
        check("SamrAddMemberToGroup", status_response(syntax, &stub)?)
    }

    /// `SamrRemoveMemberFromGroup` (with [`GROUP_REMOVE_MEMBER`](crate::access::GROUP_REMOVE_MEMBER) access).
    pub async fn remove_group_member(&self, group: &ContextHandle, member: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_REMOVE_MEMBER_FROM_GROUP, |s| {
                remove_member_from_group_stub(s, group, member)
            })
            .await?;
        check("SamrRemoveMemberFromGroup", status_response(syntax, &stub)?)
    }
}
