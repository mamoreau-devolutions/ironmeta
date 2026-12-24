use ironmsrpc_lsa::LsaClient;
use ironmsrpc_ndr::{ContextHandle, RpcSid};
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::{SamClient, access, sid_type};

/// The last part of the SID of the guest account ([MS-DTYP] 2.4.2.4).
const RID_GUEST: u32 = 501;

/// How many SIDs `SamrGetAliasMembership` takes at once ([MS-SAMR] 2.2.7.5).
const MAX_SIDS: usize = 1024;

/// An account of a computer, and its groups there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroups {
    pub sid: RpcSid,
    pub name: String,
    /// The name of the computer.
    pub domain: String,
    /// What an access check on that computer looks at for a login of the account: its groups (`None`, 513, unless the
    /// computer is a domain controller), the local ones, those of `BUILTIN` such as `S-1-5-32-544` (Administrators), and
    /// what every login has: Everyone, Authenticated Users, This Organization and Local account.
    ///
    /// The SIDs that tell how it logged in, such as `S-1-5-4` (interactively), are not here, nor are groups that have
    /// only them as a member.
    pub group_sids: Vec<RpcSid>,
}

/// What every login with a local account has. The guest is not an authenticated user.
fn well_known(rid: u32) -> Vec<RpcSid> {
    let mut sids = vec![RpcSid::new(1, vec![0]), RpcSid::new(5, vec![113])];
    if rid != RID_GUEST {
        sids.extend([RpcSid::new(5, vec![11]), RpcSid::new(5, vec![15])]);
    }
    sids
}

impl<T: Transport> SamClient<T> {
    /// The account that the connection of `user` is logged in as, and its groups: with a connection of its own for each
    /// login, that checks the name and the password of a local account, because a wrong one does not connect.
    ///
    /// `user` is a client on the same computer, which the user logged in to. This client may be of another account,
    /// and has to be for most users: Windows lets only administrators read the accounts of another computer.
    ///
    /// `None` when the user is nobody or not of this computer, which is a refused login: an anonymous connection, the
    /// guest account, which stands for any name when it is enabled, or an account of a domain. For the last one, ask
    /// a domain controller for the groups, and [`local_groups`](Self::local_groups) for those of this computer.
    pub async fn logon_identity<U: Transport>(&self, user: &LsaClient<U>) -> Result<Option<AccountGroups>> {
        let (name, domain) = user.get_user_name().await?;
        let Some(domain) = domain else {
            return Err(Error::Protocol("the server did not tell the domain of the user".into()));
        };
        let account = self.account_groups(&format!(r"{domain}\{name}")).await?;
        Ok(account.filter(|account| account.sid.sub_authority.last() != Some(&RID_GUEST)))
    }

    /// The groups of the user `name` of this computer: `name`, `.\name` or `COMPUTER\name`. `None` when the computer has
    /// no such user.
    ///
    /// This checks no password, and says nothing about whether the account may log in. On a domain controller, it leaves
    /// out the groups that others are nested in: LDAP has them.
    pub async fn account_groups(&self, name: &str) -> Result<Option<AccountGroups>> {
        let (domain, name) = name.split_once('\\').unwrap_or((".", name));
        let server = self.connect(SERVER_ACCESS).await?;
        let account = self.find_account(&server, domain, name).await;
        let _closed = self.close(&server).await;
        account
    }

    /// The groups of this computer, its own and those of `BUILTIN`, that have any of `sids` as a member: for an account of
    /// a domain, its SID and those of its groups in the domain. Add those that every login has, such as `S-1-5-11`
    /// (Authenticated Users), if they count.
    pub async fn local_groups(&self, sids: &[RpcSid]) -> Result<Vec<RpcSid>> {
        let server = self.connect(SERVER_ACCESS).await?;
        let groups = self.local_groups_on(&server, sids).await;
        let _closed = self.close(&server).await;
        groups
    }

    async fn find_account(&self, server: &ContextHandle, domain: &str, name: &str) -> Result<Option<AccountGroups>> {
        for computer in self.enumerate_domains(server).await? {
            let sid = self.lookup_domain(server, &computer).await?;
            if sid == RpcSid::new(5, vec![32]) || (domain != "." && !domain.eq_ignore_ascii_case(&computer)) {
                continue;
            }
            let handle = self.open_domain(server, &sid, access::DOMAIN_LOOKUP).await?;
            let user = self.find_user(&handle, name).await;
            let _closed = self.close(&handle).await;
            let Some((rid, name, groups)) = user? else {
                continue;
            };
            let mut group_sids: Vec<RpcSid> = groups.into_iter().map(|rid| sid.with_rid(rid)).collect();
            group_sids.extend(well_known(rid));
            let sid = sid.with_rid(rid);
            let mut members = group_sids.clone();
            members.push(sid.clone());
            group_sids.extend(self.local_groups_on(server, &members).await?);
            if group_sids.contains(&RpcSid::new(5, vec![32, 544])) {
                // Local account and member of the Administrators group.
                group_sids.push(RpcSid::new(5, vec![114]));
            }
            return Ok(Some(AccountGroups {
                sid,
                name,
                domain: computer,
                group_sids,
            }));
        }
        Ok(None)
    }

    /// The RID and the name of a user, and the RIDs of its groups in the domain.
    async fn find_user(&self, domain: &ContextHandle, name: &str) -> Result<Option<(u32, String, Vec<u32>)>> {
        let found = self.lookup_names(domain, &[name]).await?;
        let Some(rid) = found.first().filter(|f| f.sid_type == sid_type::USER).map(|f| f.rid) else {
            return Ok(None);
        };
        // The name as the account has it, and not as it was written.
        let named = self.lookup_ids(domain, &[rid]).await?;
        let name = named.into_iter().next().map_or_else(|| name.to_owned(), |n| n.name);
        let user = self.open_user(domain, rid, access::USER_LIST_GROUPS).await?;
        let groups = self.groups_for_user(&user).await;
        let _closed = self.close(&user).await;
        let groups = groups?.into_iter().map(|group| group.relative_id).collect();
        Ok(Some((rid, name, groups)))
    }

    async fn local_groups_on(&self, server: &ContextHandle, sids: &[RpcSid]) -> Result<Vec<RpcSid>> {
        let mut found: Vec<RpcSid> = Vec::new();
        for domain in self.enumerate_domains(server).await? {
            let domain = self.lookup_domain(server, &domain).await?;
            let handle = self
                .open_domain(server, &domain, access::DOMAIN_GET_ALIAS_MEMBERSHIP)
                .await?;
            let rids = self.aliases_of(&handle, sids).await;
            let _closed = self.close(&handle).await;
            found.extend(rids?.into_iter().map(|rid| domain.with_rid(rid)));
        }
        Ok(found)
    }

    async fn aliases_of(&self, domain: &ContextHandle, sids: &[RpcSid]) -> Result<Vec<u32>> {
        let mut rids = Vec::new();
        for sids in sids.chunks(MAX_SIDS) {
            rids.extend(self.alias_membership(domain, sids).await?);
        }
        rids.sort_unstable();
        rids.dedup();
        Ok(rids)
    }
}

const SERVER_ACCESS: u32 =
    access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN;
