//! Finding the accounts of a server by name.

use ironmsrpc_lsa::access::POLICY_LOOKUP_NAMES;
use ironmsrpc_lsa::{LsaClient, Translation, lookup_level};
use ironmsrpc_ndr::{ContextHandle, RpcSid};
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::stubs::{access, sid_type, user_account_control as control};
use crate::{SamClient, UserAllInformation};

const TRUST_ACCOUNTS: u32 =
    control::INTERDOMAIN_TRUST_ACCOUNT | control::WORKSTATION_TRUST_ACCOUNT | control::SERVER_TRUST_ACCOUNT;

/// `USER_ALL_USERACCOUNTCONTROL` of `WhichFields` ([MS-SAMR] 2.2.1.8).
const ACCOUNT_CONTROL_FIELD: u32 = 0x0010_0000;

/// What [`SamClient::find_accounts`] looks for: all kinds by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountKinds {
    pub users: bool,
    /// (Global) groups, and well-known ones such as `Everyone` when they are asked for by SID. A computer that is not a
    /// domain controller has one group of its own, `None`.
    pub groups: bool,
    /// Aliases: the local groups.
    pub aliases: bool,
}

impl AccountKinds {
    pub const ALL: Self = Self {
        users: true,
        groups: true,
        aliases: true,
    };
    pub const NONE: Self = Self {
        users: false,
        groups: false,
        aliases: false,
    };
    pub const USERS: Self = Self {
        users: true,
        ..Self::NONE
    };
    pub const GROUPS: Self = Self {
        groups: true,
        ..Self::NONE
    };
    pub const ALIASES: Self = Self {
        aliases: true,
        ..Self::NONE
    };

    fn has(self, kind: u32) -> bool {
        match kind {
            sid_type::USER => self.users,
            sid_type::GROUP | sid_type::WELL_KNOWN_GROUP => self.groups,
            sid_type::ALIAS => self.aliases,
            _ => false,
        }
    }
}

impl Default for AccountKinds {
    fn default() -> Self {
        Self::ALL
    }
}

/// An account that a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundAccount {
    pub sid: RpcSid,
    /// Without the domain.
    pub name: String,
    /// The name of its domain: for a local account, that of the computer, or `BUILTIN`. `None` or empty without one.
    pub domain: Option<String>,
    /// A [`sid_type`].
    pub kind: u32,
    /// Empty for a user without one. `None` for a group, an alias, what is not an account of the server, and when the
    /// server refuses it.
    pub full_name: Option<String>,
    /// Empty for an account without one. `None` for what is not an account of the server, and when the server refuses
    /// it.
    pub description: Option<String>,
    /// `None` for what is not a user of the server, and when the server refuses it.
    pub is_disabled: Option<bool>,
}

impl FoundAccount {
    fn new(sid: RpcSid, name: String, domain: Option<String>, kind: u32) -> Self {
        Self {
            sid,
            name,
            domain,
            kind,
            full_name: None,
            description: None,
            is_disabled: None,
        }
    }

    /// The text to show: `COMPUTER\name`, or the name alone without a domain.
    pub fn display_name(&self) -> String {
        match self.domain.as_deref().filter(|d| !d.is_empty()) {
            Some(domain) => format!(r"{domain}\{}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Something that the server did not let the caller read.
#[derive(Debug)]
pub struct AccountSearchFailure {
    /// `None` when it is not known.
    pub domain: Option<String>,
    /// What was read.
    pub operation: String,
    pub error: Error,
}

/// What [`SamClient::find_accounts`] found.
#[derive(Debug, Default)]
pub struct AccountSearch {
    /// By domain, then by kind.
    pub accounts: Vec<FoundAccount>,
    /// Whether there are more than the limit.
    pub has_more: bool,
    /// What could not be read, which may have had more accounts.
    pub failures: Vec<AccountSearchFailure>,
}

impl AccountSearch {
    fn check<V>(&mut self, domain: Option<&str>, operation: impl Into<String>, result: Result<V>) -> Option<V> {
        result
            .map_err(|error| {
                self.failures.push(AccountSearchFailure {
                    domain: domain.map(str::to_owned),
                    operation: operation.into(),
                    error,
                });
            })
            .ok()
    }
}

impl<T: Transport> SamClient<T> {
    /// Finds the accounts of the server, in its account domain and in `Builtin`, by a part of their names.
    ///
    /// `text` is a part of the name or of the full name, in any case; empty for every account. `DOMAIN\part` looks in
    /// that domain of the server only. A SID, or `DOMAIN\name` with a domain that is not of the server, finds that one
    /// account. At most `limit` accounts are returned.
    ///
    /// `policy` is a client of MS-LSAT on the same server, on a connection of its own, for the SIDs and the names of
    /// other domains. Without it they are a failure.
    ///
    /// This is for the accounts of one computer: it reads all the names. A domain with many accounts is for LDAP.
    /// Accounts of computers are left out.
    ///
    /// # Errors
    ///
    /// Only a server that does not even name its domains is an error: all else that it refuses is in
    /// [`AccountSearch::failures`], next to what was found.
    pub async fn find_accounts(
        &self,
        text: &str,
        kinds: AccountKinds,
        limit: usize,
        policy: Option<&LsaClient<T>>,
    ) -> Result<AccountSearch> {
        let access =
            access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN;
        let mut finder = Finder {
            sam: self,
            server: self.connect(access).await?,
            policy,
            kinds,
            limit,
            found: AccountSearch::default(),
        };
        let result = finder.find(text.trim()).await;
        let _closed = self.close(&finder.server).await;
        result?;
        Ok(finder.found)
    }
}

/// A domain of the server.
struct Domain<'a> {
    /// As the server names it.
    name: &'a str,
    sid: RpcSid,
}

impl Domain<'_> {
    fn is_builtin(&self) -> bool {
        self.sid == RpcSid::new(5, vec![32])
    }

    /// The name that Windows shows.
    fn shown(&self) -> Option<String> {
        Some(if self.is_builtin() { "BUILTIN" } else { self.name }.to_owned())
    }
}

/// An account that is not of the server.
enum Elsewhere<'a> {
    Name { domain: &'a str, name: &'a str },
    Sid(RpcSid),
}

/// One search.
struct Finder<'a, T: Transport> {
    sam: &'a SamClient<T>,
    server: ContextHandle,
    policy: Option<&'a LsaClient<T>>,
    kinds: AccountKinds,
    limit: usize,
    found: AccountSearch,
}

impl<T: Transport> Finder<'_, T> {
    async fn find(&mut self, text: &str) -> Result<()> {
        let domains = self.sam.enumerate_domains(&self.server).await?;
        match parse_sid(text) {
            Some(sid) => self.find_sid(&domains, sid).await,
            None => self.find_name(&domains, text).await,
        }
        Ok(())
    }

    async fn find_sid(&mut self, domains: &[String], sid: RpcSid) {
        for name in domains {
            if let Some(domain) = self.lookup_domain(name).await
                && let Some(&rid) = sid.sub_authority.last()
                && domain.sid.with_rid(rid) == sid
            {
                let account = self.read_account(&domain, rid).await;
                if let Some(Some(account)) = self.found.check(Some(name), "account", account) {
                    self.add(account);
                }
                return;
            }
        }
        self.find_elsewhere(Elsewhere::Sid(sid)).await;
    }

    async fn find_name(&mut self, domains: &[String], text: &str) {
        let (wanted, part) = text.split_once('\\').unwrap_or(("", text));
        let wanted = Some(wanted).filter(|w| !matches!(*w, "" | "."));
        let is_wanted = |domain: &str| wanted.is_none_or(|w| fold(w) == fold(domain));
        if let Some(domain) = wanted
            && !domains.iter().any(|d| is_wanted(d))
        {
            self.find_elsewhere(Elsewhere::Name { domain, name: text }).await;
            return;
        }
        let part = fold(part);
        for name in domains.iter().filter(|d| is_wanted(d)) {
            if self.found.has_more {
                return;
            }
            if let Some(domain) = self.lookup_domain(name).await {
                self.search(&domain, &part).await;
            }
        }
    }

    async fn lookup_domain<'n>(&mut self, name: &'n str) -> Option<Domain<'n>> {
        let sid = self.sam.lookup_domain(&self.server, name).await;
        let sid = self.found.check(Some(name), "domain", sid)?;
        Some(Domain { name, sid })
    }

    async fn search(&mut self, domain: &Domain<'_>, part: &str) {
        let access = access::DOMAIN_LIST_ACCOUNTS | access::DOMAIN_LOOKUP;
        let handle = self.sam.open_domain(&self.server, &domain.sid, access).await;
        let Some(handle) = self.found.check(Some(domain.name), "domain", handle) else {
            return;
        };
        // Builtin has nothing but aliases.
        if self.kinds.users && !domain.is_builtin() {
            let searched = self.search_users(domain, &handle, part).await;
            self.found.check(Some(domain.name), "users", searched);
        }
        if self.kinds.groups && !domain.is_builtin() && !self.found.has_more {
            let searched = self.search_groups(domain, &handle, part).await;
            self.found.check(Some(domain.name), "groups", searched);
        }
        if self.kinds.aliases && !self.found.has_more {
            let searched = self.search_aliases(domain, &handle, part).await;
            self.found.check(Some(domain.name), "aliases", searched);
        }
        let _closed = self.sam.close(&handle).await;
    }

    async fn search_users(&mut self, domain: &Domain<'_>, handle: &ContextHandle, part: &str) -> Result<()> {
        let mut pages = self.sam.display_users(handle);
        while let Some(users) = pages.next_page().await? {
            for user in users {
                let name = user.name.0.unwrap_or_default();
                let full_name = user.full_name.0.unwrap_or_default();
                if user.account_control & TRUST_ACCOUNTS != 0
                    || !(fold(&name).contains(part) || fold(&full_name).contains(part))
                {
                    continue;
                }
                let sid = domain.sid.with_rid(user.rid);
                let is_added = self.add(FoundAccount {
                    full_name: Some(full_name),
                    description: Some(user.admin_comment.0.unwrap_or_default()),
                    is_disabled: Some(user.account_control & control::ACCOUNT_DISABLED != 0),
                    ..FoundAccount::new(sid, name, domain.shown(), sid_type::USER)
                });
                if !is_added {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn search_groups(&mut self, domain: &Domain<'_>, handle: &ContextHandle, part: &str) -> Result<()> {
        let mut pages = self.sam.display_groups(handle);
        while let Some(groups) = pages.next_page().await? {
            for group in groups {
                let name = group.name.0.unwrap_or_default();
                if !fold(&name).contains(part) {
                    continue;
                }
                let sid = domain.sid.with_rid(group.rid);
                let is_added = self.add(FoundAccount {
                    description: Some(group.admin_comment.0.unwrap_or_default()),
                    ..FoundAccount::new(sid, name, domain.shown(), sid_type::GROUP)
                });
                if !is_added {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// There is no display information of aliases: the description of each one that matches is read by itself.
    async fn search_aliases(&mut self, domain: &Domain<'_>, handle: &ContextHandle, part: &str) -> Result<()> {
        for alias in self.sam.enumerate_aliases(handle).await? {
            if !fold(&alias.name).contains(part) {
                continue;
            }
            if self.is_full() {
                break;
            }
            let sid = domain.sid.with_rid(alias.rid);
            let mut account = FoundAccount::new(sid, alias.name, domain.shown(), sid_type::ALIAS);
            account.description = self.describe(domain.name, handle, alias.rid, &account).await;
            self.add(account);
        }
        Ok(())
    }

    /// Whether there is no room for one more account, which is then remembered.
    fn is_full(&mut self) -> bool {
        let is_full = self.found.accounts.len() >= self.limit;
        self.found.has_more |= is_full;
        is_full
    }

    fn add(&mut self, account: FoundAccount) -> bool {
        let has_room = !self.is_full();
        if has_room {
            self.found.accounts.push(account);
        }
        has_room
    }

    /// The account of the server with a RID, if there is one of the kinds wanted.
    async fn read_account(&mut self, domain: &Domain<'_>, rid: u32) -> Result<Option<FoundAccount>> {
        let handle = self
            .sam
            .open_domain(&self.server, &domain.sid, access::DOMAIN_LOOKUP)
            .await?;
        let account = self.read_opened(domain, &handle, rid).await;
        let _closed = self.sam.close(&handle).await;
        account
    }

    async fn read_opened(
        &mut self,
        domain: &Domain<'_>,
        handle: &ContextHandle,
        rid: u32,
    ) -> Result<Option<FoundAccount>> {
        let known = self.sam.lookup_ids(handle, &[rid]).await?.pop();
        let Some(known) = known.filter(|k| self.kinds.has(k.sid_type)) else {
            return Ok(None);
        };
        let sid = domain.sid.with_rid(rid);
        let mut account = FoundAccount::new(sid, known.name, domain.shown(), known.sid_type);
        if known.sid_type != sid_type::USER {
            account.description = self.describe(domain.name, handle, rid, &account).await;
            return Ok(Some(account));
        }
        let user = self.read_user(handle, rid).await;
        let operation = format!("description of {}", account.name);
        if let Some(user) = self.found.check(Some(domain.name), operation, user) {
            if user.user_account_control & TRUST_ACCOUNTS != 0 {
                return Ok(None);
            }
            account.full_name = Some(user.full_name.0.unwrap_or_default());
            account.description = Some(user.admin_comment.0.unwrap_or_default());
            account.is_disabled = (user.which_fields & ACCOUNT_CONTROL_FIELD != 0)
                .then_some(user.user_account_control & control::ACCOUNT_DISABLED != 0);
        }
        Ok(Some(account))
    }

    async fn read_user(&self, domain: &ContextHandle, rid: u32) -> Result<UserAllInformation> {
        let access = access::USER_READ_GENERAL | access::USER_READ_ACCOUNT;
        let user = self.sam.open_user(domain, rid, access).await?;
        let information = self.sam.user_information(&user).await;
        let _closed = self.sam.close(&user).await;
        information
    }

    /// The description of a group or of an alias, if the server lets it be read.
    async fn describe(
        &mut self,
        domain: &str,
        handle: &ContextHandle,
        rid: u32,
        account: &FoundAccount,
    ) -> Option<String> {
        let description = self.read_description(handle, rid, account.kind).await;
        self.found
            .check(Some(domain), format!("description of {}", account.name), description)
    }

    async fn read_description(&self, domain: &ContextHandle, rid: u32, kind: u32) -> Result<String> {
        let sam = self.sam;
        let (handle, comment) = if kind == sid_type::ALIAS {
            let alias = sam.open_alias(domain, rid, access::ALIAS_READ_INFORMATION).await?;
            (alias, sam.alias_information(&alias).await.map(|i| i.admin_comment))
        } else {
            let group = sam.open_group(domain, rid, access::GROUP_READ_INFORMATION).await?;
            (group, sam.group_information(&group).await.map(|i| i.admin_comment))
        };
        let _closed = sam.close(&handle).await;
        Ok(comment?.0.unwrap_or_default())
    }

    async fn find_elsewhere(&mut self, account: Elsewhere<'_>) {
        let domain = match &account {
            Elsewhere::Name { domain, .. } => Some(*domain),
            Elsewhere::Sid(_) => None,
        };
        let translation = self.translate(&account).await;
        let Some(Some(found)) = self.found.check(domain, "lookup", translation) else {
            return;
        };
        let kind = u32::from(found.sid_type);
        if let Some(sid) = found.sid
            && self.kinds.has(kind)
        {
            self.add(FoundAccount::new(sid, found.name, found.domain, kind));
        }
    }

    async fn translate(&self, account: &Elsewhere<'_>) -> Result<Option<Translation>> {
        let lsa = self
            .policy
            .ok_or_else(|| Error::Protocol(String::from("the accounts of other domains need a client of MS-LSAT")))?;
        let policy = lsa.open_policy(POLICY_LOOKUP_NAMES).await?;
        let translation = translate(lsa, &policy, account).await;
        let _closed = lsa.close(&policy).await;
        translation
    }
}

/// The lookup of a name gives it as it was typed, that of a SID as it is: a name takes both.
async fn translate<T: Transport>(
    lsa: &LsaClient<T>,
    policy: &ContextHandle,
    account: &Elsewhere<'_>,
) -> Result<Option<Translation>> {
    let mapped = |found: Vec<Translation>| found.into_iter().next().filter(Translation::is_mapped);
    let (typed, sid) = match account {
        Elsewhere::Sid(sid) => (None, Some(sid.clone())),
        Elsewhere::Name { name, .. } => {
            let typed = mapped(lsa.lookup_names3(policy, &[*name], lookup_level::WKSTA).await?);
            let sid = typed.as_ref().and_then(|t| t.sid.clone());
            (typed, sid)
        }
    };
    let Some(sid) = sid else {
        return Ok(typed);
    };
    let named = lsa.lookup_sids2(policy, &[sid], lookup_level::WKSTA).await?;
    Ok(mapped(named).or(typed))
}

/// The text without its case, one character for one, as Windows compares names.
fn fold(text: &str) -> String {
    text.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(upper), None) => upper,
                _ => c,
            }
        })
        .collect()
}

/// A SID in its text form ([MS-DTYP] 2.4.2.1).
pub(crate) fn parse_sid(text: &str) -> Option<RpcSid> {
    // `parse` and `from_str_radix` also take a sign.
    fn number(text: &str, radix: u32) -> Option<u64> {
        text.chars()
            .all(|c| c.is_digit(radix))
            .then(|| u64::from_str_radix(text, radix).ok())?
    }
    let mut parts = text.split('-');
    if !matches!(parts.next()?, "S" | "s") || parts.next()? != "1" {
        return None;
    }
    // Authorities of more than 32 bits are in hexadecimal.
    let authority = parts.next()?;
    let authority = match authority.strip_prefix("0x").or_else(|| authority.strip_prefix("0X")) {
        Some(hexadecimal) => number(hexadecimal, 16),
        None => number(authority, 10),
    }?;
    let sub_authority = parts
        .map(|part| number(part, 10).and_then(|n| u32::try_from(n).ok()))
        .collect::<Option<Vec<_>>>()?;
    (authority < 1 << 48 && (1..=15).contains(&sub_authority.len())).then(|| RpcSid::new(authority, sub_authority))
}
