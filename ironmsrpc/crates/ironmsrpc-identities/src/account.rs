use ironmsrpc_lsa::access::{POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION};
use ironmsrpc_lsa::{DnsDomainInfo, DomainInfo, LsaClient, PolicyInformation, information_class, lookup_level};
use ironmsrpc_ndr::{ContextHandle, RpcSid};
use ironmsrpc_tokio::{Result, Transport};

/// Far fewer names than `LsarLookupNames3` takes in a call.
const LOOKUP: usize = 200;

/// An account, with every way in which a configuration may write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    domain: String,
    name: String,
    sid: Option<RpcSid>,
    /// In lower case.
    spellings: Vec<String>,
}

impl Account {
    /// An account of a domain, by the NetBIOS name of that domain.
    pub fn new(domain: &str, name: &str) -> Self {
        let account = Self {
            domain: domain.to_owned(),
            name: name.to_owned(),
            sid: None,
            spellings: Vec::new(),
        };
        account.with_spelling(&format!(r"{domain}\{name}"))
    }

    /// An account of the machine itself, which is called `computer`.
    pub fn local(computer: &str, name: &str) -> Self {
        // Windows looks for a name without a domain among the accounts of the machine first.
        Self::new(computer, name)
            .with_spelling(&format!(r".\{name}"))
            .with_spelling(name)
    }

    #[must_use]
    pub fn with_sid(mut self, sid: RpcSid) -> Self {
        self.sid = Some(sid);
        self
    }

    /// The DNS name of the domain: `user@example.com` and `example.com\user` are the account too.
    #[must_use]
    pub fn with_dns_domain(self, dns_domain: &str) -> Self {
        let name = self.name.clone();
        self.with_spelling(&format!("{name}@{dns_domain}"))
            .with_spelling(&format!(r"{dns_domain}\{name}"))
    }

    /// Another name of the account, such as a user principal name that is not its name and its domain.
    #[must_use]
    pub fn with_spelling(mut self, spelling: &str) -> Self {
        let spelling = spelling.to_lowercase();
        if !self.spellings.contains(&spelling) {
            self.spellings.push(spelling);
        }
        self
    }

    /// The account that a machine knows under a name (in any spelling) or a SID (`S-1-...`); `None` if it knows none.
    pub async fn look_up<T: Transport>(lsa: &LsaClient<T>, written: &str) -> Result<Option<Self>> {
        let policy = lsa
            .open_policy(POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION)
            .await?;
        let account = look_up(lsa, &policy, written).await;
        let _closed = lsa.close(&policy).await;
        account
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn sid(&self) -> Option<&RpcSid> {
        self.sid.as_ref()
    }

    /// `DOMAIN\name`, which Windows takes everywhere.
    pub fn logon_name(&self) -> String {
        format!(r"{}\{}", self.domain, self.name)
    }

    /// Whether `written` is a known spelling of the account, or its SID. Another one may still be the account:
    /// [`find_uses`](crate::find_uses) asks the machine.
    pub fn is(&self, written: &str) -> bool {
        let written = written.trim().to_lowercase();
        let sid = self.sid.as_ref().map(|sid| sid.to_string().to_lowercase());
        self.spellings.contains(&written) || sid == Some(written)
    }
}

pub(crate) fn is_sid(written: &str) -> bool {
    written.get(..4).is_some_and(|start| start.eq_ignore_ascii_case("S-1-"))
}

/// What services and tasks call the accounts of the system, in every language of Windows.
fn system_names(sid: &RpcSid) -> &'static [&'static str] {
    match sid.to_string().as_str() {
        "S-1-5-18" => &[
            "LocalSystem",
            r".\LocalSystem",
            "SYSTEM",
            r"NT AUTHORITY\SYSTEM",
            "LOCAL SYSTEM",
        ],
        "S-1-5-19" => &[
            "LOCAL SERVICE",
            r"NT AUTHORITY\LocalService",
            r"NT AUTHORITY\LOCAL SERVICE",
        ],
        "S-1-5-20" => &[
            "NETWORK SERVICE",
            r"NT AUTHORITY\NetworkService",
            r"NT AUTHORITY\NETWORK SERVICE",
        ],
        _ => &[],
    }
}

/// `S-1-5-21-...`, where the authority is in decimal digits.
fn parse_sid(written: &str) -> Option<RpcSid> {
    let mut parts = written.trim().split('-').skip(2);
    let authority: u64 = parts.next()?.parse().ok()?;
    let sub_authority: Option<Vec<u32>> = parts.map(|part| part.parse().ok()).collect();
    let sub_authority = sub_authority.filter(|parts| parts.len() <= 15)?;
    Some(RpcSid::new(authority, sub_authority))
}

async fn computer<T: Transport>(lsa: &LsaClient<T>, policy: &ContextHandle) -> Result<DomainInfo> {
    let information = lsa.query_information(policy, information_class::ACCOUNT_DOMAIN).await?;
    Ok(match information {
        PolicyInformation::AccountDomain(info) => info,
        _ => DomainInfo::default(),
    })
}

/// A name as `LsarLookupNames3` takes it: it does not know `.\user`.
fn qualified(written: &str, computer: &DomainInfo) -> String {
    let computer = computer.name.0.as_deref().unwrap_or_default();
    match written.trim().strip_prefix(r".\") {
        Some(name) => format!(r"{computer}\{name}"),
        None => written.trim().to_owned(),
    }
}

async fn look_up<T: Transport>(lsa: &LsaClient<T>, policy: &ContextHandle, written: &str) -> Result<Option<Account>> {
    let written = written.trim();
    let computer = computer(lsa, policy).await?;
    let sid = if is_sid(written) {
        parse_sid(written)
    } else {
        let name = qualified(written, &computer);
        let found = lsa.lookup_names3(policy, &[&name], lookup_level::WKSTA).await?;
        found.into_iter().find(|t| t.is_mapped()).and_then(|t| t.sid)
    };
    let Some(sid) = sid else {
        return Ok(None);
    };
    // The names as the account has them, and not as they were written.
    let found = lsa
        .lookup_sids2(policy, std::slice::from_ref(&sid), lookup_level::WKSTA)
        .await?;
    let Some(found) = found.into_iter().find(|t| t.is_mapped()) else {
        return Ok(None);
    };
    let domain = found.domain.unwrap_or_default();
    let is_local = computer.sid.is_some_and(|c| {
        c.sub_authority.len() + 1 == sid.sub_authority.len() && sid.sub_authority.starts_with(&c.sub_authority)
    });
    let mut account = if is_local {
        Account::local(&domain, &found.name)
    } else {
        Account::new(&domain, &found.name)
    };
    if let Ok(PolicyInformation::DnsDomain(DnsDomainInfo {
        name, dns_domain_name, ..
    })) = lsa.query_information(policy, information_class::DNS_DOMAIN).await
        && let (Some(name), Some(dns)) = (name.0, dns_domain_name.0)
        && name.eq_ignore_ascii_case(&domain)
        && !dns.is_empty()
    {
        account = account.with_dns_domain(&dns);
    }
    for name in system_names(&sid) {
        account = account.with_spelling(name);
    }
    if written.contains('@') {
        account = account.with_spelling(written);
    }
    Ok(Some(account.with_sid(sid)))
}

/// The SIDs of names, in their order; `None` for one that the machine does not know.
pub(crate) async fn sids_of<T: Transport>(lsa: &LsaClient<T>, names: &[String]) -> Result<Vec<Option<RpcSid>>> {
    let policy = lsa
        .open_policy(POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION)
        .await?;
    let sids = async {
        let computer = computer(lsa, &policy).await?;
        let names: Vec<String> = names.iter().map(|name| qualified(name, &computer)).collect();
        let mut sids = Vec::with_capacity(names.len());
        for names in names.chunks(LOOKUP) {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let found = lsa.lookup_names3(&policy, &names, lookup_level::WKSTA).await?;
            sids.extend(found.into_iter().map(|t| if t.is_mapped() { t.sid } else { None }));
        }
        Ok(sids)
    };
    let sids = sids.await;
    let _closed = lsa.close(&policy).await;
    sids
}
