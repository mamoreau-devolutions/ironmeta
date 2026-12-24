#![doc = include_str!("../README.md")]

use irongpo_core::{Error, GpoPath, Guid, Result};
use ironldap_connector::{Direction, MessageFilter, Verdict};
use ironldap_pdu::{LdapMessage, ProtocolOp};

/// The rules of two proxies, for clients that may read one group policy and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOnlyPolicy {
    domain: String,
    id: Guid,
    /// Below the share.
    folder: String,
}

impl ReadOnlyPolicy {
    /// A policy of the domain with this DNS name.
    pub fn new(domain: impl Into<String>, id: Guid) -> Result<Self> {
        let domain = domain.into();
        // It becomes part of a path and of a distinguished name.
        let is_label =
            |label: &str| !label.is_empty() && label.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'));
        if !domain.split('.').all(is_label) {
            return Err(Error::NotWritable {
                what: "domain",
                reason: format!("the DNS name {domain:?}"),
            });
        }
        let folder = GpoPath::new(&domain, id)?.folder();
        Ok(Self { domain, id, folder })
    }

    /// The distinguished name of the object of the policy.
    pub fn dn(&self) -> String {
        let domain: Vec<_> = self.domain.split('.').map(|label| format!("DC={label}")).collect();
        format!("CN={},CN=Policies,CN=System,{}", self.id, domain.join(","))
    }

    /// The rules for the proxy of ironldap, for one connection.
    pub fn ldap(&self) -> impl MessageFilter + Clone + Send + 'static {
        let rules = ironldap_connector::Policy {
            read_only: true,
            subtrees: vec![self.dn()],
            ..ironldap_connector::Policy::default()
        };
        move |direction, message: &LdapMessage| match &message.protocol_op {
            // The rootDSE, which has no name. The rules would hide the name of the domain in it, as that of another entry.
            // Clients cannot do without, and it is no secret: servers give it before the login.
            ProtocolOp::SearchResultEntry(entry)
                if direction == Direction::ServerToClient && entry.object_name.is_empty() =>
            {
                Verdict::Forward
            }
            _ => rules.check(direction, message),
        }
    }

    /// The rules for the proxy of ironsmb.
    pub fn smb(&self) -> ironsmb_proxy::Policy {
        /// No pipe has this name.
        const NO_PIPE: &str = "";

        ironsmb_proxy::Policy::new()
            .allow_share("SYSVOL")
            .allow_path_prefix(&self.folder)
            // Only for DFS, by which clients find SYSVOL.
            .allow_share("IPC$")
            .allow_pipe(NO_PIPE)
            // This one and the others that every client needs, and no more.
            .allow_fsctl(FSCTL_DFS_GET_REFERRALS)
            .read_only()
    }
}

const FSCTL_DFS_GET_REFERRALS: u32 = 0x0006_0194;
