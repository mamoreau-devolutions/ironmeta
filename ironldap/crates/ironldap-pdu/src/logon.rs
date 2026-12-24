//! Who is logged on to a connection, and the groups of this account.

use crate::{DecodeError, DecodeResult, SearchRequest, SearchResultEntry, ad};

/// The SIDs of the domains and computers of Windows, before the account.
const ACCOUNT_AUTHORITY: &str = "S-1-5-21-";
/// The last part of the SID of the guest account of any domain ([MS-DTYP] 2.4.2.4).
const GUEST: &str = "-501";

/// The account that a connection to a domain controller is bound as, and its groups, as the domain controller itself
/// sees them: `tokenGroups` of its rootDSE ([MS-ADTS] 3.1.1.3.2.41).
///
/// The account needs no right to read anything in the directory. Nested groups count, and so does the primary one.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogonIdentity {
    /// The SID of the account, such as `S-1-5-21-1-2-3-1105`.
    pub user_sid: String,
    /// `DOMAIN\user`, when the server tells it.
    pub name: Option<String>,
    /// The SIDs of its groups in domains: global and universal ones, and the local ones of the domain of the server.
    /// The local groups of another domain are known to the controllers of that domain only.
    pub group_sids: Vec<String>,
    /// The other SIDs that the account has on the domain controller, such as `S-1-5-32-544` (Administrators) and
    /// `S-1-5-11` (Authenticated Users). They say nothing about another computer: an administrator of the domain
    /// controllers is not one of the computer of the application, nor the other way around.
    pub server_sids: Vec<String>,
}

impl LogonIdentity {
    const GROUPS: &'static str = "tokenGroups";
    const NAME: &'static str = "msDS-PrincipalName";

    /// The search for it, to send after the bind.
    pub fn request() -> SearchRequest {
        SearchRequest::root_dse([Self::GROUPS, Self::NAME])
    }

    /// Reads the entry of that search. `None` when the bind identified nobody: an anonymous connection, or the guest
    /// account, which stands for any name when it is enabled. Fails when the server does not tell, as one that is not
    /// Active Directory, or a proxy that hides the groups.
    pub fn from_entry(entry: &SearchResultEntry) -> DecodeResult<Option<Self>> {
        let invalid = |reason: &str| DecodeError::invalid_field("LogonIdentity", Self::GROUPS, reason);
        let sids = entry
            .attribute(Self::GROUPS)
            .map(|groups| groups.values.iter().map(|sid| ad::sid_string(sid)))
            .into_iter()
            .flatten()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| invalid("a value is not a SID"))?;
        // That of the account comes first.
        let Some((user_sid, groups)) = sids.split_first() else {
            return Err(invalid("the server does not tell the groups of the connection"));
        };
        if !user_sid.starts_with(ACCOUNT_AUTHORITY) || user_sid.ends_with(GUEST) {
            return Ok(None);
        }
        let (group_sids, server_sids) = groups
            .iter()
            .cloned()
            .partition(|sid| sid.starts_with(ACCOUNT_AUTHORITY));
        Ok(Some(Self {
            user_sid: user_sid.clone(),
            name: entry
                .attribute(Self::NAME)
                .and_then(|name| name.str_values().next())
                .map(String::from),
            group_sids,
            server_sids,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PartialAttribute;

    fn read(sids: &[&str]) -> DecodeResult<Option<LogonIdentity>> {
        let sids = sids.iter().map(|sid| ad::sid_from_string(sid).unwrap_or_default());
        LogonIdentity::from_entry(&SearchResultEntry {
            object_name: String::new(),
            attributes: vec![
                PartialAttribute::new("msDS-PrincipalName", ["EXAMPLE\\alice"]),
                PartialAttribute::new("tokenGroups", sids),
            ],
        })
    }

    /// The groups of the domain controller are not mistaken for those of the application.
    #[test]
    fn groups() {
        let sids = [
            "S-1-5-21-1-2-3-1105",
            "S-1-5-21-1-2-3-513",
            "S-1-5-32-544",
            "S-1-5-11",
            "S-1-5-21-7-8-9-1200",
        ];
        assert_eq!(
            read(&sids),
            Ok(Some(LogonIdentity {
                user_sid: String::from(sids[0]),
                name: Some(String::from("EXAMPLE\\alice")),
                group_sids: vec![String::from(sids[1]), String::from(sids[4])],
                server_sids: vec![String::from(sids[2]), String::from(sids[3])],
            }))
        );
    }

    #[test]
    fn nobody() {
        assert_eq!(read(&["S-1-5-7"]), Ok(None));
        assert_eq!(read(&["S-1-5-21-1-2-3-501", "S-1-5-21-1-2-3-514"]), Ok(None));
    }

    #[test]
    fn no_answer_is_an_error() {
        assert!(read(&[]).is_err());
        assert!(read(&["S-1-5-21-1-2-3-1105", "not a SID"]).is_err());
        let empty = SearchResultEntry {
            object_name: String::new(),
            attributes: Vec::new(),
        };
        assert!(LogonIdentity::from_entry(&empty).is_err());
    }
}
