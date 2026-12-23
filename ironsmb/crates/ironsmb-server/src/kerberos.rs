//! The service that Kerberos clients ask for, and which of the users such a client is.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use picky_krb::crypto::aes::{AesSize, derive_key_from_password};
use sspi::kerberos::{AuthenticatorsCache, ClientPrincipal, ServerProperties};
use sspi::{KdcResolution, Kerberos, KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig};

use crate::config::User;

/// The largest clock difference a client may show.
const MAX_TIME_SKEW: Duration = Duration::from_secs(300);

/// A Kerberos service (`cifs/server.example.com`) and the key that its tickets are encrypted with. Clones share the
/// cache that detects replayed authenticators.
///
/// Any user of the realm can get a ticket for the service, and so can those of the realms it trusts. A client must also
/// be one of the users of the server, realm included: a user without a domain is of the service's own realm only, since
/// the same name in another realm is someone else. The password of the user does not count.
#[derive(Clone)]
pub struct KerberosService {
    components: Vec<String>,
    realm: String,
    netbios_domain: Option<String>,
    key: Arc<Vec<u8>>,
    cache: Arc<Mutex<AuthenticatorsCache>>,
}

impl fmt::Debug for KerberosService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KerberosService")
            .field("spn", &self.components.join("/"))
            .field("realm", &self.realm)
            .field("netbios_domain", &self.netbios_domain)
            .finish_non_exhaustive()
    }
}

impl KerberosService {
    /// The service `spn` (without a realm) of `realm`, with its AES key, as a keytab has it.
    pub fn with_key(spn: &str, realm: impl Into<String>, key: Vec<u8>) -> Self {
        Self {
            components: spn.split('/').map(str::to_owned).collect(),
            realm: realm.into(),
            netbios_domain: None,
            key: Arc::new(key),
            cache: Arc::default(),
        }
    }

    /// The service `spn` of the Active Directory account `account` of `realm`, with the AES-256 key of its password. The
    /// account must allow AES-256, and its name must be as the directory has it, case included.
    ///
    /// # Errors
    ///
    /// The key cannot be derived.
    pub fn with_password(spn: &str, realm: &str, account: &str, password: &str) -> Result<Self, String> {
        let salt = format!("{}{account}", realm.to_ascii_uppercase());
        let key =
            derive_key_from_password(password, salt, &AesSize::Aes256).map_err(|e| format!("Kerberos key: {e:?}"))?;
        Ok(Self::with_key(spn, realm, key))
    }

    /// The NetBIOS name of the domain of the service, which users may have as their domain in place of the realm.
    #[must_use]
    pub fn with_netbios_domain(mut self, name: impl Into<String>) -> Self {
        self.netbios_domain = Some(name.into());
        self
    }

    /// The user of `users` that a client is, if any.
    pub(crate) fn find<'a>(&self, users: &'a [User], client: &ClientPrincipal) -> Option<&'a User> {
        // A name of several components is not that of a user.
        let [name] = client.components() else { return None };
        users.iter().find(|user| self.is_client(user, name, client.realm()))
    }

    fn is_client(&self, user: &User, name: &str, realm: &str) -> bool {
        let (user_name, domain) = match user.domain.as_deref().filter(|domain| !domain.is_empty()) {
            Some(domain) => (user.username.as_str(), domain),
            None => match user.username.split_once('\\') {
                Some((domain, user_name)) => (user_name, domain),
                None => user.username.rsplit_once('@').unwrap_or((&user.username, "")),
            },
        };
        let is_netbios_domain = || {
            self.netbios_domain
                .as_deref()
                .is_some_and(|own| own.eq_ignore_ascii_case(domain))
        };
        !name.is_empty()
            && !realm.is_empty()
            && user_name.eq_ignore_ascii_case(name)
            && (domain.eq_ignore_ascii_case(realm)
                || (self.realm.eq_ignore_ascii_case(realm) && (domain.is_empty() || is_netbios_domain())))
    }

    fn config(&self, computer_name: &str) -> sspi::Result<KerberosServerConfig> {
        let components: Vec<&str> = self.components.iter().map(String::as_str).collect();
        let server_properties = ServerProperties::new(
            &components,
            None,
            MAX_TIME_SKEW,
            Some(secrecy::SecretSlice::from(self.key.as_ref().clone())),
            Arc::clone(&self.cache),
        )?;
        Ok(KerberosServerConfig {
            kerberos_config: KerberosConfig::new(KdcResolution::KdcUrl(None), computer_name.to_owned()),
            server_properties,
        })
    }

    /// An acceptor of its tickets in SPNEGO, which leaves it to [`KerberosService::find`] who may come in.
    pub(crate) fn negotiate(&self, computer_name: &str) -> sspi::Result<Negotiate> {
        Negotiate::new_server_authorizing_externally(NegotiateConfig::new(
            Box::new(self.config(computer_name)?),
            Some("kerberos,!ntlm".to_owned()),
            computer_name.to_owned(),
        ))
    }

    /// As [`KerberosService::negotiate`], without SPNEGO.
    pub(crate) fn kerberos(&self, computer_name: &str) -> sspi::Result<Kerberos> {
        let config = self.config(computer_name)?;
        Kerberos::new_server_from_config(config.kerberos_config, config.server_properties)
    }
}

const KERBEROS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

/// Whether this is a token of Kerberos without SPNEGO (RFC 4121 4.1): its first element is the mechanism.
pub(crate) fn is_raw(token: &[u8]) -> bool {
    let header = match token {
        [0x60, 0..0x80, ..] => 2,
        [0x60, length, ..] => usize::from(length & 0x7F) + 2,
        _ => return false,
    };
    token
        .get(header..)
        .is_some_and(|contents| contents.starts_with(KERBEROS))
}

/// Whether the client prefers Kerberos: the first mechanism that its SPNEGO `NegTokenInit` names (RFC 4178 4.2.1), whose
/// token it has.
pub(crate) fn is_preferred(token: &[u8]) -> bool {
    const MS_KERBEROS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];
    const NTLM: &[u8] = &[0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
    let find = |oid: &[u8]| token.windows(oid.len()).position(|window| window == oid);
    let kerberos = [find(KERBEROS), find(MS_KERBEROS)].into_iter().flatten().min();
    kerberos.is_some_and(|kerberos| find(NTLM).is_none_or(|ntlm| kerberos < ntlm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_realm_of_a_client_counts() {
        let service = KerberosService::with_key("cifs/server", "EXAMPLE.COM", vec![0; 32]).with_netbios_domain("CORP");
        let is = |username: &str, domain: Option<&str>, name: &str, realm: &str| {
            let user = User {
                domain: domain.map(str::to_owned),
                ..User::new(username, "")
            };
            service.is_client(&user, name, realm)
        };
        // A user without a domain is of the service's own realm.
        assert!(is("alice", None, "Alice", "example.com"));
        assert!(is("alice", Some(""), "alice", "EXAMPLE.COM"));
        assert!(!is("alice", None, "alice", "OTHER.COM"));
        assert!(!is("alice", None, "alice", ""));
        assert!(!is("alice", None, "bob", "EXAMPLE.COM"));
        assert!(!is("", None, "", "EXAMPLE.COM"));
        // One with a domain is of that realm, whichever it is.
        for (username, domain) in [
            ("alice", Some("other.com")),
            (r"other.com\alice", None),
            ("alice@other.com", None),
        ] {
            assert!(is(username, domain, "alice", "OTHER.COM"));
            assert!(!is(username, domain, "alice", "EXAMPLE.COM"));
        }
        // The short name of the service's domain says nothing of other realms, nor does another short name.
        assert!(is("alice", Some("corp"), "alice", "EXAMPLE.COM"));
        assert!(!is("alice", Some("corp"), "alice", "OTHER.COM"));
        assert!(!is("alice", Some("EXAMPLE"), "alice", "EXAMPLE.COM"));
    }
}
