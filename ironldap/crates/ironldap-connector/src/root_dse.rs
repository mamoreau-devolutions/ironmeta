//! The rootDSE ([RFC 4512] 5.1, [MS-ADTS] 3.1.1.3.2): what a client reads, anonymously, before it binds.
//!
//! [RFC 4512]: https://www.rfc-editor.org/rfc/rfc4512
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use ironldap_pdu::{SearchRequest, SearchResultEntry};

/// The rootDSE attributes a client needs to pick a bind method and find the domain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootDse {
    pub naming_contexts: Vec<String>,
    pub default_naming_context: Option<String>,
    pub root_domain_naming_context: Option<String>,
    pub configuration_naming_context: Option<String>,
    pub schema_naming_context: Option<String>,
    /// The server's DNS name (Active Directory).
    pub dns_host_name: Option<String>,
    /// `<dns domain>:<computer>$@<REALM>` (Active Directory).
    pub ldap_service_name: Option<String>,
    pub supported_ldap_versions: Vec<String>,
    pub supported_sasl_mechanisms: Vec<String>,
    pub supported_controls: Vec<String>,
    pub supported_extensions: Vec<String>,
    /// Active Directory capabilities (`LDAP_CAP_*` in [`ironldap_pdu::ad`]).
    pub supported_capabilities: Vec<String>,
    pub vendor_name: Option<String>,
}

impl RootDse {
    /// The attributes [`RootDse::request`] asks for.
    pub const ATTRIBUTES: [&'static str; 13] = [
        "namingContexts",
        "defaultNamingContext",
        "rootDomainNamingContext",
        "configurationNamingContext",
        "schemaNamingContext",
        "dnsHostName",
        "ldapServiceName",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "supportedControl",
        "supportedExtension",
        "supportedCapabilities",
        "vendorName",
    ];

    /// The search for the rootDSE (base object `""`, scope base, `(objectClass=*)`).
    pub fn request() -> SearchRequest {
        SearchRequest::root_dse(Self::ATTRIBUTES)
    }

    /// Reads the entry returned for [`RootDse::request`].
    pub fn from_entry(entry: &SearchResultEntry) -> Self {
        let all = |name: &str| -> Vec<String> {
            entry
                .attribute(name)
                .map(|a| a.str_values().map(String::from).collect())
                .unwrap_or_default()
        };
        let one = |name: &str| all(name).into_iter().next();
        Self {
            naming_contexts: all("namingContexts"),
            default_naming_context: one("defaultNamingContext"),
            root_domain_naming_context: one("rootDomainNamingContext"),
            configuration_naming_context: one("configurationNamingContext"),
            schema_naming_context: one("schemaNamingContext"),
            dns_host_name: one("dnsHostName"),
            ldap_service_name: one("ldapServiceName"),
            supported_ldap_versions: all("supportedLDAPVersion"),
            supported_sasl_mechanisms: all("supportedSASLMechanisms"),
            supported_controls: all("supportedControl"),
            supported_extensions: all("supportedExtension"),
            supported_capabilities: all("supportedCapabilities"),
            vendor_name: one("vendorName"),
        }
    }

    pub fn supports_sasl_mechanism(&self, mechanism: &str) -> bool {
        self.supported_sasl_mechanisms
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mechanism))
    }

    pub fn supports_control(&self, oid: &str) -> bool {
        self.supported_controls.iter().any(|c| c == oid)
    }

    pub fn supports_extension(&self, oid: &str) -> bool {
        self.supported_extensions.iter().any(|c| c == oid)
    }

    pub fn has_capability(&self, oid: &str) -> bool {
        self.supported_capabilities.iter().any(|c| c == oid)
    }

    /// The DNS name of the default naming context's domain: `DC=corp,DC=example,DC=com` gives `corp.example.com`.
    pub fn dns_domain(&self) -> Option<String> {
        self.default_naming_context.as_deref().and_then(dns_domain_of)
    }

    /// The Kerberos realm of the server: from `ldapServiceName`, or the upper-case DNS domain.
    pub fn kerberos_realm(&self) -> Option<String> {
        self.ldap_service_name
            .as_deref()
            .and_then(|name| name.rsplit_once('@'))
            .map(|(_, realm)| realm.to_owned())
            .filter(|realm| !realm.is_empty())
            .or_else(|| self.dns_domain().map(|d| d.to_ascii_uppercase()))
    }
}

/// The DNS domain of a DN made of `DC=` components; `None` when it has none.
fn dns_domain_of(dn: &str) -> Option<String> {
    let labels: Vec<&str> = dn
        .split(',')
        .filter_map(|rdn| {
            let (attr, value) = rdn.trim().split_once('=')?;
            attr.trim().eq_ignore_ascii_case("dc").then(|| value.trim())
        })
        .collect();
    (!labels.is_empty()).then(|| labels.join("."))
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::PartialAttribute;

    use super::*;

    #[test]
    fn from_entry() {
        let entry = SearchResultEntry {
            object_name: String::new(),
            attributes: vec![
                PartialAttribute::new("defaultNamingContext", ["DC=corp,DC=Example,DC=com"]),
                PartialAttribute::new("supportedSASLMechanisms", ["GSSAPI", "GSS-SPNEGO", "EXTERNAL"]),
                PartialAttribute::new("dnsHostName", ["dc1.corp.example.com"]),
                PartialAttribute::new("supportedCapabilities", ["1.2.840.113556.1.4.800"]),
            ],
        };
        let root = RootDse::from_entry(&entry);
        assert_eq!(root.dns_host_name.as_deref(), Some("dc1.corp.example.com"));
        assert!(root.supports_sasl_mechanism("gss-spnego"));
        assert!(!root.supports_sasl_mechanism("DIGEST-MD5"));
        assert!(root.has_capability(ironldap_pdu::ad::LDAP_CAP_ACTIVE_DIRECTORY_OID));
        assert_eq!(root.dns_domain().as_deref(), Some("corp.Example.com"));
        assert_eq!(root.kerberos_realm().as_deref(), Some("CORP.EXAMPLE.COM"));

        let root = RootDse {
            ldap_service_name: Some(String::from("corp.example.com:dc1$@CORP.EXAMPLE.COM")),
            ..RootDse::default()
        };
        assert_eq!(root.kerberos_realm().as_deref(), Some("CORP.EXAMPLE.COM"));
        assert_eq!(RootDse::default().kerberos_realm(), None);
        assert_eq!(RootDse::request().attributes.len(), RootDse::ATTRIBUTES.len());
    }
}
