use ironldap_tokio::connector::{
    Credentials as LdapCredentials, SspiBackend as LdapBackend, SspiPackage as LdapPackage,
};
use ironldap_tokio::{Auth, ClientConfig as LdapConfig, DomainControllerLocator, KdcProxyOptions as LdapKdcProxy};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{ClientConfig as SmbConfig, Credentials as SmbCredentials, KdcProxyOptions as SmbKdcProxy};

/// How to connect to the two halves of the group policies. What the methods do not cover can be set in the fields, for each
/// half on its own.
#[derive(Debug, Clone)]
pub struct Config {
    /// The connection to the directory. Its host is a domain controller, or a domain when there is a
    /// [`locator`](Self::locator).
    pub ldap: LdapConfig,
    /// The connection to SYSVOL. Signed messages are required, as Windows does for SYSVOL.
    pub smb: SmbConfig,
    pub smb_credentials: SmbCredentials,
    pub smb_kdc_proxy: SmbKdcProxy,
    /// The host and port to connect to for SYSVOL, such as the entry of a tunnel. By default, the name that the domain
    /// controller gives in the directory, and port 445. It must lead to that domain controller.
    pub smb_address: Option<(String, u16)>,
    /// Finds a domain controller of the domain through DNS.
    pub locator: Option<DomainControllerLocator>,
}

impl Config {
    fn with(host: impl Into<String>, ldap: LdapCredentials, smb: SmbCredentials) -> Self {
        Self {
            ldap: LdapConfig::new(host).with_auth(Auth::Sasl(ldap)),
            smb: SmbConfig {
                require_signing: true,
                ..SmbConfig::default()
            },
            smb_credentials: smb,
            smb_kdc_proxy: SmbKdcProxy::default(),
            smb_address: None,
            locator: None,
        }
    }

    /// With the name of a domain controller, and a user as `user`, `DOMAIN\user` or `user@REALM`.
    pub fn new(controller: impl Into<String>, username: &str, password: &str) -> Self {
        Self::with(
            controller,
            LdapCredentials::new(username, password),
            SmbCredentials::new(username, password),
        )
    }

    /// As the current user of Windows.
    pub fn current_user(controller: impl Into<String>) -> Self {
        Self::with(
            controller,
            LdapCredentials::current_user(),
            SmbCredentials::current_user(),
        )
    }

    /// Takes the name of a domain, and finds a domain controller of it. That one serves both halves.
    #[must_use]
    pub fn in_domain(mut self, domain: impl Into<String>) -> Self {
        self.ldap.host = domain.into();
        self.locator = Some(DomainControllerLocator::default());
        self
    }

    /// The security package for both halves: Negotiate (the default), Kerberos or NTLM.
    #[must_use]
    pub fn with_package(self, package: SspiPackage) -> Self {
        let ldap = match package {
            SspiPackage::Negotiate => LdapPackage::Negotiate,
            SspiPackage::Kerberos => LdapPackage::Kerberos,
            SspiPackage::Ntlm => LdapPackage::Ntlm,
        };
        self.with_credentials(
            |credentials| credentials.package = ldap,
            |credentials| credentials.package = package,
        )
    }

    /// The security library for both halves: that of Windows, or ours.
    #[must_use]
    pub fn with_backend(self, backend: SspiBackend) -> Self {
        let ldap = match backend {
            SspiBackend::Auto => LdapBackend::Auto,
            SspiBackend::Portable => LdapBackend::Portable,
            SspiBackend::System => LdapBackend::System,
        };
        self.with_credentials(
            |credentials| credentials.backend = ldap,
            |credentials| credentials.backend = backend,
        )
    }

    /// The address of a KDC, such as `tcp://dc.example.com:88`, or of a KDC proxy, such as
    /// `https://gateway.example.com/KdcProxy`.
    #[must_use]
    pub fn with_kdc_url(self, url: &str) -> Self {
        self.with_credentials(
            |credentials| credentials.kdc_url = Some(url.to_owned()),
            |credentials| credentials.kdc_url = Some(url.to_owned()),
        )
    }

    /// An extra trusted certificate (DER or PEM) for a KDC proxy.
    #[must_use]
    pub fn with_kdc_proxy_ca(mut self, certificate: Vec<u8>) -> Self {
        self.ldap.kdc_proxy = LdapKdcProxy {
            ca_certificate: Some(certificate.clone()),
            ..self.ldap.kdc_proxy
        };
        self.smb_kdc_proxy.ca_certificate = Some(certificate);
        self
    }

    fn with_credentials(
        mut self,
        ldap: impl FnOnce(&mut LdapCredentials),
        smb: impl FnOnce(&mut SmbCredentials),
    ) -> Self {
        if let Auth::Sasl(credentials) | Auth::Sicily(credentials) = &mut self.ldap.auth {
            ldap(credentials);
        }
        smb(&mut self.smb_credentials);
        self
    }
}
