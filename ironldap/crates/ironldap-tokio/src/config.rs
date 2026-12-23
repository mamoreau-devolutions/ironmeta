//! Connection settings.

use std::sync::Arc;

use std::time::Duration;

use ironldap_connector::{Credentials, CurrentLogon, ResultLimits, SaslMechanism, SecurityLayer};

use crate::Result;
use crate::transport::Connector;

/// How the connection is protected by TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TlsMode {
    /// Plain LDAP (port 389). SASL binds protect the messages with a security layer.
    #[default]
    None,
    /// Plain LDAP upgraded with the StartTLS extended operation before the bind.
    StartTls,
    /// LDAPS: TLS from the first byte (port 636, or 3269 for the global catalog).
    Ldaps,
}

impl TlsMode {
    /// The usual port of this mode.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::None | Self::StartTls => 389,
            Self::Ldaps => 636,
        }
    }

    pub const fn is_tls(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// TLS settings.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Decides on the server's certificate instead of the result of its validation, whatever
    /// `trust_server_certificate` says.
    pub certificate_check: Option<CertificateCheck>,
    /// Name to validate the server certificate against; the server host name by default.
    pub server_name: Option<String>,
    /// Skip certificate validation. Insecure: for development and test labs only.
    pub trust_server_certificate: bool,
    /// Extra trusted certificate (PEM or DER), such as a private CA.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's trusted roots.
    pub exclude_system_roots: bool,
    /// Certificate to authenticate the client with, for [`Auth::External`].
    pub client_certificate: Option<ClientCertificate>,
}

/// What the server presented, for a [`CertificateCheck`].
#[derive(Debug, Clone)]
pub struct PresentedCertificate {
    /// The server's certificate, then those it sent to prove it, all DER. [`certificate_hash`](crate::certificate_hash)
    /// is not a thumbprint: hash the first one for that.
    pub chain: Vec<Vec<u8>>,
    /// Why the validation refuses the certificate; `None` when it is valid.
    pub error: Option<String>,
}

/// An application's own decision on the certificate of a server, such as one it trusts by thumbprint. The server has
/// still proved that it holds the key.
///
/// It runs inside the connection, and must not wait: to ask a user, refuse the certificate, and connect again when the
/// user trusts it.
#[derive(Clone)]
pub struct CertificateCheck(Arc<dyn Fn(&PresentedCertificate) -> bool + Send + Sync>);

impl CertificateCheck {
    /// `accept` returns whether to go on with the connection.
    pub fn new(accept: impl Fn(&PresentedCertificate) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(accept))
    }

    pub(crate) fn accepts(&self, presented: &PresentedCertificate) -> bool {
        (self.0)(presented)
    }
}

impl core::fmt::Debug for CertificateCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CertificateCheck")
    }
}

/// A TLS client certificate and its private key.
#[derive(Clone)]
pub struct ClientCertificate {
    /// The certificate, then its issuers: PEM, or one DER certificate.
    pub certificates: Vec<u8>,
    /// The private key: PEM (PKCS#8, PKCS#1 or SEC1), or PKCS#8 DER.
    pub private_key: Vec<u8>,
}

impl core::fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientCertificate")
            .field("certificates", &self.certificates.len())
            .finish_non_exhaustive()
    }
}

/// How the client authenticates. Its `Debug` output has no password.
#[derive(Clone, Default)]
pub enum Auth {
    /// No bind: the connection stays anonymous.
    #[default]
    None,
    /// An explicit anonymous bind.
    Anonymous,
    /// A simple bind: a DN (or, with Active Directory, `DOMAIN\user` or a UPN) and a password. Refused on a
    /// connection without TLS unless [`ClientConfig::allow_cleartext_password`] is set.
    Simple { name: String, password: String },
    /// A SASL bind: `GSS-SPNEGO` (NTLM, Kerberos or Negotiate) or `GSSAPI` (Kerberos), as
    /// [`ClientConfig::sasl_mechanism`] says.
    Sasl(Credentials),
    /// A Sicily NTLM bind ([MS-ADTS] 5.1.1.1.3): Active Directory's legacy NTLM bind, without SASL or SPNEGO,
    /// with the same security layer and channel binding as SASL. The credentials' package must allow NTLM.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    Sicily(Credentials),
    /// A SASL `EXTERNAL` bind: the server maps the TLS client certificate
    /// ([`TlsOptions::client_certificate`]) to an account. Needs TLS. `authorization_id` asks for another
    /// identity (Active Directory takes only `dn:` and the certificate's own). On LDAPS, Active Directory binds
    /// the connection with the certificate during the handshake and refuses the `EXTERNAL` bind
    /// (`authMethodNotSupported`), which the client then ignores if "Who am I?" shows an identity. A domain
    /// controller that does not map the certificate on LDAPS leaves the connection anonymous: the bind fails.
    /// StartTLS, where the `EXTERNAL` bind maps the certificate, is the reliable choice with Active Directory.
    External { authorization_id: Option<String> },
}

impl Auth {
    fn credentials_mut(&mut self) -> Option<&mut Credentials> {
        match self {
            Self::Sasl(credentials) | Self::Sicily(credentials) => Some(credentials),
            _ => None,
        }
    }

    /// The user that [`Credentials::current_user`] was made to stand for.
    pub(crate) fn logon(&self) -> Option<&CurrentLogon> {
        match self {
            Self::Sasl(credentials) | Self::Sicily(credentials) if credentials.is_current_user() => {
                credentials.logon.as_ref()
            }
            _ => None,
        }
    }

    /// See [`Credentials::with_logon`].
    pub(crate) fn with_logon(mut self, logon: Option<&CurrentLogon>) -> Self {
        if let Some(credentials) = self.credentials_mut() {
            *credentials = core::mem::take(credentials).with_logon(logon);
        }
        self
    }

    /// Makes [`Credentials::current_user`] stand for the user of the calling thread, unless it was done.
    pub(crate) fn keep_current_user(&mut self) -> Result<()> {
        if let Some(credentials) = self.credentials_mut()
            && credentials.logon.is_none()
            && credentials.is_current_user()
        {
            credentials.logon = CurrentLogon::current()?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for Auth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Anonymous => f.write_str("Anonymous"),
            Self::Simple { name, .. } => f.debug_struct("Simple").field("name", name).finish_non_exhaustive(),
            Self::Sasl(credentials) => f.debug_tuple("Sasl").field(credentials).finish(),
            Self::Sicily(credentials) => f.debug_tuple("Sicily").field(credentials).finish(),
            Self::External { authorization_id } => f
                .debug_struct("External")
                .field("authorization_id", authorization_id)
                .finish(),
        }
    }
}

/// Settings of an LDAP client connection.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Server host name or address.
    pub host: String,
    /// Server port; the default of the TLS mode when `None`.
    pub port: Option<u16>,
    pub tls: TlsMode,
    pub tls_options: TlsOptions,
    pub auth: Auth,
    pub sasl_mechanism: SaslMechanism,
    /// SASL security layer on a connection without TLS (SASL binds on TLS connections never use one).
    pub security_layer: SecurityLayer,
    /// Send the `tls-server-end-point` channel binding with SASL binds on TLS connections.
    pub channel_binding: bool,
    /// Allow what sends a password in clear on a connection without TLS: a simple bind, and
    /// [`Client::change_password`](crate::Client::change_password) and
    /// [`Client::reset_password`](crate::Client::reset_password) without a SASL security layer.
    pub allow_cleartext_password: bool,
    /// Time allowed to open the connection, run the TLS handshake and bind.
    pub connect_timeout: Duration,
    /// Time allowed for each response; `None` waits forever.
    pub operation_timeout: Option<Duration>,
    /// The most bytes of responses received and not read yet, all requests together: past it, the client stops
    /// reading the connection until some are read, so that the server waits. `None` (the default) for no limit. With
    /// a limit, read the responses of every request: one left unread can hold up the others.
    pub max_unread_bytes: Option<usize>,
    /// Limits on each call that gathers results: [`Search::collect`](crate::Search::collect),
    /// [`PagedSearch::collect`](crate::PagedSearch::collect), a [`ReferralFollower`](crate::ReferralFollower) and the
    /// calls of [`Client`](crate::Client) that search. Past one, the call gives the search up and fails with
    /// [`Error::LimitExceeded`](crate::Error::LimitExceeded). None by default: set them for a server you do not trust. A
    /// caller of [`Search::next`](crate::Search::next) decides itself when to stop.
    pub result_limits: ResultLimits,
    /// Opens the connections to the server; `None` (the default) for TCP.
    pub connector: Option<Connector>,
    /// Settings of the KDC proxy, when a Kerberos KDC URL is `https://` or `http://` ([MS-KKDCP]).
    ///
    /// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
    pub kdc_proxy: KdcProxyOptions,
}

/// Settings of the requests to a KDC proxy ([MS-KKDCP]), for Kerberos KDC URLs such as
/// `https://gateway.example.com/KdcProxy`.
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
#[derive(Debug, Clone)]
pub struct KdcProxyOptions {
    /// Extra trusted certificate (PEM or DER) for an `https://` proxy, such as a private CA.
    pub ca_certificate: Option<Vec<u8>>,
    /// Accept any proxy certificate. Insecure: for development and test labs only.
    pub trust_server_certificate: bool,
    /// Trust only `ca_certificate`, not the system's trusted roots.
    pub exclude_system_roots: bool,
    /// Time allowed for each request to the proxy.
    pub timeout: Duration,
    /// Largest response accepted, headers included; Kerberos replies are a few kilobytes.
    pub max_response_size: usize,
}

impl Default for KdcProxyOptions {
    fn default() -> Self {
        Self {
            ca_certificate: None,
            trust_server_certificate: false,
            exclude_system_roots: false,
            timeout: Duration::from_secs(15),
            max_response_size: 1024 * 1024,
        }
    }
}

impl ClientConfig {
    /// A configuration for `host`, without TLS and without a bind.
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            tls: TlsMode::None,
            tls_options: TlsOptions::default(),
            auth: Auth::None,
            sasl_mechanism: SaslMechanism::GssSpnego,
            security_layer: SecurityLayer::Seal,
            channel_binding: true,
            allow_cleartext_password: false,
            connect_timeout: Duration::from_secs(30),
            operation_timeout: Some(Duration::from_secs(120)),
            max_unread_bytes: None,
            result_limits: ResultLimits::default(),
            connector: None,
            kdc_proxy: KdcProxyOptions::default(),
        }
    }

    pub fn with_tls(mut self, tls: TlsMode) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// When the bind is for the current Windows user ([`Credentials::current_user`]), makes it for the user of the
    /// calling thread from now on, whoever that is later. Connecting does this first of all: call it before, on the
    /// thread that impersonates the user, when a task that may run on another one connects.
    pub fn keep_current_user(&mut self) -> Result<()> {
        self.auth.keep_current_user()
    }

    pub(crate) fn for_current_user(&self) -> Result<Self> {
        let mut config = self.clone();
        config.keep_current_user()?;
        Ok(config)
    }

    pub fn with_auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    /// Accepts any server certificate. Insecure: for development and test labs only.
    pub fn trust_server_certificate(mut self) -> Self {
        self.tls_options.trust_server_certificate = true;
        self
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.tls.default_port())
    }
}
