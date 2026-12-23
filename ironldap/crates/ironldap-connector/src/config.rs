//! Credentials and SASL options.

use core::fmt;
use core::str::FromStr;

use crate::{ConnectorError, ConnectorResult, CurrentLogon};

/// SSPI security package used by a `GSS-SPNEGO` bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiPackage {
    /// SPNEGO: Kerberos when a KDC is known, NTLM otherwise.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
}

impl FromStr for SspiPackage {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "negotiate" | "spnego" | "auto" => Ok(Self::Negotiate),
            "kerberos" | "krb5" => Ok(Self::Kerberos),
            "ntlm" => Ok(Self::Ntlm),
            other => Err(ConnectorError::config(format!("unknown SSPI package `{other}`"))),
        }
    }
}

/// Security library that runs the SSPI exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// The system library when no user name is given (to log in as the current user) and the platform has one,
    /// `sspi-rs` otherwise.
    #[default]
    Auto,
    /// `sspi-rs`: portable, needs a user name and password.
    Portable,
    /// The operating system's security library: SSPI on Windows (`secur32.dll`), with the current user's
    /// credentials and ticket cache when no user name is given. It finds the KDC by itself: a
    /// [`Credentials::kdc_url`] is an error, as is this library on another platform.
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The backend `Auto` stands for with these credentials.
    pub fn resolve(self, credentials: &Credentials) -> Self {
        match self {
            Self::Auto if credentials.username.is_empty() && Self::system_available() => Self::System,
            Self::Auto => Self::Portable,
            other => other,
        }
    }
}

impl FromStr for SspiBackend {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sspi-rs" | "sspirs" | "portable" | "rust" => Ok(Self::Portable),
            "system" | "native" | "windows" | "sspi" => Ok(Self::System),
            other => Err(ConnectorError::config(format!("unknown SSPI library `{other}`"))),
        }
    }
}

/// Credentials of a SASL bind.
#[derive(Clone, Default)]
pub struct Credentials {
    pub package: SspiPackage,
    /// Security library: `sspi-rs` or the system's.
    pub backend: SspiBackend,
    /// User name, as `user`, `DOMAIN\user` or `user@REALM`.
    pub username: String,
    pub password: String,
    /// NetBIOS domain name, when not part of `username`.
    pub domain: Option<String>,
    /// KDC address, such as `tcp://dc.example.com:88`, or a KDC proxy URL such as
    /// `https://gateway.example.com/KdcProxy` (with the `kdc-proxy` feature). Without it, `Negotiate` starts with
    /// NTLM and switches to Kerberos only when sspi-rs discovers a KDC for the realm.
    pub kdc_url: Option<String>,
    /// Service principal name. Defaults to `ldap/<server name>`.
    pub spn: Option<String>,
    /// Whom [`Credentials::current_user`] stands for. When missing, the user of the thread that creates the bind.
    pub logon: Option<CurrentLogon>,
}

impl Credentials {
    /// Credentials for `username` (`user`, `DOMAIN\user` or `user@REALM`).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            ..Self::default()
        }
    }

    /// The current Windows user, through the system security library. `GSS-SPNEGO` binds use the `Negotiate`
    /// package (Kerberos when the SPN resolves, else NTLM), `GSSAPI` binds Kerberos, Sicily binds NTLM.
    pub fn current_user() -> Self {
        Self {
            backend: SspiBackend::System,
            ..Self::default()
        }
    }

    /// `true` for [`Credentials::current_user`].
    pub fn is_current_user(&self) -> bool {
        self.username.is_empty() && self.uses_system_library()
    }

    /// `true` when a bind goes through the system security library, where also creating it may block: see
    /// [`Bind::may_block`](crate::Bind::may_block).
    pub fn uses_system_library(&self) -> bool {
        self.backend.resolve(self) == SspiBackend::System
    }

    /// Makes [`Credentials::current_user`] stand for `logon`, unless they stand for someone already. Does nothing to
    /// other credentials.
    #[must_use]
    pub fn with_logon(mut self, logon: Option<&CurrentLogon>) -> Self {
        if self.logon.is_none() && self.is_current_user() {
            self.logon = logon.cloned();
        }
        self
    }

    /// The library to use, `Portable` or `System`; an error when it cannot do what these ask for.
    pub(crate) fn checked_backend(&self) -> ConnectorResult<SspiBackend> {
        let backend = self.backend.resolve(self);
        if backend == SspiBackend::System {
            if !SspiBackend::system_available() {
                return Err(ConnectorError::config(
                    "the system security library is not available on this platform",
                ));
            }
            if self.kdc_url.is_some() {
                return Err(ConnectorError::config(
                    "the system security library finds the KDC by itself: it takes no KDC URL",
                ));
            }
        } else if self.username.is_empty() {
            return Err(ConnectorError::config("sspi-rs needs a user name and password"));
        }
        Ok(backend)
    }

    pub fn with_backend(mut self, backend: SspiBackend) -> Self {
        self.backend = backend;
        self
    }

    pub fn with_package(mut self, package: SspiPackage) -> Self {
        self.package = package;
        self
    }

    pub fn with_kdc_url(mut self, kdc_url: impl Into<String>) -> Self {
        self.kdc_url = Some(kdc_url.into());
        self
    }

    pub fn with_spn(mut self, spn: impl Into<String>) -> Self {
        self.spn = Some(spn.into());
        self
    }
}

/// A URL up to its path: a gateway's KDC proxy URL has a token there.
fn origin(url: &str) -> &str {
    let host = url.find("://").map_or(0, |at| at + 3);
    let end = url.get(host..).and_then(|rest| rest.find(['/', '?', '#']));
    end.and_then(|end| url.get(..host + end)).unwrap_or(url)
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("kdc_url", &self.kdc_url.as_deref().map(origin))
            .field("spn", &self.spn)
            .field("logon", &self.logon)
            .finish()
    }
}

/// Protection of the messages that follow a SASL bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityLayer {
    /// No SASL security layer: for connections already protected by TLS. Active Directory refuses a layer on a
    /// TLS connection ([MS-ADTS] 5.1.1.1.2).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    None,
    /// Sign and encrypt every message after the bind (SSPI `EncryptMessage`). This also meets the domain
    /// controller policy that requires LDAP signing.
    #[default]
    Seal,
}

/// SASL mechanism of an SSPI bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaslMechanism {
    /// `GSS-SPNEGO` ([MS-ADTS] 3.1.1.3.4.5.2): SPNEGO, with NTLM, Kerberos or both. What Windows clients use.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[default]
    GssSpnego,
    /// `GSSAPI` ([RFC 4752]): Kerberos alone, with the security layer negotiated in two more round trips.
    /// Supported by Active Directory and the other LDAP servers.
    ///
    /// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
    Gssapi,
}

impl SaslMechanism {
    /// The mechanism name of the bind request.
    pub const fn name(self) -> &'static str {
        match self {
            Self::GssSpnego => "GSS-SPNEGO",
            Self::Gssapi => "GSSAPI",
        }
    }
}

/// Options of a SASL bind.
#[derive(Debug, Clone)]
pub struct SaslOptions {
    pub mechanism: SaslMechanism,
    pub security_layer: SecurityLayer,
    /// Channel binding application data for a TLS connection, such as [`tls_server_end_point`]
    /// (required when the domain controller enforces LDAP channel binding).
    pub channel_bindings: Option<Vec<u8>>,
    /// Workstation name sent with NTLM.
    pub client_name: String,
}

impl Default for SaslOptions {
    fn default() -> Self {
        Self {
            mechanism: SaslMechanism::default(),
            security_layer: SecurityLayer::default(),
            channel_bindings: None,
            client_name: default_client_name(),
        }
    }
}

impl SaslOptions {
    /// Options for a connection protected by TLS: no security layer, and the `tls-server-end-point` channel
    /// binding when `certificate_hash` is given (see [`tls_server_end_point`]).
    pub fn tls(certificate_hash: Option<&[u8]>) -> Self {
        Self {
            security_layer: SecurityLayer::None,
            channel_bindings: certificate_hash.map(tls_server_end_point),
            ..Self::default()
        }
    }
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("IRONLDAP"))
}

/// The `tls-server-end-point` channel binding data ([RFC 5929] 4) of a server certificate, given the hash of
/// its DER encoding: with the certificate's signature hash algorithm, or SHA-256 when that is MD5 or SHA-1.
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
pub fn tls_server_end_point(certificate_hash: &[u8]) -> Vec<u8> {
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(certificate_hash);
    data
}

/// A `SEC_CHANNEL_BINDINGS` structure carrying only application data, the form SSPI takes channel bindings in.
pub(crate) fn sec_channel_bindings(application_data: &[u8]) -> ConnectorResult<Vec<u8>> {
    const HEADER_LEN: u32 = 32;
    let len =
        u32::try_from(application_data.len()).map_err(|_| ConnectorError::config("channel binding data too long"))?;
    let mut buf = Vec::with_capacity(32 + application_data.len());
    // Initiator and acceptor address types, lengths and offsets: all zero.
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&HEADER_LEN.to_le_bytes());
    buf.extend_from_slice(application_data);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_redact() {
        assert_eq!("NTLM".parse::<SspiPackage>().unwrap(), SspiPackage::Ntlm);
        assert!("digest".parse::<SspiPackage>().is_err());
        assert!(!format!("{:?}", Credentials::new("u", "secret")).contains("secret"));
        let mut credentials = Credentials::new("u", "p");
        credentials.kdc_url = Some(String::from("https://gateway.example.com:8443/jet/KdcProxy/token"));
        let debug = format!("{credentials:?}");
        assert!(
            debug.contains("https://gateway.example.com:8443\"") && !debug.contains("token"),
            "{debug}"
        );
        assert_eq!(origin("tcp://dc.example.com"), "tcp://dc.example.com");
    }

    /// What was asked for, or an error: never the other library without a word.
    #[test]
    fn the_library_of_credentials() {
        let refusal = |credentials: &Credentials| credentials.checked_backend().unwrap_err().to_string();
        let account = Credentials::new("EXAMPLE\\alice", "x");
        assert_eq!(account.checked_backend().unwrap(), SspiBackend::Portable);
        let nobody = Credentials::default().with_backend(SspiBackend::Portable);
        assert!(refusal(&nobody).contains("needs a user name"));

        let url = "https://gateway.example.com/KdcProxy";
        let portable = account.clone().with_kdc_url(url);
        assert_eq!(portable.checked_backend().unwrap(), SspiBackend::Portable);
        let system = account.with_backend(SspiBackend::System);
        if SspiBackend::system_available() {
            assert!(!system.is_current_user());
            for credentials in [system, Credentials::current_user(), Credentials::default()] {
                assert_eq!(credentials.checked_backend().unwrap(), SspiBackend::System);
                assert!(refusal(&credentials.with_kdc_url(url)).contains("takes no KDC URL"));
            }
        } else {
            assert!(refusal(&system).contains("not available"));
            assert!(refusal(&Credentials::current_user()).contains("not available"));
            assert!(refusal(&Credentials::default()).contains("needs a user name"));
        }
    }

    #[test]
    fn channel_bindings_layout() {
        let data = tls_server_end_point(&[0xAA; 32]);
        assert_eq!(data.len(), 21 + 32);
        let cb = sec_channel_bindings(&data).unwrap();
        assert_eq!(cb.len(), 32 + data.len());
        assert_eq!(cb[24..28], u32::try_from(data.len()).unwrap().to_le_bytes());
        assert_eq!(cb[28..32], 32u32.to_le_bytes());
        assert_eq!(cb[32..], data[..]);
        assert_eq!(
            SaslOptions::tls(Some(&[1, 2])).channel_bindings.as_deref(),
            Some(&b"tls-server-end-point:\x01\x02"[..])
        );
    }
}
