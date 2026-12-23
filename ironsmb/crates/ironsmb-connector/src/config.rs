//! Client configuration and credentials.

use core::fmt;
use core::str::FromStr;

use ironsmb_crypto::{Cipher, SigningAlgorithm};
use ironsmb_pdu::Dialect;
use ironsmb_pdu::compression::CompressionAlgorithm;

use crate::{ConnectorError, ConnectorResult};

/// When the client encrypts messages (SMB 3.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionMode {
    /// Never encrypt; sessions and shares that require encryption fail.
    Disabled,
    /// Encrypt when the server requires it for the session or the share.
    #[default]
    Auto,
    /// Encrypt every message after authentication; fail when the server does not support encryption.
    Required,
}

impl FromStr for EncryptionMode {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "disabled" | "off" | "no" | "false" => Ok(Self::Disabled),
            "auto" | "default" => Ok(Self::Auto),
            "required" | "on" | "yes" | "true" | "always" => Ok(Self::Required),
            other => Err(ConnectorError::config(format!("unknown encryption mode `{other}`"))),
        }
    }
}

/// Settings of an SMB client connection.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Dialects to offer. The server picks the highest one it supports.
    pub dialects: Vec<Dialect>,
    /// Identifies this client; random by default.
    pub client_guid: [u8; 16],
    /// Require signed messages even when the server does not.
    pub require_signing: bool,
    /// Sign every request of an authenticated session, even when neither side requires signing (the default).
    /// Off, requests are signed only when signing is required ([MS-SMB2] 3.2.4.1.1), as Windows clients do,
    /// and the requests that always are (the TREE_CONNECTs of SMB 3.1.1, FSCTL_VALIDATE_NEGOTIATE_INFO);
    /// responses that are signed are still verified.
    pub always_sign: bool,
    pub encryption: EncryptionMode,
    /// Ciphers to offer (3.1.1), most preferred first.
    pub ciphers: Vec<Cipher>,
    /// Signing algorithms to offer (3.1.1), most preferred first.
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// Workstation name sent with NTLM.
    pub client_name: String,
    /// Compression algorithms to offer (3.1.1), most preferred first, chained; empty offers none. By default
    /// all of [`CompressionAlgorithm::SUPPORTED`]: the server only compresses what the client asks it to.
    pub compression: Vec<CompressionAlgorithm>,
    /// Compress WRITE requests and ask for compressed READ responses on every share, when compression was
    /// negotiated ([MS-SMB2] `CompressWrite`, `CompressRead`). Shares that ask for it (`SMB2_SHAREFLAG_COMPRESS_DATA`)
    /// get it anyway.
    pub compress_data: bool,
    /// Longest a connection may take, 30 seconds by default, from opening it to the end of the negotiation, for the
    /// drivers that time requests (ironsmb-tokio). `None` leaves it to the system.
    pub connect_timeout: Option<core::time::Duration>,
    /// How long a request waits for the server, one minute by default (as Windows clients do), for the drivers that
    /// time requests (ironsmb-tokio): from its call, turn and credits included, to its final response. The time starts
    /// again whenever the server answers a request sent earlier, so that a slow link has the time to carry what is
    /// ahead. Applies from NEGOTIATE on, and to the connections made from this one (channels, reconnections). `None`
    /// waits as long as the connection lives.
    ///
    /// Requests that wait for something else than the server have no timeout, only their caller's: a lock that waits
    /// for its range, change notifications, what is done with an open named pipe (except listing the shares), and the
    /// requests that a proxy passes on (`Session::request_raw`).
    pub request_timeout: Option<core::time::Duration>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        let mut client_guid = [0u8; 16];
        // A fixed GUID only weakens multichannel and lease identification, so a random failure is not fatal.
        let _ = getrandom::fill(&mut client_guid);
        Self {
            dialects: Dialect::ALL.to_vec(),
            client_guid,
            require_signing: false,
            always_sign: true,
            encryption: EncryptionMode::Auto,
            ciphers: Cipher::PREFERENCE.to_vec(),
            signing_algorithms: vec![
                SigningAlgorithm::AesGmac,
                SigningAlgorithm::AesCmac,
                SigningAlgorithm::HmacSha256,
            ],
            client_name: default_client_name(),
            compression: CompressionAlgorithm::SUPPORTED.to_vec(),
            compress_data: false,
            connect_timeout: Some(core::time::Duration::from_secs(30)),
            request_timeout: Some(core::time::Duration::from_secs(60)),
        }
    }
}

impl ClientConfig {
    /// Offers only dialects between `min` and `max` (inclusive).
    pub fn with_dialect_range(mut self, min: Dialect, max: Dialect) -> Self {
        self.dialects = Dialect::ALL.into_iter().filter(|d| *d >= min && *d <= max).collect();
        self
    }

    pub(crate) fn validate(&self) -> ConnectorResult<()> {
        if self.dialects.is_empty() {
            return Err(ConnectorError::config("no dialect to offer"));
        }
        if let Some(d) = self.dialects.iter().find(|d| !d.is_known()) {
            return Err(ConnectorError::config(format!("unsupported dialect {d}")));
        }
        if self.encryption == EncryptionMode::Required && !self.dialects.iter().any(|d| d.is_smb3()) {
            return Err(ConnectorError::config("encryption requires an SMB 3.x dialect"));
        }
        if let Some(a) = self
            .compression
            .iter()
            .find(|a| !CompressionAlgorithm::SUPPORTED.contains(a))
        {
            return Err(ConnectorError::config(format!(
                "unsupported compression algorithm {}",
                a.name()
            )));
        }
        if self.encryption != EncryptionMode::Disabled && self.ciphers.is_empty() {
            return Err(ConnectorError::config("no cipher to offer"));
        }
        Ok(())
    }
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("IRONSMB"))
}

/// SSPI security package used for authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiPackage {
    /// SPNEGO: Kerberos, falling back to NTLM.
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
    /// The operating system's security library: SSPI on Windows, an error elsewhere (no GSSAPI yet). It uses the Kerberos
    /// tickets, the KDC discovery and the policies of the machine, so it takes no [`Credentials::kdc_url`].
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The backend `Auto` stands for with these credentials (anonymous ones use none).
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
            "system" | "native" | "windows" | "sspi" | "gssapi" => Ok(Self::System),
            other => Err(ConnectorError::config(format!("unknown SSPI library `{other}`"))),
        }
    }
}

/// Credentials of an SMB session.
#[derive(Clone, Default)]
pub struct Credentials {
    pub package: SspiPackage,
    /// Security library: `sspi-rs` or the system's.
    pub backend: SspiBackend,
    /// User name, as `user`, `DOMAIN\user` or `user@REALM`. With the system library, leave it empty to log in as
    /// the current user.
    pub username: String,
    pub password: String,
    /// NetBIOS domain name, when not part of `username`.
    pub domain: Option<String>,
    /// KDC address, such as `tcp://dc.example.com:88`, or a KDC proxy URL such as
    /// `https://gateway.example.com/KdcProxy` (served by ironsmb-tokio with its `kdc-proxy` feature, or by the browser). When missing, the KDC is
    /// discovered. `sspi-rs` only.
    pub kdc_url: Option<String>,
    /// Service principal name. Defaults to `cifs/<host>`.
    pub spn: Option<String>,
    /// Logs in as nobody ([`Credentials::anonymous`]); the other fields mean nothing then.
    pub anonymous: bool,
    /// Who the current user is ([`Credentials::with_current_logon`]). When missing, the user of the thread that
    /// authenticates.
    pub logon: Option<CurrentLogon>,
}

/// The logon session of a Windows user: an application may impersonate one user after another.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CurrentLogon(
    #[cfg(windows)] pub(crate) system_sspi::CurrentUser,
    #[cfg(not(windows))] core::convert::Infallible,
);

impl fmt::Debug for CurrentLogon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentLogon").finish_non_exhaustive()
    }
}

impl Credentials {
    /// NTLM or Kerberos (Negotiate) credentials for `username` (`user`, `DOMAIN\user` or `user@REALM`).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            ..Self::default()
        }
    }

    /// The current Windows user, through the system security library.
    pub fn current_user() -> Self {
        Self {
            backend: SspiBackend::System,
            ..Self::default()
        }
    }

    /// Nobody: a null session, on every platform. A server lets it do little, if it takes it at all, and nothing signs
    /// or encrypts it. It is no guest: that is a user name which the server knows as such or does not know, given like
    /// any other ([`SessionInfo::is_guest`](crate::SessionInfo::is_guest) tells).
    pub fn anonymous() -> Self {
        Self {
            anonymous: true,
            ..Self::default()
        }
    }

    pub fn with_package(mut self, package: SspiPackage) -> Self {
        self.package = package;
        self
    }

    /// `true` when making a [`SessionSetup`](crate::SessionSetup) with these, and its steps, may block: Kerberos talks to
    /// the KDC, and with the system's library a login may also wait for another one of the same account, NTLM too. Do both
    /// on a thread that may wait.
    pub fn may_block(&self) -> bool {
        !self.anonymous && (self.package != SspiPackage::Ntlm || self.backend.resolve(self) == SspiBackend::System)
    }

    /// When these stand for the current user, makes them stand for the user of the calling thread from now on, on any
    /// thread. The clients do this for a session, which may authenticate again long after. Does nothing for other
    /// credentials, or when it was done already.
    ///
    /// A caller that impersonates its users calls this while it does, and may then connect from another thread. The
    /// credentials and their clones keep the logon session alive: there is nothing to close.
    pub fn with_current_logon(self) -> ConnectorResult<Self> {
        #[cfg(windows)]
        if !self.anonymous
            && self.username.is_empty()
            && self.backend.resolve(&self) == SspiBackend::System
            && self.logon.is_none()
        {
            return Ok(Self {
                logon: Some(CurrentLogon(system_sspi::CurrentUser::new()?)),
                ..self
            });
        }
        Ok(self)
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("kdc_host", &self.kdc_url.as_deref().map(crate::url_host))
            .field("spn", &self.spn)
            .field("anonymous", &self.anonymous)
            .field("logon", &self.logon)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_range() {
        let config = ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2);
        assert_eq!(
            config.dialects,
            [Dialect::SMB_2_1, Dialect::SMB_3_0, Dialect::SMB_3_0_2]
        );
        assert!(config.validate().is_ok());
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_1)
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn parse_modes() {
        assert_eq!("Required".parse::<EncryptionMode>().unwrap(), EncryptionMode::Required);
        assert_eq!("ntlm".parse::<SspiPackage>().unwrap(), SspiPackage::Ntlm);
        assert_eq!("sspi-rs".parse::<SspiBackend>().unwrap(), SspiBackend::Portable);
        let credentials = Credentials {
            kdc_url: Some(String::from("https://gateway/KdcProxy/secret")),
            ..Credentials::new("u", "secret")
        };
        let text = format!("{credentials:?}");
        assert!(text.contains("gateway") && !text.contains("secret"), "{text}");
    }
}
