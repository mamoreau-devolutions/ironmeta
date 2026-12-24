//! Bind settings and credentials.

use core::fmt;
use core::str::FromStr;

use ironmsrpc_pdu::{AuthLevel, BindTimeFeatures, DEFAULT_MAX_FRAG, SyntaxId};

use crate::{ConnectorError, ConnectorResult};

/// The settings of a bind.
#[derive(Debug, Clone)]
pub struct BindConfig {
    /// The interfaces to bind, each with its version. Each gets one presentation context per transfer syntax.
    pub interfaces: Vec<SyntaxId>,
    /// Offer NDR64 next to NDR. When the server accepts both, the association uses NDR64, as Windows does.
    pub ndr64: bool,
    /// Bind time features to offer ([MS-RPCE] 3.3.1.5.3); empty to not negotiate.
    pub bind_time_features: BindTimeFeatures,
    pub max_xmit_frag: u16,
    pub max_recv_frag: u16,
    /// 0 for a new association group, or the group to join.
    pub assoc_group_id: u32,
    /// The protection of the calls, when the bind is authenticated. `PKT` and `CALL` are raised to
    /// `PKT_INTEGRITY`, and `DEFAULT` means `CONNECT` ([MS-RPCE] 2.2.1.1.8).
    pub auth_level: AuthLevel,
    /// Offer header signing (`PFC_SUPPORT_HEADER_SIGN`): the protection then covers the PDU headers too.
    pub header_signing: bool,
    /// Add a verification trailer to the requests of a protected association ([MS-RPCE] 2.2.2.13), as Windows
    /// does: it restates, under the protection, what the bind exchanged in the clear (the header signing offer,
    /// the presentation contexts), so that the server detects a change made on the way.
    ///
    /// The trailer starts 4-byte aligned, so a stub whose length is not a multiple of 4 is followed by up to 3
    /// zero octets, which the server cannot tell from the stub before it unmarshals it: an NDR stub ignores them,
    /// but a service that reads raw octets sees them. Windows clients send the trailer on the first request of an
    /// association and of each presentation context.
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
    pub verification_trailer: bool,
}

impl BindConfig {
    pub fn new(interfaces: Vec<SyntaxId>) -> Self {
        Self {
            interfaces,
            ndr64: true,
            bind_time_features: BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING
                | BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN,
            max_xmit_frag: DEFAULT_MAX_FRAG,
            max_recv_frag: DEFAULT_MAX_FRAG,
            assoc_group_id: 0,
            auth_level: AuthLevel::PKT_PRIVACY,
            header_signing: true,
            verification_trailer: true,
        }
    }

    #[must_use]
    pub fn with_auth_level(mut self, level: AuthLevel) -> Self {
        self.auth_level = level;
        self
    }

    /// Whether to add a [verification trailer](Self::verification_trailer) (by default, yes).
    #[must_use]
    pub fn with_verification_trailer(mut self, verification_trailer: bool) -> Self {
        self.verification_trailer = verification_trailer;
        self
    }

    #[must_use]
    pub fn with_ndr64(mut self, ndr64: bool) -> Self {
        self.ndr64 = ndr64;
        self
    }

    #[must_use]
    pub fn with_assoc_group_id(mut self, assoc_group_id: u32) -> Self {
        self.assoc_group_id = assoc_group_id;
        self
    }

    /// The level the association applies: `PKT` and `CALL` become `PKT_INTEGRITY`, `DEFAULT` becomes `CONNECT`.
    pub(crate) fn effective_auth_level(&self) -> AuthLevel {
        match self.auth_level {
            AuthLevel::DEFAULT => AuthLevel::CONNECT,
            AuthLevel::CALL | AuthLevel::PKT => AuthLevel::PKT_INTEGRITY,
            level => level,
        }
    }
}

/// The security package to authenticate with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthPackage {
    /// SPNEGO (`RPC_C_AUTHN_GSS_NEGOTIATE`): Kerberos when a KDC is reachable, NTLM otherwise.
    Negotiate,
    /// Raw NTLM (`RPC_C_AUTHN_WINNT`), finished with an auth3 PDU.
    #[default]
    Ntlm,
    /// Raw Kerberos (`RPC_C_AUTHN_GSS_KERBEROS`), in the DCE style of [MS-KILE] 3.4.5.1.
    Kerberos,
}

/// The security library that authenticates, chosen for each connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// The system's when no user name is given (to log in as the current user) and the platform has one; sspi-rs otherwise.
    Auto,
    /// sspi-rs: portable, needs a user name and a password.
    #[default]
    Portable,
    /// Windows' own SSPI. It uses the Kerberos tickets, the KDC discovery and the policies of the machine: as
    /// [`Credentials::kdc_url`], it takes only that of a KDC proxy (`https://`) whose certificate the machine trusts. An
    /// error on other systems.
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The library that `Auto` stands for with these credentials.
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

/// The logon session of a Windows user: an application may impersonate one user after another
/// ([`Credentials::with_current_logon`]).
#[derive(Clone)]
pub struct CurrentLogon(
    /// Why Windows did not tell, for the connection to fail with.
    #[cfg(windows)]
    pub(crate) Result<system_sspi::CurrentUser, system_sspi::Error>,
    #[cfg(not(windows))] core::convert::Infallible,
);

impl CurrentLogon {
    /// Runs `f` on the calling thread as this user.
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> ConnectorResult<T> {
        #[cfg(windows)]
        {
            let _impersonation = self.0.as_ref().map_err(Clone::clone)?.impersonate()?;
            Ok(f())
        }
        #[cfg(not(windows))]
        {
            let _ = f;
            match self.0 {}
        }
    }
}

impl fmt::Debug for CurrentLogon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentLogon").finish_non_exhaustive()
    }
}

/// The user to authenticate as.
#[derive(Clone)]
pub struct Credentials {
    /// `DOMAIN\user`, `user@REALM` or `user`. With the system's library, empty for the current user.
    pub username: String,
    pub password: String,
    /// The domain of a plain `user`.
    pub domain: Option<String>,
    pub package: AuthPackage,
    /// The security library: sspi-rs by default.
    pub backend: SspiBackend,
    /// The KDC for Kerberos (`tcp://kdc.example.com:88`), found through DNS when `None`. sspi-rs only.
    pub kdc_url: Option<String>,
    /// The workstation name sent with NTLM and Kerberos. sspi-rs only: Windows sends the name of the machine.
    pub client_name: String,
    /// Who the current user is ([`Credentials::with_current_logon`]). When missing, the user of the thread that makes the
    /// security context.
    pub logon: Option<CurrentLogon>,
}

impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            domain: None,
            package: AuthPackage::default(),
            backend: SspiBackend::default(),
            kdc_url: None,
            client_name: default_client_name(),
            logon: None,
        }
    }

    /// The current Windows user, without a password, through the system's library.
    ///
    /// Set the package too: this keeps the default one, NTLM, while a domain usually wants
    /// [`AuthPackage::Negotiate`].
    pub fn current_user() -> Self {
        Self::new("", "").with_backend(SspiBackend::System)
    }

    #[must_use]
    pub fn with_backend(mut self, backend: SspiBackend) -> Self {
        self.backend = backend;
        self
    }

    /// When these stand for the current user, makes them stand for the user of the calling thread from now on, on any
    /// thread. Does nothing for other credentials, or when it was done already.
    ///
    /// A caller that impersonates its users calls this while it does. A DCOM client and an authentication to an RPC over
    /// HTTP proxy, which open connections long after, do it when they are made.
    #[must_use]
    pub fn with_current_logon(self) -> Self {
        #[cfg(windows)]
        if self.logon.is_none() && self.is_current_user() {
            return Self {
                logon: Some(CurrentLogon(system_sspi::CurrentUser::new())),
                ..self
            };
        }
        self
    }

    /// Whether these stand for the current user.
    pub fn is_current_user(&self) -> bool {
        self.username.is_empty() && self.backend.resolve(self) == SspiBackend::System
    }

    /// The library to use, `Portable` or `System`; an error when it cannot do what these ask for.
    pub fn checked_backend(&self) -> ConnectorResult<SspiBackend> {
        let backend = self.backend.resolve(self);
        if backend == SspiBackend::System {
            if !SspiBackend::system_available() {
                return Err(ConnectorError::config(
                    "the system's SSPI library was asked for, and only Windows has one: choose sspi-rs",
                ));
            }
            #[cfg(windows)]
            self.system_kdc_proxy()?;
        } else if self.username.is_empty() {
            return Err(ConnectorError::config(
                "sspi-rs needs a user name: only the system's SSPI library of Windows logs in as the current user",
            ));
        }
        Ok(backend)
    }

    /// The KDC proxy for Windows, which finds a KDC by itself.
    #[cfg(windows)]
    pub(crate) fn system_kdc_proxy(&self) -> ConnectorResult<Option<system_sspi::KdcProxy>> {
        let proxy = self.kdc_url.as_deref().map(system_sspi::KdcProxy::from_url).transpose();
        proxy.map_err(|e| {
            ConnectorError::config(format!(
                "the system's SSPI library finds the KDC by itself, or takes the URL of a KDC proxy: {e}"
            ))
        })
    }

    #[must_use]
    pub fn with_package(mut self, package: AuthPackage) -> Self {
        self.package = package;
        self
    }

    #[must_use]
    pub fn with_kdc_url(mut self, kdc_url: impl Into<String>) -> Self {
        self.kdc_url = Some(kdc_url.into());
        self
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("domain", &self.domain)
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("kdc_url", &self.kdc_url.as_deref().map(url_host))
            .field("client_name", &self.client_name)
            .field("logon", &self.logon)
            .finish()
    }
}

/// The host and port of `url`, to name it in a log or an error: the rest of a gateway's URL has a token.
pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    authority.rsplit_once('@').map_or(authority, |(_, host)| host)
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("ironmsrpc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secret() {
        for url in [
            "https://gw:7171/jet/KdcProxy/made-up-token",
            "https://made-up:made-up@gw:7171?token=made-up",
            "https://gw:7171#made-up",
        ] {
            let credentials = Credentials::new("user", "made-up").with_kdc_url(url);
            let shown = format!("{credentials:?}");
            assert!(shown.contains(r#"kdc_url: Some("gw:7171")"#), "{shown}");
            assert!(!shown.contains("made-up"), "{shown}");
        }
        assert_eq!(url_host("tcp://[2001:db8::1]:88"), "[2001:db8::1]:88");
        assert_eq!(url_host("kdc.example.com"), "kdc.example.com");
        assert_eq!(url_host(""), "");
    }

    #[test]
    fn names_of_the_libraries() {
        for (name, backend) in [
            ("auto", SspiBackend::Auto),
            ("sspi-rs", SspiBackend::Portable),
            ("system", SspiBackend::System),
            ("System", SspiBackend::System),
        ] {
            assert_eq!(name.parse::<SspiBackend>().unwrap(), backend);
        }
        assert!("gssapi".parse::<SspiBackend>().is_err());
    }

    /// What was asked for, or an error: never the other library without a word.
    #[test]
    fn the_library_of_credentials() {
        let refusal = |credentials: &Credentials| credentials.checked_backend().unwrap_err().to_string();
        let account = Credentials::new("EXAMPLE\\alice", "x");
        assert_eq!(account.checked_backend().unwrap(), SspiBackend::Portable);
        let auto = account.clone().with_backend(SspiBackend::Auto);
        assert_eq!(auto.checked_backend().unwrap(), SspiBackend::Portable);
        assert!(refusal(&Credentials::new("", "")).contains("needs a user name"));

        let url = "https://gw.example.com/KdcProxy";
        let anyone = Credentials::new("", "").with_backend(SspiBackend::Auto);
        let kdc = "tcp://dc.example.com:88";
        let system = account.with_backend(SspiBackend::System);
        if SspiBackend::system_available() {
            assert_eq!(system.checked_backend().unwrap(), SspiBackend::System);
            assert_eq!(anyone.checked_backend().unwrap(), SspiBackend::System);
            assert!(anyone.is_current_user() && Credentials::current_user().is_current_user());
            assert!(!system.is_current_user());
            for credentials in [system, anyone, Credentials::current_user()] {
                let proxied = credentials.clone().with_kdc_url(url);
                assert_eq!(proxied.checked_backend().unwrap(), SspiBackend::System);
                assert!(refusal(&credentials.with_kdc_url(kdc)).contains("finds the KDC by itself"));
            }
        } else {
            assert!(refusal(&system).contains("only Windows has one"));
            assert!(refusal(&Credentials::current_user()).contains("only Windows has one"));
            assert!(refusal(&anyone).contains("needs a user name"));
        }
    }
}
