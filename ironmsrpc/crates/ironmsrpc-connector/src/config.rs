//! Bind settings and credentials.

use core::fmt;

use ironmsrpc_pdu::{AuthLevel, BindTimeFeatures, DEFAULT_MAX_FRAG, SyntaxId};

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

/// The user to authenticate as.
#[derive(Clone)]
pub struct Credentials {
    /// `DOMAIN\user`, `user@REALM` or `user`.
    pub username: String,
    pub password: String,
    /// The domain of a plain `user`.
    pub domain: Option<String>,
    pub package: AuthPackage,
    /// The KDC for Kerberos (`tcp://kdc.example.com:88`), found through DNS when `None`.
    pub kdc_url: Option<String>,
    /// The workstation name sent with NTLM and Kerberos.
    pub client_name: String,
}

impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            domain: None,
            package: AuthPackage::default(),
            kdc_url: None,
            client_name: default_client_name(),
        }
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
            .field("kdc_url", &self.kdc_url.as_deref().map(url_host))
            .field("client_name", &self.client_name)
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
}
