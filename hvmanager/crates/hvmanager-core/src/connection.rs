//! Connection configuration for local and remote Hyper-V hosts over WMI (WinRM or DCOM).

use std::sync::Arc;

use ironwmi::{AuthPackage, Credentials, SspiBackend, WinRmConnector};
use serde::{Deserialize, Serialize};

use crate::error::{HvError, Result};

/// Transport protocol used to reach the Hyper-V host's WMI namespace (`root\virtualization\v2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    /// Try WinRM (HTTP 5985 with message encryption) first, then fall back to DCOM (port 135).
    #[default]
    Auto,
    /// WS-Management over HTTP (port 5985) with SPNEGO/NTLM/Kerberos message encryption.
    WinRmHttp,
    /// WS-Management over HTTPS (port 5986) using TLS (rustls + aws-lc-rs).
    WinRmHttps,
    /// WS-Management over HTTP with CredSSP credential delegation.
    WinRmCredSsp,
    /// Classic WMI over DCOM / MS-RPC (port 135 + dynamic endpoint).
    Dcom,
}

impl TransportKind {
    /// Human-readable label shown in dialogs and status bars.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Automatic (WinRM / DCOM)",
            Self::WinRmHttp => "WinRM (HTTP 5985)",
            Self::WinRmHttps => "WinRM (HTTPS 5986)",
            Self::WinRmCredSsp => "WinRM (CredSSP)",
            Self::Dcom => "DCOM (RPC 135)",
        }
    }

    /// All transport options in UI display order.
    pub const ALL: [Self; 5] = [
        Self::Auto,
        Self::WinRmHttp,
        Self::WinRmHttps,
        Self::WinRmCredSsp,
        Self::Dcom,
    ];
}

/// Authentication mechanism for WMI connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethod {
    /// SPNEGO Negotiate (Kerberos when available, otherwise NTLM).
    #[default]
    Negotiate,
    /// NTLM authentication.
    Ntlm,
    /// Kerberos authentication.
    Kerberos,
}

impl AuthMethod {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate (Kerberos / NTLM)",
            Self::Ntlm => "NTLM",
            Self::Kerberos => "Kerberos",
        }
    }

    pub const ALL: [Self; 3] = [Self::Negotiate, Self::Ntlm, Self::Kerberos];

    pub(crate) const fn to_ironwmi(self) -> AuthPackage {
        match self {
            Self::Negotiate => AuthPackage::Negotiate,
            Self::Ntlm => AuthPackage::Ntlm,
            Self::Kerberos => AuthPackage::Kerberos,
        }
    }
}

/// Saved or active connection target for a Hyper-V host.
///
/// Passwords are never persisted to disk (`#[serde(skip)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConnectionConfig {
    /// Hostname, FQDN, IP address, or `localhost`.
    pub host: String,
    /// Optional custom display label in the server tree.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Preferred WMI transport.
    #[serde(default)]
    pub transport: TransportKind,
    /// Optional custom port override (0 or `None` uses the transport default: 5985 / 5986 / 135).
    #[serde(default)]
    pub port: Option<u16>,
    /// Authentication package.
    #[serde(default)]
    pub auth_method: AuthMethod,
    /// Authenticate with the current OS user token (Windows SSPI) without specifying a password.
    #[serde(default)]
    pub use_current_user: bool,
    /// Explicit username (`DOMAIN\user`, `user@domain.com`, or local `user`).
    #[serde(default)]
    pub username: String,
    /// Explicit password (in-memory only; never written to disk).
    #[serde(skip)]
    pub password: String,
    /// Optional KDC URL (`tcp://dc:88` or `https://gateway/KdcProxy`) for cross-platform Kerberos.
    #[serde(default)]
    pub kdc_url: Option<String>,
    /// Allow invalid/self-signed certificates when using WinRM HTTPS.
    #[serde(default)]
    pub accept_invalid_certs: bool,
    /// Allow NTLM credential delegation when using CredSSP.
    #[serde(default)]
    pub allow_ntlm_delegation: bool,
}

impl ServerConnectionConfig {
    /// Create a default configuration targeting the local machine using the current OS user.
    pub fn local() -> Self {
        let local_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "localhost".to_owned());
        Self {
            host: "localhost".to_owned(),
            display_name: Some(local_name),
            transport: TransportKind::Auto,
            port: None,
            auth_method: AuthMethod::Negotiate,
            use_current_user: cfg!(windows),
            username: String::new(),
            password: String::new(),
            kdc_url: None,
            accept_invalid_certs: false,
            allow_ntlm_delegation: false,
        }
    }

    /// Create a configuration targeting a remote Hyper-V host with explicit credentials.
    pub fn remote(host: impl Into<String>, username: impl Into<String>, password: impl Into<String>) -> Self {
        let host = host.into();
        Self {
            display_name: Some(host.clone()),
            host,
            transport: TransportKind::Auto,
            port: None,
            auth_method: AuthMethod::Negotiate,
            use_current_user: false,
            username: username.into(),
            password: password.into(),
            kdc_url: None,
            accept_invalid_certs: false,
            allow_ntlm_delegation: false,
        }
    }

    /// The same credentials and transport for another host, such as the other side of a replication.
    #[must_use]
    pub fn for_host(&self, host: &str) -> Self {
        Self {
            host: host.trim().to_owned(),
            display_name: Some(host.trim().to_owned()),
            ..self.clone()
        }
    }

    /// Label shown in the server navigation tree.
    pub fn label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&self.host)
    }

    /// Normalized host string with optional port suffix.
    pub fn host_with_port(&self) -> String {
        match self.port {
            Some(port) if port > 0 && !self.host.contains(':') => format!("{}:{port}", self.host),
            _ => self.host.clone(),
        }
    }

    /// Whether this configuration targets the local loopback machine.
    pub fn is_local(&self) -> bool {
        let h = self.host.trim();
        h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1" || h == "."
    }

    /// Build `ironwmi::Credentials` from this configuration.
    pub fn to_ironwmi_credentials(&self) -> Result<Credentials> {
        let package = self.auth_method.to_ironwmi();
        if self.use_current_user {
            #[cfg(windows)]
            {
                let mut creds = Credentials::current_user()
                    .with_package(package)
                    .with_backend(SspiBackend::System);
                if let Some(kdc) = self.kdc_url.as_deref().filter(|s| !s.trim().is_empty()) {
                    creds = creds.with_kdc_url(kdc);
                }
                return Ok(creds);
            }
            #[cfg(not(windows))]
            {
                return Err(HvError::InvalidInput(
                    "Current-user SSPI authentication is only available on Windows; provide credentials instead."
                        .to_owned(),
                ));
            }
        }

        if self.username.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Username is required when not using current-user authentication.".to_owned(),
            ));
        }

        let mut creds = Credentials::new(self.username.trim(), &self.password)
            .with_package(package)
            .with_backend(SspiBackend::Portable);
        if let Some(kdc) = self.kdc_url.as_deref().filter(|s| !s.trim().is_empty()) {
            creds = creds.with_kdc_url(kdc);
        }
        Ok(creds)
    }

    /// How to reach the WinRM service of the host. For [`TransportKind::Dcom`], that of [`TransportKind::Auto`].
    pub(crate) fn winrm_connector(&self) -> Result<WinRmConnector> {
        let credentials = self.to_ironwmi_credentials()?;
        let target = self.host_with_port();
        Ok(match self.transport {
            TransportKind::Auto | TransportKind::WinRmHttp | TransportKind::Dcom => {
                WinRmConnector::http(&target, credentials)
            }
            TransportKind::WinRmHttps => WinRmConnector::https(&target, credentials, self.build_tls_config()?),
            TransportKind::WinRmCredSsp => {
                let connector = WinRmConnector::credssp(&target, credentials);
                if self.allow_ntlm_delegation {
                    connector.allow_ntlm_delegation()
                } else {
                    connector
                }
            }
        })
    }

    /// Build a `rustls::ClientConfig` for WinRM HTTPS when requested.
    pub(crate) fn build_tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        if self.accept_invalid_certs {
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| HvError::Tls(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
                .with_no_client_auth();
            Ok(Arc::new(config))
        } else {
            // Those that this computer trusts: a host often has a certificate of its domain.
            let native = rustls_native_certs::load_native_certs();
            if native.certs.is_empty() {
                let reasons: Vec<_> = native.errors.iter().map(ToString::to_string).collect();
                let reasons = reasons.join("; ");
                return Err(HvError::Tls(format!(
                    "This computer has no trusted certification authority. {reasons}"
                )));
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(native.certs);
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| HvError::Tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        }
    }
}

/// Optional insecure verifier for self-signed WinRM HTTPS certificates when explicitly enabled by the user.
#[derive(Debug)]
struct AcceptAnyCertVerifier;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
