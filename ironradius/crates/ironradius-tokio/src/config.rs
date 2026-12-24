use core::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ironradius_core::{MessageAuthenticator, RADSEC_SECRET, RetryPolicy, Secret};

/// A RADIUS server.
#[derive(Debug, Clone)]
pub struct Server {
    /// A name or an address. Each address of a name is tried.
    pub host: String,
    pub port: u16,
    /// Where accounting goes: the same port as the rest over TLS.
    pub accounting_port: u16,
    pub secret: Secret,
    pub transport: Transport,
    /// [`MessageAuthenticator::Optional`] is for an old server without it, and says what that gives up.
    pub message_authenticator: MessageAuthenticator,
}

impl Server {
    /// Over UDP, on the ports 1812 and 1813.
    pub fn udp(host: impl Into<String>, secret: impl Into<Secret>) -> Self {
        Self {
            host: host.into(),
            port: 1812,
            accounting_port: 1813,
            secret: secret.into(),
            transport: Transport::Udp,
            message_authenticator: MessageAuthenticator::Required,
        }
    }

    /// Over TCP ([RFC 6613]), on the ports 1812 and 1813. It protects no more than UDP does.
    ///
    /// [RFC 6613]: https://www.rfc-editor.org/rfc/rfc6613
    pub fn tcp(host: impl Into<String>, secret: impl Into<Secret>) -> Self {
        Self {
            transport: Transport::Tcp,
            ..Self::udp(host, secret)
        }
    }

    /// Over TLS (RadSec, [RFC 6614]), on the port 2083.
    ///
    /// [RFC 6614]: https://www.rfc-editor.org/rfc/rfc6614
    pub fn tls(host: impl Into<String>, options: TlsOptions) -> Self {
        Self {
            port: 2083,
            accounting_port: 2083,
            transport: Transport::Tls(options),
            ..Self::udp(host, RADSEC_SECRET)
        }
    }

    /// The same port for everything.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self.accounting_port = port;
        self
    }
}

#[derive(Debug, Clone)]
pub enum Transport {
    Udp,
    Tcp,
    Tls(TlsOptions),
}

/// How to check the server, and how to prove the client, over TLS.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// More trusted issuers, PEM or DER.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, and not the issuers that the system trusts. For RADIUS, whose servers often have a private
    /// issuer, this keeps the others out.
    pub exclude_system_roots: bool,
    /// Accept any certificate: only for tests, since anybody can then pose as the server.
    pub trust_server_certificate: bool,
    /// The name in the server's certificate, when it is not the host.
    pub server_name: Option<String>,
    /// Most servers ask for one.
    pub client_certificate: Option<ClientCertificate>,
}

#[derive(Clone)]
pub struct ClientCertificate {
    /// The chain, the client's own first: PEM, or one in DER.
    pub certificates: Vec<u8>,
    /// PEM, or PKCS#8 in DER.
    pub private_key: Vec<u8>,
}

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientCertificate(***)")
    }
}

/// The settings of a [`Client`](crate::Client).
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// In order: the first that is not known to be down gets the requests.
    pub servers: Vec<Server>,
    /// For each server.
    pub retry: RetryPolicy,
    /// For TCP and TLS.
    pub connect_timeout: Duration,
    /// How long a server that did not answer comes after the others.
    pub dead_time: Duration,
    /// `NAS-Identifier`, which names this client to the server.
    pub nas_identifier: Option<String>,
    /// `NAS-IP-Address`. A server that has a rule for it needs the address by which it knows this client.
    pub nas_ip: Option<IpAddr>,
}

impl ClientConfig {
    pub fn new(servers: Vec<Server>) -> Self {
        Self {
            servers,
            retry: RetryPolicy::default(),
            connect_timeout: Duration::from_secs(10),
            dead_time: Duration::from_secs(60),
            nas_identifier: Some("ironradius".to_owned()),
            nas_ip: None,
        }
    }
}
