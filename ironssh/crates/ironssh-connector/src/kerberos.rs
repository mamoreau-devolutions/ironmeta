//! A Kerberos GSS-API client context for `gssapi-with-mic`, through sspi-rs.
//!
//! sspi-rs produces the context establishment tokens (the AP-REQ, framed as a GSS-API initial context token)
//! but has no `GSS_GetMIC`, so the MIC token ([RFC 4121] section 4.2.6.1) is built here from the context's
//! session key, with the keyed checksum of picky-krb.
//!
//! [`KerberosContext::step`] talks to the KDC and blocks: run it where blocking is allowed (such as
//! `spawn_blocking`). [`KerberosContext::step_async`] sends the KDC exchanges through an
//! [`AsyncNetworkClient`] instead (an HTTP client in a runtime, `fetch` in a browser).
//!
//! [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.6.1

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _, UdpSocket};
use std::pin::Pin;
use std::time::Duration;

use picky_krb::crypto::ChecksumSuite;
use picky_krb::gss_api::MicToken;
use secrecy::ExposeSecret as _;
use sspi::generator::GeneratorState;
use sspi::network_client::NetworkClient;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, Kerberos, KerberosConfig,
    NetworkProtocol, NetworkRequest, SecurityBuffer, SecurityStatus, Sspi, SspiImpl, Username,
};
use zeroize::Zeroizing;

use crate::{ConnectorError, ConnectorResult};

/// A future that borrows, and need not be `Send` (browser futures are not).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Sends sspi-rs's network requests (Kerberos to a KDC proxy, usually) without blocking a thread.
pub trait AsyncNetworkClient {
    /// The reply to `request`.
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>>;
}

const CONTEXT_FLAGS: ClientRequestFlags = ClientRequestFlags::ALLOCATE_MEMORY
    .union(ClientRequestFlags::MUTUAL_AUTH)
    .union(ClientRequestFlags::INTEGRITY);

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;
/// `KG-USAGE-INITIATOR-SIGN` ([RFC 4121] section 2).
///
/// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-2
const KG_USAGE_INITIATOR_SIGN: i32 = 25;

fn sspi_error(e: sspi::Error) -> ConnectorError {
    ConnectorError::Gssapi { reason: e.to_string() }
}

/// Settings of the Kerberos context.
#[derive(Clone, PartialEq, Eq)]
pub struct KerberosSettings {
    /// The client principal (`user@REALM`, or `DOMAIN\user`).
    pub principal: String,
    /// Wiped when dropped.
    pub password: Zeroizing<String>,
    /// The server's host name: the service principal is `host/<service_host>`.
    pub service_host: String,
    /// The KDC: `tcp://kdc.example.com:88`, `udp://...`, or a KDC proxy (MS-KKDCP,
    /// `https://proxy.example.com/KdcProxy`); `None` lets sspi-rs find it from the realm. [`KdcClient`] (and
    /// [`KerberosContext::step`]) speaks TCP and UDP only: proxies need a network client that makes HTTP
    /// requests, such as ironssh-tokio's, given to [`KerberosContext::step_with`].
    pub kdc_url: Option<String>,
    /// The name of this computer, sent to the KDC.
    pub client_computer_name: String,
    /// An extra trusted CA certificate (DER, or PEM with one or more certificates) for an `https://` KDC
    /// proxy, besides the system's roots. Used by the network client, not the context.
    pub kdc_proxy_ca_certificate: Option<Vec<u8>>,
    /// Trust only `kdc_proxy_ca_certificate` for an `https://` KDC proxy, not the system's trusted roots.
    pub kdc_proxy_exclude_system_roots: bool,
}

impl core::fmt::Debug for KerberosSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosSettings")
            .field("principal", &self.principal)
            .field("password", &"<redacted>")
            .field("service_host", &self.service_host)
            .field("kdc_url", &self.kdc_url)
            .field("client_computer_name", &self.client_computer_name)
            .field(
                "kdc_proxy_ca_certificate",
                &self.kdc_proxy_ca_certificate.as_ref().map(Vec::len),
            )
            .field("kdc_proxy_exclude_system_roots", &self.kdc_proxy_exclude_system_roots)
            .finish()
    }
}

/// The client side of a Kerberos GSS-API context.
pub struct KerberosContext {
    provider: Box<Kerberos>,
    handle: <Kerberos as SspiImpl>::CredentialsHandle,
    target: String,
    complete: bool,
}

impl core::fmt::Debug for KerberosContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosContext")
            .field("target", &self.target)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl KerberosContext {
    pub fn new(settings: &KerberosSettings) -> ConnectorResult<Self> {
        let username = match settings.principal.split_once('\\') {
            Some((domain, user)) => Username::new_down_level_logon_name(user, domain),
            None => Username::parse(&settings.principal),
        }
        .map_err(|e| ConnectorError::Gssapi {
            reason: format!("invalid principal `{}`: {e}", settings.principal),
        })?;
        let identity = sspi::Credentials::AuthIdentity(AuthIdentity {
            username,
            password: settings.password.as_str().to_owned().into(),
        });
        let config = match &settings.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, settings.client_computer_name.clone()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), settings.client_computer_name.clone()),
        };
        let mut provider = Box::new(Kerberos::new_client_from_config(config).map_err(sspi_error)?);
        let handle = provider
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&identity)
            .execute(&mut *provider)
            .map_err(sspi_error)?
            .credentials_handle;
        Ok(Self {
            provider,
            handle,
            target: format!("host/{}", settings.service_host),
            complete: false,
        })
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Runs one `GSS_Init_sec_context` step with the server's token (none for the first step) and returns the
    /// token for the server, which may be empty. Blocks while talking to the KDC, over TCP or UDP only
    /// ([`KdcClient`]); see [`step_with`](Self::step_with) for KDC proxies.
    pub fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<Vec<u8>> {
        self.step_with(server_token, &KdcClient)
    }

    /// [`step`](Self::step) with the network client that carries the KDC exchanges (sspi-rs calls it
    /// synchronously, from this thread).
    pub fn step_with(&mut self, server_token: Option<&[u8]>, network: &dyn NetworkClient) -> ConnectorResult<Vec<u8>> {
        let mut input = Vec::with_capacity(1);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        // Mutual authentication: the server proves itself with an AP-REP. Integrity: the MIC.
        let provider = &mut *self.provider;
        let mut builder = provider
            .initialize_security_context()
            .with_credentials_handle(&mut self.handle)
            .with_context_requirements(CONTEXT_FLAGS)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(&self.target)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = provider
            .initialize_security_context_impl(&mut builder)
            .map_err(sspi_error)?
            .resolve_with_client(network)
            .map_err(sspi_error)?
            .status;
        self.finish_step(status, output)
    }

    /// [`step`](Self::step) with the KDC exchanges sent through `network`, without blocking.
    pub async fn step_async(
        &mut self,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<Vec<u8>> {
        let mut input = Vec::with_capacity(1);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let provider = &mut *self.provider;
            let mut builder = provider
                .initialize_security_context()
                .with_credentials_handle(&mut self.handle)
                .with_context_requirements(CONTEXT_FLAGS)
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = provider
                .initialize_security_context_impl(&mut builder)
                .map_err(sspi_error)?;
            let mut state = generator.start();
            loop {
                match state {
                    GeneratorState::Suspended(request) => {
                        let reply = network.send(&request).await;
                        state = generator.resume(reply);
                    }
                    GeneratorState::Completed(result) => break result.map_err(sspi_error)?.status,
                }
            }
        };
        self.finish_step(status, output)
    }

    fn finish_step(&mut self, status: SecurityStatus, output: [SecurityBuffer; 1]) -> ConnectorResult<Vec<u8>> {
        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::Gssapi {
                    reason: format!("unexpected SSPI status {other:?}"),
                });
            }
        };
        let [output] = output;
        Ok(output.buffer)
    }

    /// `GSS_GetMIC`: a MIC token over `data` ([RFC 4121] section 4.2.6.1), once the context is complete.
    ///
    /// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.6.1
    pub fn get_mic(&mut self, data: &[u8]) -> ConnectorResult<Vec<u8>> {
        if !self.complete {
            return Err(ConnectorError::InvalidState {
                reason: "the Kerberos context is not complete",
            });
        }
        let keys = self.provider.query_context_session_key().map_err(sspi_error)?;
        let key = keys.session_key.expose_secret();
        // sspi-rs does not say which enctype the key is for; Active Directory uses the AES ones.
        let checksum_suite = match key.len() {
            32 => ChecksumSuite::HmacSha196Aes256,
            16 => ChecksumSuite::HmacSha196Aes128,
            n => {
                return Err(ConnectorError::Gssapi {
                    reason: format!("unsupported Kerberos session key length {n}"),
                });
            }
        };
        let sequence_number = u64::from(self.provider.next_seq_number());
        // Initiator flags: sent by the initiator, with the acceptor's subkey (sspi-rs always takes the subkey of
        // the AP-REP for per-message tokens).
        let mut token = MicToken::with_initiator_flags().with_seq_number(sequence_number);
        let mut checksummed = Vec::with_capacity(data.len() + 16);
        checksummed.extend_from_slice(data);
        checksummed.extend_from_slice(&token.header());
        let checksum = checksum_suite
            .hasher()
            .checksum(key, KG_USAGE_INITIATOR_SIGN, &checksummed)
            .map_err(|e| ConnectorError::Gssapi { reason: e.to_string() })?;
        token.set_checksum(checksum);
        let mut encoded = Vec::new();
        token
            .encode(&mut encoded)
            .map_err(|e| ConnectorError::Gssapi { reason: e.to_string() })?;
        Ok(encoded)
    }
}

/// A blocking KDC client over TCP or UDP with `std::net` (10 s timeouts). It refuses `http://` and `https://`
/// (KDC proxy) requests: a network client that makes them can hand the others to this one.
#[derive(Debug, Clone, Copy, Default)]
pub struct KdcClient;

fn kdc_error(e: impl core::fmt::Display) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, format!("KDC: {e}"))
}

impl KdcClient {
    fn address(request: &NetworkRequest) -> sspi::Result<String> {
        let host = request.url.host_str().ok_or_else(|| kdc_error("URL without a host"))?;
        Ok(format!("{host}:{}", request.url.port().unwrap_or(DEFAULT_KDC_PORT)))
    }

    fn send_tcp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        let addr = addr
            .to_socket_addrs()
            .map_err(kdc_error)?
            .next()
            .ok_or_else(|| kdc_error("host did not resolve"))?;
        let mut stream = TcpStream::connect_timeout(&addr, KDC_TIMEOUT).map_err(kdc_error)?;
        stream.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        stream.set_write_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        // The request already starts with its 4-byte length, and sspi-rs expects the reply with its own.
        stream.write_all(&request.data).map_err(kdc_error)?;
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        let body_len = usize::try_from(u32::from_be_bytes(len)).map_err(kdc_error)?;
        if body_len > 1024 * 1024 {
            return Err(kdc_error("reply too long"));
        }
        let mut reply = vec![0u8; 4 + body_len];
        reply[..4].copy_from_slice(&len);
        stream.read_exact(&mut reply[4..]).map_err(kdc_error)?;
        Ok(reply)
    }

    fn send_udp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        let socket = UdpSocket::bind("0.0.0.0:0")
            .or_else(|_| UdpSocket::bind("[::]:0"))
            .map_err(kdc_error)?;
        socket.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        socket.send_to(&request.data, addr).map_err(kdc_error)?;
        let mut buf = vec![0u8; 0xffff];
        let n = socket.recv(&mut buf).map_err(kdc_error)?;
        let mut reply = Vec::with_capacity(n + 4);
        reply.extend_from_slice(&u32::try_from(n).map_err(kdc_error)?.to_be_bytes());
        reply.extend_from_slice(&buf[..n]);
        Ok(reply)
    }
}

impl NetworkClient for KdcClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        match request.protocol {
            NetworkProtocol::Tcp => Self::send_tcp(request),
            NetworkProtocol::Udp => Self::send_udp(request),
            NetworkProtocol::Http | NetworkProtocol::Https => Err(kdc_error(
                "this network client does not reach KDC proxies; use a tcp:// or udp:// KDC URL",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mic_needs_a_complete_context() {
        let mut context = KerberosContext::new(&KerberosSettings {
            principal: "alice@EXAMPLE.TEST".to_owned(),
            password: Zeroizing::new("password".to_owned()),
            service_host: "ssh.example.test".to_owned(),
            kdc_url: Some("tcp://127.0.0.1:1".to_owned()),
            client_computer_name: "client".to_owned(),
            kdc_proxy_ca_certificate: None,
            kdc_proxy_exclude_system_roots: false,
        })
        .unwrap();
        assert!(context.get_mic(b"data").is_err());
        // No KDC there: the first step fails rather than hanging.
        assert!(context.step(None).is_err());
        assert!(!format!("{context:?}").contains("password"));
    }

    #[test]
    fn mic_token_layout() {
        // The RFC 4121 MIC token of an initiator using the acceptor's subkey: TOK_ID 04 04, flags 04, five
        // filler bytes, the sequence number, then the 12-byte checksum.
        let mut token = MicToken::with_initiator_flags().with_seq_number(0x0102_0304);
        token.set_checksum(vec![0xcc; 12]);
        let mut encoded = Vec::new();
        token.encode(&mut encoded).unwrap();
        assert_eq!(
            encoded[..16],
            [4, 4, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1, 2, 3, 4]
        );
        assert_eq!(encoded.len(), 28);
    }
}
