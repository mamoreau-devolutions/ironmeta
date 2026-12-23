//! Authentication and packet protection ([MS-RPCE] 3.3.1.5.2), through a [`SecurityProvider`].
//!
//! [`SspiProvider`] implements it with sspi-rs, and [`security_provider`] also with Windows' own SSPI, as the credentials
//! ask; tests and other security libraries can bring their own.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_pdu::{AuthLevel, AuthType};
use sspi::credssp::SspiContext;
use sspi::generator::GeneratorState;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, CredentialsBuffers, DataRepresentation,
    EncryptionFlags, Kerberos, KerberosConfig, Negotiate, NegotiateConfig, NetworkProtocol, NetworkRequest, Ntlm,
    SecurityBuffer, SecurityBufferFlags, SecurityBufferRef, SecurityStatus, Sspi as _, SspiImpl as _, Username,
};

use crate::config::{AuthPackage, Credentials, SspiBackend};
use crate::{ConnectorError, ConnectorResult};

/// The size of the MIC token of Kerberos with AES (RFC 4121 4.2.6.1): a header, and an HMAC-SHA1 cut to 96 bits. The
/// context sizes of sspi-rs are for sealing.
pub const KERBEROS_MIC_SIZE: usize = 16 + 12;

/// The output of one step of the security context exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityToken {
    /// The token for the server; may be empty.
    pub token: Vec<u8>,
    /// The context is established on the client side.
    pub complete: bool,
}

/// One PDU split into the parts packet protection handles separately ([MS-RPCE] 3.3.1.5.2.2).
#[derive(Debug)]
pub struct ProtectedPdu<'a> {
    /// The common header and the fixed fields of the body (24 bytes for a request or a response, 40 with an
    /// object UUID).
    pub header: &'a mut [u8],
    /// The stub data and the authentication padding: encrypted under packet privacy.
    pub body: &'a mut [u8],
    /// The 8-byte `sec_trailer`.
    pub trailer: &'a mut [u8],
    /// The token: the signature, or the GSS wrap token.
    pub token: &'a mut [u8],
    /// Header signing was negotiated: the header and the trailer are covered by the signature.
    pub sign_header: bool,
    /// Packet privacy: the body is encrypted. Otherwise it is only signed.
    pub seal: bool,
}

/// A future that borrows, and need not be `Send` (browser futures are not).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Sends sspi-rs's network requests (Kerberos to the KDC, or to a KDC proxy) asynchronously, without blocking a
/// thread: an HTTP client in a runtime, `fetch` in a browser.
pub trait AsyncNetworkClient {
    /// The reply to `request`.
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>>;
}

/// A blocking [`NetworkClient`] seen as an [`AsyncNetworkClient`] whose futures are ready at once.
struct Blocking<'a>(&'a dyn NetworkClient);

impl AsyncNetworkClient for Blocking<'_> {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(core::future::ready(self.0.send(request)))
    }
}

/// A client security context: the token exchange, then the signing and sealing of PDUs.
pub trait SecurityProvider: fmt::Debug + Send {
    /// The `auth_type` of the `sec_trailer`.
    fn auth_type(&self) -> AuthType;

    /// Runs one step of the exchange with the server's token (none for the first step).
    ///
    /// Kerberos may talk to the KDC here, which blocks.
    fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken>;

    /// [`SecurityProvider::step`], with the network requests sent through `network`, asynchronously. The default
    /// runs [`SecurityProvider::step`].
    fn step_async<'a>(
        &'a mut self,
        server_token: Option<&'a [u8]>,
        network: &'a dyn AsyncNetworkClient,
    ) -> LocalBoxFuture<'a, ConnectorResult<SecurityToken>> {
        let _ = network;
        Box::pin(core::future::ready(self.step(server_token)))
    }

    /// Size of the token that protects a PDU at this level, integrity or privacy, once the context is established. It is
    /// exact: the length of the token is in the PDU ([MS-RPCE] 2.2.2.11).
    fn token_size(&mut self, level: AuthLevel) -> ConnectorResult<usize>;

    /// Signs (and seals) an outgoing PDU in place.
    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()>;

    /// Verifies (and unseals) an incoming PDU in place.
    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()>;
}

/// What a security context is for.
#[derive(Debug, Clone, Default)]
pub enum SecurityUse {
    /// An RPC bind, in DCE style.
    #[default]
    Rpc,
    /// HTTP authentication, to an RPC over HTTP proxy, bound to the `SEC_CHANNEL_BINDINGS` of its TLS connection if it has
    /// some ([`tls_server_end_point_bindings`]).
    Http { channel_bindings: Option<Vec<u8>> },
}

/// The client security context that `credentials` ask for, with the library of [`Credentials::backend`], to `target`, the
/// server's SPN (`host/server.example.com` for most RPC servers, `HTTP/proxy.example.com` for a proxy).
///
/// `network` reaches the KDC for sspi-rs; Windows' own SSPI reaches it by itself, and blocks meanwhile.
pub fn security_provider(
    credentials: &Credentials,
    target: &str,
    network: Arc<dyn NetworkClient + Send + Sync>,
    usage: SecurityUse,
) -> ConnectorResult<Box<dyn SecurityProvider>> {
    #[cfg(windows)]
    if credentials.checked_backend()? == SspiBackend::System {
        return Ok(Box::new(crate::system::SystemProvider::new(
            credentials,
            target,
            usage,
        )?));
    }
    let provider = SspiProvider::new(credentials, target, network)?;
    Ok(Box::new(match usage {
        SecurityUse::Rpc => provider,
        SecurityUse::Http { channel_bindings: None } => provider.for_http(),
        SecurityUse::Http {
            channel_bindings: Some(bindings),
        } => provider.for_http().with_channel_bindings(bindings),
    }))
}

/// A [`SecurityProvider`] backed by sspi-rs: NTLM, Kerberos or SPNEGO.
pub struct SspiProvider {
    context: SspiContext,
    credentials: Option<CredentialsBuffers>,
    auth_type: AuthType,
    target: String,
    network: Arc<dyn NetworkClient + Send + Sync>,
    /// DCE style (three legs for Kerberos), as RPC binds use; off for HTTP.
    dce_style: bool,
    /// The `SEC_CHANNEL_BINDINGS` of the connection under the authentication, given to every step.
    channel_bindings: Option<Vec<u8>>,
}

impl fmt::Debug for SspiProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SspiProvider")
            .field("package", &self.context.package_name())
            .field("auth_type", &self.auth_type)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl SspiProvider {
    /// A client context for `target`, the server's SPN (`host/server.example.com` for most RPC servers).
    ///
    /// `network` reaches the KDC for Kerberos; [`KdcClient`] does it over TCP and UDP. Fails for credentials that ask for the
    /// system's library: [`security_provider`] takes both.
    pub fn new(
        credentials: &Credentials,
        target: impl Into<String>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        if credentials.checked_backend()? != SspiBackend::Portable {
            return Err(ConnectorError::config(
                "the credentials ask for the system's SSPI library, and this security context is of sspi-rs",
            ));
        }
        let username = parse_username(&credentials.username, credentials.domain.as_deref())?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };
        let client = credentials.client_name.clone();
        let kerberos_config = || match &credentials.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, client.clone()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), client.clone()),
        };
        let (mut context, auth_type) = match credentials.package {
            AuthPackage::Ntlm => (
                SspiContext::Ntlm(Ntlm::with_config(NtlmConfig::new(client.clone()))),
                AuthType::WINNT,
            ),
            AuthPackage::Kerberos => (
                SspiContext::Kerberos(Kerberos::new_client_from_config(kerberos_config())?),
                AuthType::GSS_KERBEROS,
            ),
            AuthPackage::Negotiate => {
                // Without an explicit KDC, start from NTLM: sspi-rs switches to Kerberos when it finds a KDC.
                let config: Box<dyn sspi::negotiate::ProtocolConfig> = match &credentials.kdc_url {
                    Some(_) => Box::new(kerberos_config()),
                    None => Box::new(NtlmConfig::new(client.clone())),
                };
                let config = NegotiateConfig::new(config, Some(String::from("kerberos,ntlm")), client.clone());
                (
                    SspiContext::Negotiate(Negotiate::new_client(config)?),
                    AuthType::GSS_NEGOTIATE,
                )
            }
        };
        let handle = context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut context)?
            .credentials_handle;
        Ok(Self {
            context,
            credentials: handle,
            auth_type,
            target: target.into(),
            network,
            dce_style: true,
            channel_bindings: None,
        })
    }

    /// The context for HTTP authentication (to an RPC over HTTP proxy, `HTTP/proxy` as the target): the plain
    /// GSS-API exchange, without the DCE style of RPC binds, which HTTP servers reject.
    #[must_use]
    pub fn for_http(mut self) -> Self {
        self.dce_style = false;
        self
    }

    /// Binds the authentication to its channel: `sec_channel_bindings` is a `SEC_CHANNEL_BINDINGS` structure,
    /// such as [`tls_server_end_point_bindings`] for a TLS connection. NTLM puts its MD5 in the
    /// `MsvAvChannelBindings` of the AUTHENTICATE message, Kerberos in the `Bnd` field of its authenticator
    /// checksum; a server with Extended Protection compares them with its own.
    #[must_use]
    pub fn with_channel_bindings(mut self, sec_channel_bindings: Vec<u8>) -> Self {
        self.channel_bindings = Some(sec_channel_bindings);
        self
    }

    /// The buffers of a PDU, in the layout of [MS-RPCE] 3.3.1.5.2.2.
    ///
    /// The header and the trailer are always given to NTLM, which signs them whether or not header signing was
    /// negotiated (as Windows does, also when SPNEGO chose it); Kerberos gets them only with header signing.
    fn buffers<'a>(&self, pdu: &'a mut ProtectedPdu<'_>) -> Vec<SecurityBufferRef<'a>> {
        let readonly = if pdu.sign_header {
            SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM
        } else {
            SecurityBufferFlags::SECBUFFER_READONLY
        };
        let body_flags = if pdu.seal { SecurityBufferFlags::NONE } else { readonly };
        let with_header = pdu.sign_header || self.is_ntlm();
        let mut buffers = Vec::with_capacity(4);
        if with_header {
            buffers.push(SecurityBufferRef::data_buf(pdu.header).with_flags(readonly));
        }
        buffers.push(SecurityBufferRef::data_buf(pdu.body).with_flags(body_flags));
        if with_header {
            buffers.push(SecurityBufferRef::data_buf(pdu.trailer).with_flags(readonly));
        }
        buffers.push(SecurityBufferRef::token_buf(pdu.token));
        buffers
    }

    /// One step of the exchange, the network requests going through `network`.
    async fn run_step(
        &mut self,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<SecurityToken> {
        let mut input = Vec::with_capacity(2);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(bindings) = &self.channel_bindings {
            input.push(SecurityBuffer::new(bindings.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        // As the sspi-rs DPAPI client does: DCE style, mutual authentication, signing and sealing.
        // USE_SESSION_KEY would start Kerberos user-to-user, which servers reject.
        let mut flags = ClientRequestFlags::MUTUAL_AUTH
            | ClientRequestFlags::INTEGRITY
            | ClientRequestFlags::CONFIDENTIALITY
            | ClientRequestFlags::SEQUENCE_DETECT
            | ClientRequestFlags::REPLAY_DETECT;
        if self.dce_style {
            flags |= ClientRequestFlags::USE_DCE_STYLE;
        }
        let status = {
            let mut builder = self
                .context
                .initialize_security_context()
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(flags)
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = self.context.initialize_security_context_impl(&mut builder)?;
            let mut state = generator.start();
            loop {
                match state {
                    GeneratorState::Suspended(request) => {
                        let reply = network.send(&request).await;
                        state = generator.resume(reply);
                    }
                    GeneratorState::Completed(result) => break result?.status,
                }
            }
        };
        let complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => return Err(ConnectorError::protocol(format!("unexpected SSPI status {other:?}"))),
        };
        let [output] = output;
        tracing::debug!(
            ?status,
            token_len = output.buffer.len(),
            "SSPI InitializeSecurityContext"
        );
        Ok(SecurityToken {
            token: output.buffer,
            complete,
        })
    }

    /// Whether NTLM protects the PDUs, raw or chosen through SPNEGO.
    fn is_ntlm(&self) -> bool {
        match &self.context {
            SspiContext::Ntlm(_) => true,
            SspiContext::Negotiate(negotiate) => negotiate.negotiated_protocol().is_ntlm(),
            _ => false,
        }
    }

    /// Whether a PDU at integrity level goes through `MakeSignature` / `VerifySignature` (Kerberos, and SPNEGO
    /// over it: an RFC 4121 MIC token over the `Data` buffers) rather than through `EncryptMessage` with read-only
    /// buffers, which NTLM signs without sealing. The NTLM of sspi-rs does not number what goes through
    /// `MakeSignature`, and signs the first buffer only.
    fn signs_only(&self, pdu: &ProtectedPdu<'_>) -> bool {
        !pdu.seal && !self.is_ntlm()
    }
}

impl SecurityProvider for SspiProvider {
    fn auth_type(&self) -> AuthType {
        self.auth_type
    }

    fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken> {
        let network = Arc::clone(&self.network);
        crate::now(self.run_step(server_token, &Blocking(network.as_ref())))
            .unwrap_or_else(|| Err(ConnectorError::protocol("a blocking network request did not complete")))
    }

    fn step_async<'a>(
        &'a mut self,
        server_token: Option<&'a [u8]>,
        network: &'a dyn AsyncNetworkClient,
    ) -> LocalBoxFuture<'a, ConnectorResult<SecurityToken>> {
        Box::pin(self.run_step(server_token, network))
    }

    fn token_size(&mut self, level: AuthLevel) -> ConnectorResult<usize> {
        if level != AuthLevel::PKT_PRIVACY && !self.is_ntlm() {
            return Ok(KERBEROS_MIC_SIZE);
        }
        let sizes = self.context.query_context_sizes()?;
        usize::try_from(sizes.security_trailer).map_err(|_| ConnectorError::protocol("token size too large"))
    }

    fn protect(&mut self, mut pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        let signs_only = self.signs_only(&pdu);
        let mut buffers = self.buffers(&mut pdu);
        if signs_only {
            // sspi-rs numbers the tokens itself.
            self.context.make_signature(0, &mut buffers, 0)?;
        } else {
            self.context.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        }
        Ok(())
    }

    fn unprotect(&mut self, mut pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        let signs_only = self.signs_only(&pdu);
        let mut buffers = self.buffers(&mut pdu);
        if signs_only {
            self.context.verify_signature(&mut buffers, 0)?;
        } else {
            self.context.decrypt_message(&mut buffers)?;
        }
        Ok(())
    }
}

/// Parses `DOMAIN\user`, `user@REALM` or `user` (with an optional separate domain).
fn parse_username(username: &str, domain: Option<&str>) -> ConnectorResult<Username> {
    let result = if let Some((domain, user)) = username.split_once('\\') {
        Username::new_down_level_logon_name(user, domain)
    } else if let Some(domain) = domain {
        Username::new(username, Some(domain))
    } else {
        Username::parse(username)
    };
    result.map_err(|e| ConnectorError::config(format!("invalid user name `{username}`: {e}")))
}

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;

/// A blocking [`NetworkClient`] that talks to the KDC directly over TCP or UDP. KDC proxy URLs ([MS-KKDCP]) need
/// an HTTP client: ironmsrpc-tokio's `KdcNetworkClient` serves them and hands the rest to this one.
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
#[derive(Debug, Clone, Copy, Default)]
pub struct KdcClient;

/// The longest KDC reply over TCP: tickets take some tens of kilobytes, with many groups.
const MAX_KDC_REPLY: usize = 1024 * 1024;

impl KdcClient {
    fn addresses(request: &NetworkRequest) -> sspi::Result<Vec<SocketAddr>> {
        let host = request
            .url
            .host_str()
            .ok_or_else(|| kdc_error_message("KDC URL without a host"))?;
        let address = format!("{host}:{}", request.url.port().unwrap_or(DEFAULT_KDC_PORT));
        Ok(address.to_socket_addrs().map_err(kdc_error)?.collect())
    }

    /// The reply of the first address that gives one: a name may have several, some of which do not answer.
    fn first_reply(
        request: &NetworkRequest,
        exchange: impl Fn(SocketAddr, &[u8]) -> sspi::Result<Vec<u8>>,
    ) -> sspi::Result<Vec<u8>> {
        let mut last = Err(kdc_error_message("KDC host did not resolve"));
        for address in Self::addresses(request)? {
            last = exchange(address, &request.data);
            match &last {
                Ok(_) => break,
                Err(error) => tracing::debug!(%address, %error, "no reply from the KDC"),
            }
        }
        last
    }

    fn send_tcp(address: SocketAddr, request: &[u8]) -> sspi::Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&address, KDC_TIMEOUT).map_err(kdc_error)?;
        stream.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        stream.set_write_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        // The request is already framed with its 4-byte big-endian length.
        stream.write_all(request).map_err(kdc_error)?;
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        let body_len = usize::try_from(u32::from_be_bytes(len))
            .ok()
            .filter(|&len| len <= MAX_KDC_REPLY)
            .ok_or_else(|| kdc_error_message("KDC reply too long"))?;
        let mut reply = vec![0u8; 4 + body_len];
        reply[..4].copy_from_slice(&len);
        stream.read_exact(&mut reply[4..]).map_err(kdc_error)?;
        Ok(reply)
    }

    fn send_udp(address: SocketAddr, request: &[u8]) -> sspi::Result<Vec<u8>> {
        // An IPv4 socket does not reach an IPv6 address.
        let local = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(local).map_err(kdc_error)?;
        socket.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        socket.send_to(request, address).map_err(kdc_error)?;
        let mut buf = vec![0u8; 0xFFFF];
        let n = socket.recv(&mut buf).map_err(kdc_error)?;
        let n_u32 = u32::try_from(n).map_err(|_| kdc_error_message("KDC reply too long"))?;
        // sspi expects the reply framed like a TCP reply.
        let mut reply = Vec::with_capacity(n + 4);
        reply.extend_from_slice(&n_u32.to_be_bytes());
        reply.extend_from_slice(&buf[..n]);
        Ok(reply)
    }
}

fn kdc_error(e: std::io::Error) -> sspi::Error {
    kdc_error_message(format!("KDC I/O error: {e}"))
}

fn kdc_error_message(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

impl NetworkClient for KdcClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        match request.protocol {
            NetworkProtocol::Tcp => Self::first_reply(request, Self::send_tcp),
            NetworkProtocol::Udp => Self::first_reply(request, Self::send_udp),
            NetworkProtocol::Http | NetworkProtocol::Https => Err(kdc_error_message(
                "KDC proxy URLs need an asynchronous client, such as ironmsrpc-tokio's KdcNetworkClient",
            )),
        }
    }
}

/// The `SEC_CHANNEL_BINDINGS` structure of a TLS connection: no addresses, and `tls-server-end-point:` followed
/// by `certificate_hash`, the hash of the server's certificate (RFC 5929 section 4).
pub fn tls_server_end_point_bindings(certificate_hash: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = b"tls-server-end-point:";
    /// The size of the structure's fixed part, where the application data starts.
    const HEADER_SIZE: u32 = 32;
    let application_data = u32::try_from(PREFIX.len() + certificate_hash.len()).unwrap_or(u32::MAX);
    let mut bindings = Vec::with_capacity(32 + PREFIX.len() + certificate_hash.len());
    // The initiator and acceptor address types, lengths and offsets: all zero.
    bindings.extend_from_slice(&[0; 24]);
    bindings.extend_from_slice(&application_data.to_le_bytes());
    bindings.extend_from_slice(&HEADER_SIZE.to_le_bytes());
    bindings.extend_from_slice(PREFIX);
    bindings.extend_from_slice(certificate_hash);
    bindings
}
