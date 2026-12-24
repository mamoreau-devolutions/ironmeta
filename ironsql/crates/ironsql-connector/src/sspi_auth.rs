//! Integrated (Windows) authentication through `sspi-rs` or the system security library.
//!
//! The library is chosen for each connection with [`crate::SspiBackend`].
//!
//! The SSPI exchange is carried in TDS messages: the first token goes in the LOGIN7 `SSPI` field, the server
//! answers with an SSPI token (0xED), and the client continues with SSPI messages (packet type 0x11) until
//! the server sends LOGINACK ([MS-TDS] 3.2.5.1).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use sspi::generator::GeneratorState;
use sspi::negotiate::ProtocolConfig;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials, DataRepresentation, Kerberos,
    KerberosConfig, Negotiate, NegotiateConfig, NetworkProtocol, NetworkRequest, Ntlm, SecurityBuffer, SecurityStatus,
    Sspi, SspiImpl, Username,
};

use crate::config::{SspiBackend, SspiCredentials, SspiPackage};
use crate::network::{AsyncNetworkClient, Blocking, now};
use crate::{ConnectorError, ConnectorResult};

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;
/// Largest KDC reply read over TCP (as for the KDC proxy of the Tokio driver).
const MAX_KDC_REPLY: usize = 1024 * 1024;

/// Outcome of one `InitializeSecurityContext` call.
pub struct SspiOutput {
    /// Token to send to the server; may be empty.
    pub token: Vec<u8>,
    /// `true` when the security context is complete on the client side.
    pub complete: bool,
}

/// Without the token: it proves who the user is.
impl core::fmt::Debug for SspiOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SspiOutput")
            .field("token_len", &self.token.len())
            .field("complete", &self.complete)
            .finish()
    }
}

struct Context<P: SspiImpl> {
    provider: P,
    credentials: P::CredentialsHandle,
}

enum Provider {
    Ntlm(Box<Context<Ntlm>>),
    Kerberos(Box<Context<Kerberos>>),
    Negotiate(Box<Context<Negotiate>>),
    #[cfg(windows)]
    System {
        context: Box<system_sspi::Context>,
        /// The current user, when the login is theirs.
        user: Option<crate::WindowsUser>,
    },
}

/// Client side of an SSPI security context exchange.
pub struct SspiSession {
    provider: Provider,
    target: String,
    channel_bindings: Option<Vec<u8>>,
    network: Arc<dyn NetworkClient>,
    complete: bool,
}

impl core::fmt::Debug for SspiSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let package = match self.provider {
            Provider::Ntlm(_) => "NTLM",
            Provider::Kerberos(_) => "Kerberos",
            #[cfg(windows)]
            Provider::System { .. } => "system",
            Provider::Negotiate(_) => "Negotiate",
        };
        f.debug_struct("SspiSession")
            .field("package", &package)
            .field("target", &self.target)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl SspiSession {
    /// Creates a client context for `target` (the SPN, such as `MSSQLSvc/db.example.com:1433`).
    pub fn new(
        credentials: &SspiCredentials,
        target: String,
        client_computer_name: &str,
        network: Arc<dyn NetworkClient>,
    ) -> ConnectorResult<Self> {
        let backend = credentials.backend.resolve(credentials);
        tracing::debug!(?backend, package = ?credentials.package, %target, "starting SSPI");
        if backend == SspiBackend::System {
            return Self::new_system(credentials, target, network);
        }
        if credentials.username.is_empty() {
            return Err(ConnectorError::config(
                "sspi-rs needs a user name and password; the system security library can use the current user",
            ));
        }

        let username = parse_username(&credentials.username, credentials.domain.as_deref())?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };

        let kerberos_config = || match &credentials.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, client_computer_name.to_owned()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), client_computer_name.to_owned()),
        };

        let provider = match credentials.package {
            SspiPackage::Ntlm => {
                let mut provider = Ntlm::new();
                let credentials = provider
                    .acquire_credentials_handle()
                    .with_credential_use(CredentialUse::Outbound)
                    .with_auth_data(&identity)
                    .execute(&mut provider)?
                    .credentials_handle;
                Provider::Ntlm(Box::new(Context { provider, credentials }))
            }
            SspiPackage::Kerberos => {
                let mut provider = Kerberos::new_client_from_config(kerberos_config())?;
                let credentials = provider
                    .acquire_credentials_handle()
                    .with_credential_use(CredentialUse::Outbound)
                    .with_auth_data(&Credentials::AuthIdentity(identity))
                    .execute(&mut provider)?
                    .credentials_handle;
                Provider::Kerberos(Box::new(Context { provider, credentials }))
            }
            SspiPackage::Negotiate => {
                // Without an explicit KDC, start from NTLM: sspi-rs switches to Kerberos when it discovers a KDC for
                // the user's realm. Starting from Kerberos would fail without falling back once the server answered.
                let protocol_config: Box<dyn ProtocolConfig> = match &credentials.kdc_url {
                    Some(_) => Box::new(kerberos_config()),
                    None => Box::new(NtlmConfig::new(client_computer_name.to_owned())),
                };
                let config = NegotiateConfig::new(
                    protocol_config,
                    Some(String::from("kerberos,ntlm")),
                    client_computer_name.to_owned(),
                );
                let mut provider = Negotiate::new_client(config)?;
                let credentials = provider
                    .acquire_credentials_handle()
                    .with_credential_use(CredentialUse::Outbound)
                    .with_auth_data(&Credentials::AuthIdentity(identity))
                    .execute(&mut provider)?
                    .credentials_handle;
                Provider::Negotiate(Box::new(Context { provider, credentials }))
            }
        };

        Ok(Self {
            provider,
            target,
            channel_bindings: None,
            network,
            complete: false,
        })
    }

    #[cfg(windows)]
    fn new_system(
        credentials: &SspiCredentials,
        target: String,
        network: Arc<dyn NetworkClient>,
    ) -> ConnectorResult<Self> {
        use system_sspi::{Context, Identity, Options, Package, Protection};

        if credentials.kdc_url.is_some() {
            return Err(ConnectorError::config(
                "the system security library finds the KDC by itself: use `SSPI Library=sspi-rs` with a user name and \
                 password, or remove the KDC URL",
            ));
        }
        let user = if credentials.username.is_empty() {
            crate::WindowsUser::current()?
        } else {
            None
        };
        let identity = match &user {
            Some(user) => Identity::User(user.as_system()),
            None => Identity::account(
                &credentials.username,
                credentials.domain.as_deref(),
                &credentials.password,
            ),
        };
        let package = match credentials.package {
            SspiPackage::Negotiate => Package::Negotiate,
            SspiPackage::Kerberos => Package::Kerberos,
            SspiPackage::Ntlm => Package::Ntlm,
        };
        let context = Context::new(identity, package, &target, Options::new(Protection::Integrity))?;
        Ok(Self {
            provider: Provider::System {
                context: Box::new(context),
                user,
            },
            target,
            channel_bindings: None,
            network,
            complete: false,
        })
    }

    #[cfg(not(windows))]
    fn new_system(_: &SspiCredentials, _: String, _: Arc<dyn NetworkClient>) -> ConnectorResult<Self> {
        Err(ConnectorError::config(
            "no system security library on this platform (GSSAPI is not supported yet): use sspi-rs",
        ))
    }

    /// Sets the TLS channel binding (`tls-server-end-point` certificate hash) for Extended Protection.
    pub fn set_channel_binding(&mut self, certificate_hash: &[u8]) {
        let bindings = sec_channel_bindings(b"tls-server-end-point:", certificate_hash);
        #[cfg(windows)]
        if let Provider::System { context, .. } = &mut self.provider {
            context.set_channel_bindings(Some(bindings));
            return;
        }
        self.channel_bindings = Some(bindings);
    }

    /// The user this is for, when it is the current one of Windows.
    pub(crate) fn windows_user(&self) -> Option<crate::WindowsUser> {
        match &self.provider {
            #[cfg(windows)]
            Provider::System { user, .. } => user.clone(),
            _ => None,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Runs one `InitializeSecurityContext` round with the server token (none for the first round).
    ///
    /// This may block while talking to the KDC. It may run on any thread, also for the current user.
    pub fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SspiOutput> {
        let network = Arc::clone(&self.network);
        let blocking = Blocking(network.as_ref());
        now(self.step_async(server_token, &blocking)).unwrap_or(Err(ConnectorError::InvalidState(
            "a blocking network request did not complete",
        )))
    }

    /// As [`SspiSession::step`], with the network requests sent through `network`, without blocking. The system library
    /// blocks all the same: it has network requests of its own.
    pub async fn step_async(
        &mut self,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<SspiOutput> {
        let cb = self.channel_bindings.as_deref();
        let (status, token) = match &mut self.provider {
            Provider::Ntlm(ctx) => isc(ctx, &self.target, server_token, cb, network).await?,
            Provider::Kerberos(ctx) => isc(ctx, &self.target, server_token, cb, network).await?,
            Provider::Negotiate(ctx) => isc(ctx, &self.target, server_token, cb, network).await?,
            #[cfg(windows)]
            Provider::System { context, .. } => {
                let step = context.step(server_token)?;
                let status = if step.complete {
                    SecurityStatus::Ok
                } else {
                    SecurityStatus::ContinueNeeded
                };
                (status, step.token)
            }
        };

        tracing::debug!(?status, token_len = token.len(), "SSPI InitializeSecurityContext");

        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::protocol(format!("unexpected SSPI status {other:?}")));
            }
        };

        Ok(SspiOutput {
            token,
            complete: self.complete,
        })
    }
}

async fn isc<P>(
    ctx: &mut Context<P>,
    target: &str,
    server_token: Option<&[u8]>,
    channel_bindings: Option<&[u8]>,
    network: &dyn AsyncNetworkClient,
) -> ConnectorResult<(SecurityStatus, Vec<u8>)>
where
    P: Sspi + SspiImpl,
{
    // Kerberos needs an input buffer list even on the first round (it looks for channel bindings in it).
    let mut input = Vec::with_capacity(2);
    if let Some(token) = server_token {
        input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
    }
    if let Some(cb) = channel_bindings {
        input.push(SecurityBuffer::new(cb.to_vec(), BufferType::ChannelBindings));
    }
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

    let status = {
        let mut builder = ctx
            .provider
            .initialize_security_context()
            .with_credentials_handle(&mut ctx.credentials)
            .with_context_requirements(
                // No USE_SESSION_KEY: sspi-rs would start Kerberos user-to-user, which SQL Server rejects.
                ClientRequestFlags::ALLOCATE_MEMORY | ClientRequestFlags::MUTUAL_AUTH | ClientRequestFlags::INTEGRITY,
            )
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target)
            .with_input(&mut input)
            .with_output(&mut output);

        let mut generator = ctx.provider.initialize_security_context_impl(&mut builder)?;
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

    let [out] = output;
    Ok((status, out.buffer))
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

/// Builds a `SEC_CHANNEL_BINDINGS` structure carrying `prefix || hash` as application data.
fn sec_channel_bindings(prefix: &[u8], hash: &[u8]) -> Vec<u8> {
    const HEADER_SIZE: u32 = 32;
    let app_data_len = u32::try_from(prefix.len() + hash.len()).unwrap_or(0);

    let mut out = Vec::with_capacity(32 + prefix.len() + hash.len());
    // dwInitiatorAddrType, cbInitiatorLength, dwInitiatorOffset,
    // dwAcceptorAddrType, cbAcceptorLength, dwAcceptorOffset: all zero.
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&app_data_len.to_le_bytes());
    out.extend_from_slice(&HEADER_SIZE.to_le_bytes());
    out.extend_from_slice(prefix);
    out.extend_from_slice(hash);
    out
}

/// A blocking [`NetworkClient`] talking to the KDC directly over TCP or UDP with `std::net`.
///
/// KDC proxy URLs (`http`/`https`) are not supported.
#[derive(Debug, Clone, Copy, Default)]
pub struct KdcClient;

impl KdcClient {
    fn address(request: &NetworkRequest) -> sspi::Result<String> {
        let host = request
            .url
            .host_str()
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC URL without a host"))?;
        Ok(format!("{host}:{}", request.url.port().unwrap_or(DEFAULT_KDC_PORT)))
    }

    fn send_tcp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        let mut last_error = None;
        let mut stream = None;
        for addr in addr.to_socket_addrs().map_err(kdc_error)? {
            match TcpStream::connect_timeout(&addr, KDC_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let mut stream = match (stream, last_error) {
            (Some(s), _) => s,
            (None, Some(e)) => return Err(kdc_error(e)),
            (None, None) => {
                return Err(sspi::Error::new(
                    sspi::ErrorKind::NoAuthenticatingAuthority,
                    "KDC host did not resolve",
                ));
            }
        };
        stream.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        stream.set_write_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;

        Self::exchange_tcp(&mut stream, &request.data)
    }

    /// Sends a request, already framed with its 4-byte big-endian length, and reads the framed reply.
    fn exchange_tcp(stream: &mut (impl Read + Write), request: &[u8]) -> sspi::Result<Vec<u8>> {
        stream.write_all(request).map_err(kdc_error)?;

        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        // The length comes from the network, unauthenticated: it is checked before anything is allocated.
        let body_len = usize::try_from(u32::from_be_bytes(len))
            .ok()
            .filter(|&len| len <= MAX_KDC_REPLY)
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;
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

        let mut buf = vec![0u8; 0xFFFF];
        let n = socket.recv(&mut buf).map_err(kdc_error)?;
        let n_u32 = u32::try_from(n)
            .map_err(|_| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;

        // sspi expects the reply framed like a TCP reply.
        let mut reply = Vec::with_capacity(n + 4);
        reply.extend_from_slice(&n_u32.to_be_bytes());
        reply.extend_from_slice(&buf[..n]);
        Ok(reply)
    }
}

fn kdc_error(e: std::io::Error) -> sspi::Error {
    sspi::Error::new(
        sspi::ErrorKind::NoAuthenticatingAuthority,
        format!("KDC I/O error: {e}"),
    )
}

impl NetworkClient for KdcClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        match request.protocol {
            NetworkProtocol::Tcp => Self::send_tcp(request),
            NetworkProtocol::Udp => Self::send_udp(request),
            NetworkProtocol::Http | NetworkProtocol::Https => Err(sspi::Error::new(
                sspi::ErrorKind::NoAuthenticatingAuthority,
                "KDC proxy (HTTP/HTTPS) is not supported; use a tcp:// or udp:// KDC URL",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_bindings_layout() {
        let cb = sec_channel_bindings(b"tls-server-end-point:", &[0xAA; 32]);
        assert_eq!(cb.len(), 32 + 21 + 32);
        assert_eq!(&cb[24..28], &53u32.to_le_bytes());
        assert_eq!(&cb[28..32], &32u32.to_le_bytes());
    }

    #[test]
    fn oversized_kdc_reply_is_refused() {
        // A reply announcing 2 GiB, and nothing after it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let kdc = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 8];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(&0x7FFF_FFFFu32.to_be_bytes()).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        let error = KdcClient::exchange_tcp(&mut stream, &[0, 0, 0, 4, 1, 2, 3, 4]).unwrap_err();
        assert!(error.to_string().contains("too long"), "{error}");
        kdc.join().unwrap();
    }

    #[test]
    fn ntlm_first_token() {
        let credentials = SspiCredentials {
            package: SspiPackage::Ntlm,
            username: String::from("CONTOSO\\alice"),
            password: String::from("password"),
            ..SspiCredentials::default()
        };
        let mut session = SspiSession::new(
            &credentials,
            String::from("MSSQLSvc/db.contoso.com:1433"),
            "client",
            Arc::new(KdcClient),
        )
        .expect("NTLM context");
        let out = session.step(None).expect("first NTLM round");
        assert!(!out.complete);
        assert!(out.token.starts_with(b"NTLMSSP\0"));
    }

    #[test]
    fn debug_hides_the_token() {
        let output = SspiOutput {
            token: vec![211, 212, 213],
            complete: false,
        };
        let text = format!("{output:?}");
        assert!(text.contains("token_len: 3") && !text.contains("211"), "{text}");
    }
}
