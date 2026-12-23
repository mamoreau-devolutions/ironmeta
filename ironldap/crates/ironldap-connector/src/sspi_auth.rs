//! SPNEGO authentication and message protection through `sspi-rs`.
//!
//! A `GSS-SPNEGO` bind carries SPNEGO tokens in SASL credentials ([MS-ADTS] 3.1.1.3.4.5.2). The client uses
//! the `Negotiate` provider, which wraps the NTLM or Kerberos tokens in SPNEGO (with `mechListMIC`), restricted to
//! the configured package.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use sspi::generator::GeneratorState;
use sspi::negotiate::ProtocolConfig;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, EncryptionFlags, Kerberos,
    KerberosConfig, Negotiate, NegotiateConfig, NetworkProtocol, NetworkRequest, Ntlm, SecurityBuffer,
    SecurityBufferRef, SecurityStatus, Sspi, SspiImpl, Username,
};

use crate::config::{Credentials, SspiPackage, sec_channel_bindings};
use crate::network::{AsyncNetworkClient, Blocking};
use crate::{ConnectorError, ConnectorResult};

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;
/// The longest KDC reply accepted: a ticket with a large PAC takes tens of kilobytes.
const MAX_KDC_REPLY: usize = 1024 * 1024;

/// Which tokens the context produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mechanism {
    /// SPNEGO (`GSS-SPNEGO`).
    Spnego,
    /// GSS-API Kerberos (`GSSAPI`).
    Kerberos,
    /// Raw NTLM messages (Sicily).
    Ntlm,
}

/// The sspi-rs provider and its credentials handle: `Negotiate` (SPNEGO) for `GSS-SPNEGO`, `Kerberos` (GSS-API
/// Kerberos tokens) for `GSSAPI`, `Ntlm` (raw NTLM messages) for Sicily.
enum Provider {
    Negotiate(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
    Kerberos(Box<Kerberos>, <Kerberos as SspiImpl>::CredentialsHandle),
    Ntlm(Box<Ntlm>, <Ntlm as SspiImpl>::CredentialsHandle),
    /// The system SSPI library.
    #[cfg(windows)]
    System(Box<dyn SystemContext + Send + Sync>),
}

/// What a login needs of the system library's context, so that a test can stand in for a domain.
#[cfg(windows)]
pub(crate) trait SystemContext {
    fn step(&mut self, server_token: Option<&[u8]>) -> Result<system_sspi::Step, system_sspi::Error>;
    fn wrap(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, system_sspi::Error>;
    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error>;
    fn unwrap_signed(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error>;
}

#[cfg(windows)]
impl SystemContext for system_sspi::Context {
    fn step(&mut self, server_token: Option<&[u8]>) -> Result<system_sspi::Step, system_sspi::Error> {
        self.step(server_token)
    }

    fn wrap(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
        self.wrap(plaintext)
    }

    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
        self.unwrap(token)
    }

    fn unwrap_signed(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
        self.unwrap_signed(token)
    }
}

/// Runs `$body` with `$p` bound to the provider and `$h` to its credentials handle, whichever it is.
/// The system library's context is `$s` in `$system`.
macro_rules! with_provider {
    ($provider:expr, ($p:ident, $h:pat) => $body:expr, $s:ident => $system:expr) => {
        match $provider {
            Provider::Negotiate($p, $h) => $body,
            Provider::Kerberos($p, $h) => $body,
            Provider::Ntlm($p, $h) => $body,
            #[cfg(windows)]
            Provider::System($s) => $system,
        }
    };
}

/// Client side of an SSPI security context: the exchange, then message protection.
pub(crate) struct SspiSession {
    provider: Provider,
    target: String,
    flags: ClientRequestFlags,
    channel_bindings: Option<Vec<u8>>,
    network: Arc<dyn NetworkClient + Send + Sync>,
    complete: bool,
    may_block: bool,
}

impl core::fmt::Debug for SspiSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SspiSession")
            .field("target", &self.target)
            .field("flags", &self.flags)
            .field("channel_bindings", &self.channel_bindings.is_some())
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl SspiSession {
    /// Creates a client context for `target` (the SPN, such as `ldap/dc.example.com`). With `seal`, the context
    /// negotiates integrity and confidentiality for a SASL security layer; without, neither (Active Directory
    /// expects a security layer whenever the context has them). `mechanism` says which tokens it produces.
    pub(crate) fn new(
        credentials: &Credentials,
        target: String,
        client_computer_name: &str,
        seal: bool,
        mechanism: Mechanism,
        channel_bindings: Option<&[u8]>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        tracing::debug!(package = ?credentials.package, %target, seal, "starting SSPI");
        #[cfg(not(windows))]
        credentials.checked_backend()?;
        #[cfg(windows)]
        if credentials.checked_backend()? == crate::SspiBackend::System {
            return Self::system(credentials, target, seal, mechanism, channel_bindings, network);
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
        if mechanism == Mechanism::Ntlm {
            if credentials.package == SspiPackage::Kerberos {
                return Err(ConnectorError::config("Sicily binds are NTLM only"));
            }
            let mut provider = Ntlm::with_config(NtlmConfig::new(client_computer_name.to_owned()));
            let handle = provider
                .acquire_credentials_handle()
                .with_credential_use(CredentialUse::Outbound)
                .with_auth_data(&identity)
                .execute(&mut provider)?
                .credentials_handle;
            let options = ContextOptions {
                seal,
                channel_bindings,
                may_block: false,
                wrapped_negotiation: false,
            };
            return Self::from_provider(Provider::Ntlm(Box::new(provider), handle), target, options, network);
        }
        let identity = sspi::Credentials::AuthIdentity(identity);
        if mechanism == Mechanism::Kerberos {
            if credentials.package == SspiPackage::Ntlm {
                return Err(ConnectorError::config("the GSSAPI mechanism is Kerberos only"));
            }
            let mut provider = Kerberos::new_client_from_config(kerberos_config())?;
            let handle = provider
                .acquire_credentials_handle()
                .with_credential_use(CredentialUse::Outbound)
                .with_auth_data(&identity)
                .execute(&mut provider)?
                .credentials_handle;
            let options = ContextOptions {
                seal,
                channel_bindings,
                may_block: true,
                wrapped_negotiation: true,
            };
            return Self::from_provider(Provider::Kerberos(Box::new(provider), handle), target, options, network);
        }
        let (protocol_config, package_list): (Box<dyn ProtocolConfig>, &str) = match credentials.package {
            SspiPackage::Ntlm => (Box::new(NtlmConfig::new(client_computer_name.to_owned())), "ntlm"),
            SspiPackage::Kerberos => (Box::new(kerberos_config()), "kerberos"),
            // Without an explicit KDC, start from NTLM: sspi-rs switches to Kerberos when it discovers a KDC for
            // the user's realm. Starting from Kerberos would fail without falling back once the server answered.
            SspiPackage::Negotiate => match &credentials.kdc_url {
                Some(_) => (Box::new(kerberos_config()), "kerberos,ntlm"),
                None => (
                    Box::new(NtlmConfig::new(client_computer_name.to_owned())),
                    "kerberos,ntlm",
                ),
            },
        };
        let config = NegotiateConfig::new(
            protocol_config,
            Some(String::from(package_list)),
            client_computer_name.to_owned(),
        );
        let mut provider = Negotiate::new_client(config)?;
        let handle = provider
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&identity)
            .execute(&mut provider)?
            .credentials_handle;
        let options = ContextOptions {
            seal,
            channel_bindings,
            may_block: credentials.package != SspiPackage::Ntlm,
            wrapped_negotiation: false,
        };
        Self::from_provider(
            Provider::Negotiate(Box::new(provider), handle),
            target,
            options,
            network,
        )
    }

    /// With the system library.
    #[cfg(windows)]
    fn system(
        credentials: &Credentials,
        target: String,
        seal: bool,
        mechanism: Mechanism,
        channel_bindings: Option<&[u8]>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        use system_sspi::{Identity, Options, Package, Protection};

        let identity = if credentials.username.is_empty() {
            credentials
                .logon
                .as_ref()
                .map_or(Identity::CurrentUser, |logon| Identity::User(&logon.0))
        } else {
            Identity::account(
                &credentials.username,
                credentials.domain.as_deref(),
                &credentials.password,
            )
        };
        let package = match mechanism {
            Mechanism::Spnego => Package::Negotiate,
            Mechanism::Kerberos => Package::Kerberos,
            Mechanism::Ntlm => Package::Ntlm,
        };
        // GSSAPI wraps its security layer negotiation whatever layer it chooses.
        let protection = if seal || mechanism == Mechanism::Kerberos {
            Protection::IntegrityAndPrivacy
        } else {
            Protection::None
        };
        let bindings = channel_bindings.map(sec_channel_bindings).transpose()?;
        let options = Options::new(protection).with_channel_bindings(bindings);
        let context = system_sspi::Context::new(identity, package, &target, options)?;
        Ok(Self::from_system(Box::new(context), target, network))
    }

    #[cfg(windows)]
    pub(crate) fn from_system(
        context: Box<dyn SystemContext + Send + Sync>,
        target: String,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> Self {
        Self {
            provider: Provider::System(context),
            target,
            flags: ClientRequestFlags::empty(),
            channel_bindings: None,
            network,
            complete: false,
            // It talks to the KDC itself, and its steps wait for one another, also those of NTLM.
            may_block: true,
        }
    }

    fn from_provider(
        provider: Provider,
        target: String,
        options: ContextOptions<'_>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let ContextOptions {
            seal,
            channel_bindings,
            may_block,
            wrapped_negotiation,
        } = options;
        // No USE_SESSION_KEY: sspi-rs would start Kerberos user-to-user, which servers reject.
        let mut flags = ClientRequestFlags::ALLOCATE_MEMORY | ClientRequestFlags::MUTUAL_AUTH;
        // GSSAPI wraps its security layer negotiation whatever layer it chooses (RFC 4752 3.3), and sspi-rs's
        // Kerberos wrap always encrypts: Active Directory refuses that wrap from a context without confidentiality.
        if seal || wrapped_negotiation {
            flags |= ClientRequestFlags::INTEGRITY
                | ClientRequestFlags::CONFIDENTIALITY
                | ClientRequestFlags::SEQUENCE_DETECT
                | ClientRequestFlags::REPLAY_DETECT;
        }

        Ok(Self {
            provider,
            target,
            flags,
            channel_bindings: channel_bindings.map(sec_channel_bindings).transpose()?,
            network,
            complete: false,
            may_block,
        })
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// `true` when a step may block: to talk to the KDC, or in the system library.
    pub(crate) fn may_block(&self) -> bool {
        self.may_block
    }

    /// Runs one `InitializeSecurityContext` round with the server token (none for the first round) and returns
    /// the token for the server, which may be empty.
    ///
    /// The network requests go through `network`, or through the session's blocking client when `None`
    /// (which may block while talking to the KDC).
    pub(crate) async fn step(
        &mut self,
        server_token: Option<&[u8]>,
        network: Option<&dyn AsyncNetworkClient>,
    ) -> ConnectorResult<Vec<u8>> {
        let blocking = Arc::clone(&self.network);
        let blocking = Blocking(blocking.as_ref());
        let network = network.unwrap_or(&blocking);
        // Kerberos needs an input buffer list even on the first round (it looks for channel bindings in it).
        let mut input = Vec::with_capacity(2);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(cb) = &self.channel_bindings {
            input.push(SecurityBuffer::new(cb.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = with_provider!(&mut self.provider, (provider, handle) => {
            let mut builder = provider
                .initialize_security_context()
                .with_credentials_handle(handle)
                .with_context_requirements(self.flags)
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);

            let mut generator = provider.initialize_security_context_impl(&mut builder)?;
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
        }, system => {
            let system_sspi::Step { token, complete } = system.step(server_token)?;
            self.complete = complete;
            tracing::debug!(complete, token_len = token.len(), "system InitializeSecurityContextW");
            return Ok(token);
        });
        let [out] = output;
        tracing::debug!(?status, token_len = out.buffer.len(), "SSPI InitializeSecurityContext");

        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::protocol(format!("unexpected SSPI status {other:?}")));
            }
        };
        Ok(out.buffer)
    }

    /// Signs and encrypts `plaintext` (`EncryptMessage`): the security trailer (NTLM signature, Kerberos wrap
    /// token header) followed by the encrypted data, the token of a SASL buffer.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        let sizes = with_provider!(&mut self.provider, (provider, _) => provider.query_context_sizes()?,
            system => return Ok(system.wrap(plaintext)?));
        let trailer_len = usize::try_from(sizes.security_trailer)
            .map_err(|_| ConnectorError::protocol("security trailer too large"))?;
        let mut trailer = vec![0u8; trailer_len];
        let mut data = plaintext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(&mut data),
        ];
        with_provider!(&mut self.provider, (provider, _) => {
            provider.encrypt_message(EncryptionFlags::empty(), &mut buffers)?
        }, system => return Ok(system.wrap(plaintext)?));
        let [trailer, data] = &buffers;
        let mut token = Vec::with_capacity(trailer.data().len() + data.data().len());
        token.extend_from_slice(trailer.data());
        token.extend_from_slice(data.data());
        Ok(token)
    }

    /// The same as [`SspiSession::unseal`] for a message that the server only signs: the offer of a `GSSAPI` bind.
    pub(crate) fn unwrap_signed(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        #[cfg(windows)]
        if let Provider::System(system) = &mut self.provider {
            return Ok(system.unwrap_signed(token)?);
        }
        self.unseal(token)
    }

    /// Verifies and decrypts the token of a SASL buffer (`DecryptMessage`).
    pub(crate) fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        #[cfg(windows)]
        if let Provider::System(system) = &mut self.provider {
            return Ok(system.unwrap(token)?);
        }
        let mut stream = token.to_vec();
        let mut buffers = [
            SecurityBufferRef::stream_buf(&mut stream),
            SecurityBufferRef::data_buf(&mut []),
        ];
        with_provider!(&mut self.provider, (provider, _) => provider.decrypt_message(&mut buffers)?,
            _system => return Err(ConnectorError::InvalidState("system context")));
        let [_, data] = &buffers;
        Ok(data.data().to_vec())
    }
}

/// Settings of the security context.
struct ContextOptions<'a> {
    seal: bool,
    channel_bindings: Option<&'a [u8]>,
    may_block: bool,
    /// The mechanism wraps its own messages (GSSAPI): request integrity and confidentiality even without a
    /// security layer.
    wrapped_negotiation: bool,
}

/// Parses `DOMAIN\user`, `user@REALM` or `user` (with an optional separate domain).
pub(crate) fn parse_username(username: &str, domain: Option<&str>) -> ConnectorResult<Username> {
    let result = if let Some((domain, user)) = username.split_once('\\') {
        Username::new_down_level_logon_name(user, domain)
    } else if let Some(domain) = domain {
        Username::new(username, Some(domain))
    } else {
        Username::parse(username)
    };
    result.map_err(|e| ConnectorError::config(format!("invalid user name `{username}`: {e}")))
}

/// A blocking [`NetworkClient`] talking to the KDC directly over TCP or UDP with `std::net`, or through a KDC
/// proxy ([MS-KKDCP]) for `https://` (and `http://`) URLs with the `kdc-proxy` feature.
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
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

        // The request is already framed with its 4-byte big-endian length.
        stream.write_all(&request.data).map_err(kdc_error)?;

        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        let body_len = usize::try_from(u32::from_be_bytes(len))
            .ok()
            .filter(|len| *len <= MAX_KDC_REPLY)
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;
        let mut reply = vec![0u8; 4 + body_len];
        reply[..4].copy_from_slice(&len);
        stream.read_exact(&mut reply[4..]).map_err(kdc_error)?;
        Ok(reply)
    }

    fn send_udp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = Self::address(request)?;
        // A socket of the address's own family, connected: it takes replies from the KDC only.
        let connect = |addr: SocketAddr| {
            let socket = UdpSocket::bind(match addr {
                SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            })?;
            socket.connect(addr)?;
            socket.set_read_timeout(Some(KDC_TIMEOUT))?;
            socket.send(&request.data)?;
            Ok::<_, std::io::Error>(socket)
        };
        let mut sent = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "KDC host did not resolve",
        ));
        for addr in addr.to_socket_addrs().map_err(kdc_error)? {
            sent = connect(addr);
            if sent.is_ok() {
                break;
            }
        }
        let socket = sent.map_err(kdc_error)?;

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
            #[cfg(feature = "kdc-proxy")]
            NetworkProtocol::Http | NetworkProtocol::Https => {
                sspi::network_client::reqwest_network_client::ReqwestNetworkClient.send(request)
            }
            #[cfg(not(feature = "kdc-proxy"))]
            NetworkProtocol::Http | NetworkProtocol::Https => Err(sspi::Error::new(
                sspi::ErrorKind::NoAuthenticatingAuthority,
                "KDC proxy (HTTP/HTTPS) support is not built in (the `kdc-proxy` feature); use a tcp:// or udp:// \
                 KDC URL",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kdc_request(protocol: NetworkProtocol, scheme: &str, address: SocketAddr) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: format!("{scheme}://{address}").parse().unwrap(),
            data: b"request".to_vec(),
        }
    }

    /// A KDC reply that announces 4 GiB is refused before any memory is reserved for it.
    #[test]
    fn kdc_reply_length_is_limited() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0; 7]).unwrap();
            stream.write_all(&[0xFF; 4]).unwrap();
        });
        let error = KdcClient
            .send(&kdc_request(NetworkProtocol::Tcp, "tcp", address))
            .unwrap_err();
        assert!(error.to_string().contains("too long"), "{error}");
        server.join().unwrap();
    }

    /// Over UDP: a KDC with an IPv6 address, and a datagram from another address, which is not its reply.
    #[test]
    fn kdc_over_udp() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            // A machine without IPv6 has nothing to test there.
            let Ok(kdc) = UdpSocket::bind(local) else {
                continue;
            };
            let address = kdc.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut buf = [0; 16];
                let (len, client) = kdc.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..len], b"request");
                let other = UdpSocket::bind(local).unwrap();
                other.send_to(b"forged", client).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                kdc.send_to(b"reply", client).unwrap();
            });
            let reply = KdcClient
                .send(&kdc_request(NetworkProtocol::Udp, "udp", address))
                .unwrap();
            assert_eq!(reply, b"\0\0\0\x05reply");
            server.join().unwrap();
        }
    }

    #[test]
    fn spnego_first_token() {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        let mut session = SspiSession::new(
            &credentials,
            String::from("ldap/dc.contoso.com"),
            "client",
            true,
            Mechanism::Spnego,
            None,
            Arc::new(KdcClient),
        )
        .expect("NTLM context");
        let token = crate::network::now(session.step(None, None))
            .unwrap()
            .expect("first round");
        assert!(!session.is_complete());
        // SPNEGO NegTokenInit: [APPLICATION 0] (0x60).
        assert_eq!(token.first(), Some(&0x60));
        assert!(session.seal(b"too early").is_err());
    }

    #[test]
    fn user_names() {
        assert!(parse_username("CONTOSO\\alice", None).is_ok());
        assert!(parse_username("alice@contoso.com", None).is_ok());
        assert!(parse_username("alice", Some("CONTOSO")).is_ok());
    }
}
