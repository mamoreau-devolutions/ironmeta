//! SPNEGO authentication through `sspi-rs` or the system security library.
//!
//! SMB carries GSS tokens in SESSION_SETUP security buffers ([MS-SMB2] 3.2.5.3). With `sspi-rs` the client always
//! uses the `Negotiate` provider, which wraps the NTLM or Kerberos tokens in SPNEGO (with `mechListMIC`), restricted
//! to the configured package.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use sspi::generator::GeneratorState;
use sspi::negotiate::ProtocolConfig;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, KerberosConfig, Negotiate,
    NegotiateConfig, NetworkProtocol, NetworkRequest, SecurityBuffer, SecurityStatus, Sspi, SspiImpl, Username,
};

use crate::config::{Credentials, SspiBackend, SspiPackage};
use crate::network::{AsyncNetworkClient, Blocking, now};
use crate::{ConnectorError, ConnectorResult, anonymous};

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;
/// The largest KDC reply accepted; Kerberos replies are a few kilobytes.
const MAX_KDC_REPLY: usize = 1024 * 1024;

/// Outcome of one `InitializeSecurityContext` call.
pub struct SspiOutput {
    /// Token to send to the server; may be empty.
    pub token: Vec<u8>,
    /// `true` when the security context is complete on the client side.
    pub complete: bool,
}

/// Without the token, only its length.
impl core::fmt::Debug for SspiOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SspiOutput")
            .field("token", &format_args!("{} bytes", self.token.len()))
            .field("complete", &self.complete)
            .finish()
    }
}

struct PortableContext {
    provider: Negotiate,
    credentials: <Negotiate as SspiImpl>::CredentialsHandle,
}

enum Provider {
    /// The number of rounds done.
    Anonymous(u8),
    Portable(Box<PortableContext>),
    #[cfg(windows)]
    System(Box<system_sspi::Context>),
}

/// Client side of an SSPI security context exchange.
pub struct SspiSession {
    provider: Provider,
    target: String,
    network: Arc<dyn NetworkClient + Send + Sync>,
    complete: bool,
    may_block: bool,
}

impl core::fmt::Debug for SspiSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let backend = match self.provider {
            Provider::Anonymous(_) => "anonymous",
            Provider::Portable(_) => "sspi-rs",
            #[cfg(windows)]
            Provider::System(_) => "system",
        };
        f.debug_struct("SspiSession")
            .field("backend", &backend)
            .field("target", &self.target)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl SspiSession {
    /// Creates a client context for `target` (the SPN, such as `cifs/fs.example.com`).
    pub fn new(
        credentials: &Credentials,
        target: String,
        client_computer_name: &str,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        if credentials.anonymous {
            return Ok(Self {
                provider: Provider::Anonymous(0),
                target,
                network,
                complete: false,
                may_block: false,
            });
        }
        let backend = credentials.backend.resolve(credentials);
        tracing::debug!(?backend, package = ?credentials.package, %target, "starting SSPI");
        let may_block = credentials.may_block();
        if backend == SspiBackend::System {
            return Self::new_system(credentials, target, network, may_block);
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
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut provider)?
            .credentials_handle;

        Ok(Self {
            provider: Provider::Portable(Box::new(PortableContext {
                provider,
                credentials: handle,
            })),
            target,
            network,
            complete: false,
            may_block,
        })
    }

    #[cfg(windows)]
    fn new_system(
        credentials: &Credentials,
        target: String,
        network: Arc<dyn NetworkClient + Send + Sync>,
        may_block: bool,
    ) -> ConnectorResult<Self> {
        use system_sspi::{Context, Identity, Options, Package, Protection};

        if credentials.kdc_url.is_some() {
            return Err(ConnectorError::config(
                "the system security library finds the KDC by itself: use sspi-rs, or remove the KDC URL",
            ));
        }
        let identity = if !credentials.username.is_empty() {
            Identity::account(
                &credentials.username,
                credentials.domain.as_deref(),
                &credentials.password,
            )
        } else if let Some(logon) = &credentials.logon {
            Identity::User(&logon.0)
        } else {
            Identity::CurrentUser
        };
        let package = match credentials.package {
            SspiPackage::Negotiate => Package::Negotiate,
            SspiPackage::Kerberos => Package::Kerberos,
            SspiPackage::Ntlm => Package::Ntlm,
        };
        let context = Context::new(identity, package, &target, Options::new(Protection::Integrity))?;
        Ok(Self {
            provider: Provider::System(Box::new(context)),
            target,
            network,
            complete: false,
            may_block,
        })
    }

    #[cfg(not(windows))]
    fn new_system(
        _: &Credentials,
        _: String,
        _: Arc<dyn NetworkClient + Send + Sync>,
        _: bool,
    ) -> ConnectorResult<Self> {
        Err(ConnectorError::config(
            "no system security library on this platform (GSSAPI is not supported yet): use sspi-rs",
        ))
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// `true` when a step may block (see [`Credentials::may_block`]). It may run on any thread, also for the current user.
    pub fn may_block(&self) -> bool {
        self.may_block
    }

    /// Runs one `InitializeSecurityContext` round with the server token (none for the first round).
    ///
    /// This may block (see [`SspiSession::may_block`]).
    pub fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SspiOutput> {
        now(self.step_with(server_token, None))
            .unwrap_or_else(|| Err(ConnectorError::protocol("a blocking network request did not complete")))
    }

    /// [`SspiSession::step`], with the network requests (Kerberos) sent through `network`, asynchronously. The system's
    /// library sends its own, and blocks.
    pub async fn step_async(
        &mut self,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<SspiOutput> {
        self.step_with(server_token, Some(network)).await
    }

    async fn step_with(
        &mut self,
        server_token: Option<&[u8]>,
        network: Option<&dyn AsyncNetworkClient>,
    ) -> ConnectorResult<SspiOutput> {
        let (status, token) = match &mut self.provider {
            Provider::Anonymous(rounds) => {
                *rounds += 1;
                match rounds {
                    1 => (SecurityStatus::ContinueNeeded, anonymous::first_token()),
                    2 => (SecurityStatus::Ok, anonymous::last_token()),
                    _ => return Err(ConnectorError::InvalidState("the authentication is complete")),
                }
            }
            Provider::Portable(ctx) => {
                let blocking_client = Arc::clone(&self.network);
                let blocking = Blocking(blocking_client.as_ref());
                let network = network.unwrap_or(&blocking);
                isc(ctx, &self.target, server_token, network).await?
            }
            #[cfg(windows)]
            Provider::System(ctx) => {
                let step = ctx.step(server_token)?;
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

    /// The session key of the established context (`SECPKG_ATTR_SESSION_KEY`).
    pub fn session_key(&self) -> ConnectorResult<Vec<u8>> {
        match &self.provider {
            // All zeros, which protects nothing ([MS-NLMP] 5.1).
            Provider::Anonymous(_) => Err(ConnectorError::InvalidState("an anonymous session has no key")),
            Provider::Portable(ctx) => {
                use secrecy::ExposeSecret as _;
                let keys = ctx.provider.query_context_session_key()?;
                Ok(keys.session_key.expose_secret().to_vec())
            }
            #[cfg(windows)]
            Provider::System(ctx) => Ok(ctx.session_key()?),
        }
    }
}

async fn isc(
    ctx: &mut PortableContext,
    target: &str,
    server_token: Option<&[u8]>,
    network: &dyn AsyncNetworkClient,
) -> ConnectorResult<(SecurityStatus, Vec<u8>)> {
    // Kerberos needs an input buffer list even on the first round (it looks for channel bindings in it).
    let mut input = Vec::with_capacity(1);
    if let Some(token) = server_token {
        input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
    }
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

    let status = {
        let mut builder = ctx
            .provider
            .initialize_security_context()
            .with_credentials_handle(&mut ctx.credentials)
            .with_context_requirements(
                // No USE_SESSION_KEY: sspi-rs would start Kerberos user-to-user, which servers reject.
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

/// A blocking [`NetworkClient`] talking to the KDC directly over TCP or UDP with `std::net`. KDC proxy URLs
/// ([MS-KKDCP], `https://`) need an HTTP client: ironsmb-tokio's `KdcNetworkClient` serves them (and hands the
/// rest to this one), and a browser sends them with `fetch` through an [`AsyncNetworkClient`].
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
        let mut buf = vec![0u8; 0xFFFF];
        let mut exchange = |addr: SocketAddr| {
            let any: IpAddr = if addr.is_ipv6() {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            };
            let socket = UdpSocket::bind((any, 0))?;
            // Only datagrams from the KDC are received.
            socket.connect(addr)?;
            socket.set_read_timeout(Some(KDC_TIMEOUT))?;
            socket.send(&request.data)?;
            socket.recv(&mut buf)
        };
        let mut result = None;
        for addr in addr.to_socket_addrs().map_err(kdc_error)? {
            let answer = exchange(addr);
            let answered = answer.is_ok();
            result = Some(answer);
            if answered {
                break;
            }
        }
        let n = result
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC host did not resolve"))?
            .map_err(kdc_error)?;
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
                "a KDC proxy URL needs an HTTP client: use ironsmb-tokio's KdcNetworkClient, or an \
                 AsyncNetworkClient",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spnego_first_token() {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        let credentials = Credentials {
            backend: SspiBackend::Portable,
            ..credentials
        };
        let mut session = SspiSession::new(
            &credentials,
            String::from("cifs/fs.contoso.com"),
            "client",
            Arc::new(KdcClient),
        )
        .expect("NTLM context");
        let out = session.step(None).expect("first round");
        assert!(!out.complete);
        // SPNEGO NegTokenInit: [APPLICATION 0] (0x60).
        assert_eq!(out.token.first(), Some(&0x60));
    }

    /// The length of a KDC reply is not a reason to allocate 4 GiB.
    #[test]
    fn kdc_replies_have_a_limit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let kdc = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.read_exact(&mut [0; 5]).expect("request");
            stream.write_all(&[0xFF; 4]).expect("length");
        });
        let request = NetworkRequest {
            protocol: NetworkProtocol::Tcp,
            url: url::Url::parse(&format!("tcp://127.0.0.1:{port}")).expect("URL"),
            data: vec![0, 0, 0, 1, 0],
        };
        let error = KdcClient.send(&request).expect_err("4 GiB").to_string();
        assert!(error.contains("too long"), "{error}");
        kdc.join().expect("KDC");
    }

    #[test]
    fn kdcs_answer_over_udp_on_both_ip_versions() {
        for host in ["127.0.0.1", "[::1]"] {
            // A machine without IPv6 cannot serve on it.
            let Ok(kdc) = UdpSocket::bind(format!("{host}:0")) else {
                continue;
            };
            let port = kdc.local_addr().expect("address").port();
            let kdc = std::thread::spawn(move || {
                kdc.set_read_timeout(Some(KDC_TIMEOUT)).expect("timeout");
                let mut request = [0; 16];
                let (n, client) = kdc.recv_from(&mut request).ok()?;
                kdc.send_to(&request[..n], client).ok()
            });
            let request = NetworkRequest {
                protocol: NetworkProtocol::Udp,
                url: url::Url::parse(&format!("udp://{host}:{port}")).expect("URL"),
                data: b"ping".to_vec(),
            };
            let reply = KdcClient.send(&request).expect("reply");
            assert_eq!(reply, b"\0\0\0\x04ping", "{host}");
            kdc.join().expect("KDC");
        }
    }

    #[test]
    fn kdc_proxy_urls_need_an_http_client() {
        let request = NetworkRequest {
            protocol: NetworkProtocol::Https,
            url: url::Url::parse("https://127.0.0.1/KdcProxy").expect("URL"),
            data: vec![0, 0, 0, 1, 0],
        };
        let error = KdcClient.send(&request).expect_err("no HTTP client").to_string();
        assert!(error.contains("HTTP client"), "{error}");
    }

    #[test]
    fn debug_output_has_no_tokens() {
        let output = SspiOutput {
            token: vec![201, 202, 203],
            complete: true,
        };
        let text = format!("{output:?}");
        assert!(text.contains("3 bytes") && !text.contains("202"), "{text}");
    }
}
