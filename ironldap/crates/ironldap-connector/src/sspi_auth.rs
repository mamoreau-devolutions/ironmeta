//! SPNEGO authentication and message protection through `sspi-rs`.
//!
//! A `GSS-SPNEGO` bind carries SPNEGO tokens in SASL credentials ([MS-ADTS] 3.1.1.3.4.5.2). The client uses
//! the `Negotiate` provider, which wraps the NTLM or Kerberos tokens in SPNEGO (with `mechListMIC`), restricted to
//! the configured package.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use sspi::negotiate::ProtocolConfig;
use sspi::network_client::NetworkClient;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, EncryptionFlags, KerberosConfig,
    Negotiate, NegotiateConfig, NetworkProtocol, NetworkRequest, SecurityBuffer, SecurityBufferRef, SecurityStatus,
    Sspi, SspiImpl, Username,
};

use crate::config::{Credentials, SspiPackage, sec_channel_bindings};
use crate::{ConnectorError, ConnectorResult};

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;

/// Client side of an SSPI security context: the exchange, then message protection.
pub(crate) struct SspiSession {
    provider: Negotiate,
    credentials: <Negotiate as SspiImpl>::CredentialsHandle,
    target: String,
    flags: ClientRequestFlags,
    channel_bindings: Option<Vec<u8>>,
    network: Arc<dyn NetworkClient + Send + Sync>,
    complete: bool,
    kerberos_possible: bool,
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
    /// expects a security layer whenever the context has them).
    pub(crate) fn new(
        credentials: &Credentials,
        target: String,
        client_computer_name: &str,
        seal: bool,
        channel_bindings: Option<&[u8]>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        tracing::debug!(package = ?credentials.package, %target, seal, "starting SSPI");
        if credentials.username.is_empty() {
            return Err(ConnectorError::config("sspi-rs needs a user name and password"));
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

        // No USE_SESSION_KEY: sspi-rs would start Kerberos user-to-user, which servers reject.
        let mut flags = ClientRequestFlags::ALLOCATE_MEMORY | ClientRequestFlags::MUTUAL_AUTH;
        if seal {
            flags |= ClientRequestFlags::INTEGRITY
                | ClientRequestFlags::CONFIDENTIALITY
                | ClientRequestFlags::SEQUENCE_DETECT
                | ClientRequestFlags::REPLAY_DETECT;
        }

        Ok(Self {
            provider,
            credentials: handle,
            target,
            flags,
            channel_bindings: channel_bindings.map(sec_channel_bindings).transpose()?,
            network,
            complete: false,
            kerberos_possible: credentials.package != SspiPackage::Ntlm,
        })
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// `true` when a step may talk to the KDC (and block).
    pub(crate) fn may_block(&self) -> bool {
        self.kerberos_possible
    }

    /// Runs one `InitializeSecurityContext` round with the server token (none for the first round) and returns
    /// the token for the server, which may be empty.
    ///
    /// This may block while talking to the KDC.
    pub(crate) fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<Vec<u8>> {
        // Kerberos needs an input buffer list even on the first round (it looks for channel bindings in it).
        let mut input = Vec::with_capacity(2);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(cb) = &self.channel_bindings {
            input.push(SecurityBuffer::new(cb.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = {
            let mut builder = self
                .provider
                .initialize_security_context()
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(self.flags)
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);

            self.provider
                .initialize_security_context_impl(&mut builder)?
                .resolve_with_client(self.network.as_ref())?
                .status
        };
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
        let trailer_len = usize::try_from(self.provider.query_context_sizes()?.security_trailer)
            .map_err(|_| ConnectorError::protocol("security trailer too large"))?;
        let mut trailer = vec![0u8; trailer_len];
        let mut data = plaintext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.provider.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        let [trailer, data] = &buffers;
        let mut token = Vec::with_capacity(trailer.data().len() + data.data().len());
        token.extend_from_slice(trailer.data());
        token.extend_from_slice(data.data());
        Ok(token)
    }

    /// Verifies and decrypts the token of a SASL buffer (`DecryptMessage`).
    pub(crate) fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        let mut stream = token.to_vec();
        let mut buffers = [
            SecurityBufferRef::stream_buf(&mut stream),
            SecurityBufferRef::data_buf(&mut []),
        ];
        self.provider.decrypt_message(&mut buffers)?;
        let [_, data] = &buffers;
        Ok(data.data().to_vec())
    }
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
            .map_err(|_| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "KDC reply too long"))?;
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

    #[test]
    fn spnego_first_token() {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        let mut session = SspiSession::new(
            &credentials,
            String::from("ldap/dc.contoso.com"),
            "client",
            true,
            None,
            Arc::new(KdcClient),
        )
        .expect("NTLM context");
        let token = session.step(None).expect("first round");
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
