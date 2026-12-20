//! The security context of a WinRM HTTP connection: NTLM, Kerberos or SPNEGO through sspi-rs, without the
//! DCE style of RPC, and the sealing of messages for WinRM message encryption ([MS-WSMV] 2.2.9.1).

use std::sync::Arc;

use ironmsrpc_tokio::connector::sspi::credssp::SspiContext;
use ironmsrpc_tokio::connector::sspi::network_client::NetworkClient;
use ironmsrpc_tokio::connector::sspi::ntlm::NtlmConfig;
use ironmsrpc_tokio::connector::sspi::{
    self, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, CredentialsBuffers, DataRepresentation,
    EncryptionFlags, Kerberos, KerberosConfig, Negotiate, NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferRef,
    SecurityStatus, Sspi as _, SspiImpl as _, Username,
};
use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironwmi_wsman::encryption::Protocol;

use crate::error::{Error, Result};

fn sspi_error(e: sspi::Error) -> Error {
    Error::Http(format!("SSPI: {e}"))
}

pub(crate) struct HttpSecurity {
    context: SspiContext,
    credentials: Option<CredentialsBuffers>,
    target: String,
    network: Arc<dyn NetworkClient + Send + Sync>,
    complete: bool,
    /// A `SEC_CHANNEL_BINDINGS` structure, sent with every step over TLS.
    channel_bindings: Option<Vec<u8>>,
    /// The `WWW-Authenticate` / `Authorization` scheme.
    pub(crate) scheme: &'static str,
    /// The protocol of the encrypted bodies.
    pub(crate) protocol: Protocol,
}

impl HttpSecurity {
    /// A client context for the SPN `target` (`HTTP/server.example.com`); `network` reaches the KDC.
    pub(crate) fn new(
        credentials: &Credentials,
        target: String,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> Result<Self> {
        let username = match credentials.username.split_once('\\') {
            Some((domain, user)) => Username::new_down_level_logon_name(user, domain),
            None => Username::new(&credentials.username, credentials.domain.as_deref()),
        }
        .map_err(|e| Error::Http(format!("invalid user name: {e}")))?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };
        let client = credentials.client_name.clone();
        let kerberos_config = || match &credentials.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, client.clone()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), client.clone()),
        };
        let (mut context, scheme, protocol) = match credentials.package {
            AuthPackage::Ntlm => (
                SspiContext::Ntlm(Ntlm::with_config(NtlmConfig::new(client.clone()))),
                "Negotiate",
                Protocol::Spnego,
            ),
            AuthPackage::Kerberos => (
                SspiContext::Kerberos(Kerberos::new_client_from_config(kerberos_config()).map_err(sspi_error)?),
                "Kerberos",
                Protocol::Kerberos,
            ),
            AuthPackage::Negotiate => {
                let config: Box<dyn sspi::negotiate::ProtocolConfig> = match &credentials.kdc_url {
                    Some(_) => Box::new(kerberos_config()),
                    None => Box::new(NtlmConfig::new(client.clone())),
                };
                let config = NegotiateConfig::new(config, Some(String::from("kerberos,ntlm")), client.clone());
                (
                    SspiContext::Negotiate(Negotiate::new_client(config).map_err(sspi_error)?),
                    "Negotiate",
                    Protocol::Spnego,
                )
            }
        };
        let handle = context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut context)
            .map_err(sspi_error)?
            .credentials_handle;
        Ok(Self {
            context,
            credentials: handle,
            target,
            network,
            complete: false,
            channel_bindings: None,
            scheme,
            protocol,
        })
    }

    /// Binds the authentication to the TLS connection with the `tls-server-end-point` data ([RFC 5929] 4)
    /// of the server certificate `certificate` (DER).
    ///
    /// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
    #[cfg(feature = "winrm-tls")]
    pub(crate) fn bind_to_certificate(&mut self, certificate: &[u8]) {
        let mut data = b"tls-server-end-point:".to_vec();
        data.extend_from_slice(&certificate_hash(certificate));
        let mut bindings = Vec::with_capacity(32 + data.len());
        // Initiator and acceptor address types, lengths and offsets: all zero.
        bindings.extend_from_slice(&[0; 24]);
        bindings.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        bindings.extend_from_slice(&32u32.to_le_bytes());
        bindings.extend_from_slice(&data);
        self.channel_bindings = Some(bindings);
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// One step of the exchange; returns the token for the server (possibly empty).
    pub(crate) fn step(&mut self, server_token: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut input = Vec::with_capacity(1);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(bindings) = &self.channel_bindings {
            input.push(SecurityBuffer::new(bindings.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let mut builder = self
                .context
                .initialize_security_context()
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(
                    ClientRequestFlags::MUTUAL_AUTH
                        | ClientRequestFlags::INTEGRITY
                        | ClientRequestFlags::CONFIDENTIALITY
                        | ClientRequestFlags::SEQUENCE_DETECT
                        | ClientRequestFlags::REPLAY_DETECT,
                )
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);
            self.context
                .initialize_security_context_impl(&mut builder)
                .map_err(sspi_error)?
                .resolve_with_client(self.network.as_ref())
                .map_err(sspi_error)?
                .status
        };
        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => return Err(Error::Http(format!("unexpected SSPI status {other:?}"))),
        };
        let [output] = output;
        Ok(output.buffer)
    }

    /// Seals `data` in place and returns the security trailer.
    pub(crate) fn seal(&mut self, data: &mut [u8]) -> Result<Vec<u8>> {
        let size = self.context.query_context_sizes().map_err(sspi_error)?.security_trailer;
        let mut trailer = vec![0; usize::try_from(size).map_err(|_| Error::Http("trailer size".into()))?];
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(data),
        ];
        self.context
            .encrypt_message(EncryptionFlags::empty(), &mut buffers)
            .map_err(sspi_error)?;
        Ok(trailer)
    }

    /// Unseals `sealed` in place, with its security trailer.
    pub(crate) fn unseal(&mut self, trailer: &mut [u8], sealed: &mut [u8]) -> Result<()> {
        let mut buffers = [
            SecurityBufferRef::token_buf(trailer),
            SecurityBufferRef::data_buf(sealed),
        ];
        self.context.decrypt_message(&mut buffers).map_err(sspi_error)?;
        Ok(())
    }
}

/// The hash of a certificate for `tls-server-end-point`: that of its signature algorithm, or SHA-256 for MD5,
/// SHA-1, SHA-256 and algorithms that carry the hash in parameters (RSASSA-PSS).
#[cfg(feature = "winrm-tls")]
fn certificate_hash(der: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;

    // DER encodings of the signature algorithm OIDs with SHA-384 and SHA-512.
    const SHA384: [&[u8]; 2] = [
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C],
        &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03],
    ];
    const SHA512: [&[u8]; 2] = [
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D],
        &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04],
    ];
    let has = |oids: [&[u8]; 2]| oids.iter().any(|oid| der.windows(oid.len()).any(|w| w == *oid));
    if has(SHA512) {
        sha2::Sha512::digest(der).to_vec()
    } else if has(SHA384) {
        sha2::Sha384::digest(der).to_vec()
    } else {
        sha2::Sha256::digest(der).to_vec()
    }
}
