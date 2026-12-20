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
use ironmsrpc_tokio::connector::{AuthPackage, Credentials, KdcClient};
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
    /// The `WWW-Authenticate` / `Authorization` scheme.
    pub(crate) scheme: &'static str,
    /// The protocol of the encrypted bodies.
    pub(crate) protocol: Protocol,
}

impl HttpSecurity {
    /// A client context for the SPN `target` (`HTTP/server.example.com`).
    pub(crate) fn new(credentials: &Credentials, target: String) -> Result<Self> {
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
            network: Arc::new(KdcClient),
            complete: false,
            scheme,
            protocol,
        })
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
