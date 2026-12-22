//! The NEGOTIATE exchange ([MS-SMB2] 3.2.4.2.2.2, 3.2.5.2).

use ironsmb_crypto::{Cipher, PreauthHash, SigningAlgorithm};
use ironsmb_pdu::{
    Capabilities, CipherId, Command, Dialect, HashAlgorithm, Message, NegotiateContext, NegotiateRequest,
    NegotiateResponse, ResponseBody, SecurityMode, SigningAlgorithmId,
};

use ironsmb_pdu::compression::{CompressionAlgorithm, CompressionCapabilities, CompressionContext};

use crate::config::{ClientConfig, EncryptionMode};
use crate::{ConnectorError, ConnectorResult};

/// What the client and server agreed on.
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub dialect: Dialect,
    pub server_guid: [u8; 16],
    pub server_capabilities: Capabilities,
    pub server_security_mode: SecurityMode,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    /// Server time at negotiation (`FILETIME`).
    pub server_system_time: u64,
    /// GSS hint of the server (usually SPNEGO `NegTokenInit2`).
    pub server_security_buffer: Vec<u8>,
    /// Encryption cipher, when the connection supports encryption.
    pub cipher: Option<Cipher>,
    pub signing_algorithm: SigningAlgorithm,
    /// Connection preauthentication integrity hash (3.1.1).
    pub preauth: PreauthHash,
    /// Signing is required by the client or the server.
    pub require_signing: bool,
    /// The client signs requests even when signing is not required ([`ClientConfig::always_sign`]).
    pub always_sign: bool,
    pub encryption: EncryptionMode,
    // What the client sent, for FSCTL_VALIDATE_NEGOTIATE_INFO.
    pub client_guid: [u8; 16],
    pub client_security_mode: SecurityMode,
    pub client_capabilities: Capabilities,
    pub offered_dialects: Vec<Dialect>,
    /// Server name, used for the SPN and tree connect paths.
    pub server_name: String,
    pub client_name: String,
    /// The compression algorithms both sides support, when compression was negotiated (3.1.1).
    pub compression: Option<CompressionContext>,
    /// [`ClientConfig::compress_data`].
    pub compress_data: bool,
    /// The server accepted the transport's security in place of SMB encryption (SMB over QUIC, [MS-SMB2]
    /// 3.2.5.2: `Connection.AcceptTransportSecurity`): sessions and shares are not encrypted.
    pub accept_transport_security: bool,
}

impl ConnectionInfo {
    /// `true` when the server supports multi-credit requests.
    pub fn supports_large_mtu(&self) -> bool {
        self.dialect != Dialect::SMB_2_0_2 && self.server_capabilities.contains(Capabilities::LARGE_MTU)
    }

    /// `true` when the server grants leases on files (SMB 2.1 and later).
    pub fn supports_leasing(&self) -> bool {
        self.dialect != Dialect::SMB_2_0_2 && self.server_capabilities.contains(Capabilities::LEASING)
    }

    /// `true` when the client must check with the server that nobody changed the negotiation, with
    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5): it offered SMB 3.x, and got less than SMB 3.1.1, which
    /// protects the negotiation itself.
    pub fn needs_validation(&self) -> bool {
        self.dialect != Dialect::SMB_3_1_1 && self.offered_dialects.iter().any(|dialect| dialect.is_smb3())
    }

    /// `true` when the server grants persistent handles on its continuously available shares (SMB 3.x).
    pub fn supports_persistent_handles(&self) -> bool {
        self.dialect.is_smb3() && self.server_capabilities.contains(Capabilities::PERSISTENT_HANDLES)
    }

    /// `true` when the server grants leases on directories (SMB 3.x).
    pub fn supports_directory_leasing(&self) -> bool {
        self.dialect.is_smb3() && self.server_capabilities.contains(Capabilities::DIRECTORY_LEASING)
    }

    /// `true` when more connections can be bound to a session (SMB 3.x multichannel).
    pub fn supports_multichannel(&self) -> bool {
        self.dialect.is_smb3() && self.server_capabilities.contains(Capabilities::MULTI_CHANNEL)
    }
}

/// Client side of the NEGOTIATE exchange.
#[derive(Debug)]
pub struct Negotiator {
    config: ClientConfig,
    server_name: String,
    request: NegotiateRequest,
    preauth: PreauthHash,
    sent: bool,
    /// SMB2_TRANSPORT_CAPABILITIES with `SMB2_ACCEPT_TRANSPORT_LEVEL_SECURITY` was offered.
    transport_security: bool,
}

impl Negotiator {
    /// `server_name` is the host name the client connects to (sent in the 3.1.1 net name context).
    /// Offers to rely on the transport's security instead of SMB encryption (SMB2_TRANSPORT_CAPABILITIES with
    /// `SMB2_ACCEPT_TRANSPORT_LEVEL_SECURITY`, [MS-SMB2] 3.2.4.2.2.2): only over QUIC, with SMB 3.1.1 offered,
    /// and not when encryption is [`EncryptionMode::Required`].
    #[must_use]
    pub fn with_transport_security(mut self) -> Self {
        if !self.sent
            && !self.transport_security
            && self.config.dialects.contains(&Dialect::SMB_3_1_1)
            && self.config.encryption != EncryptionMode::Required
        {
            self.request.contexts.push(NegotiateContext::transport_capabilities(
                NegotiateContext::ACCEPT_TRANSPORT_LEVEL_SECURITY,
            ));
            self.transport_security = true;
        }
        self
    }

    pub fn new(config: ClientConfig, server_name: &str) -> ConnectorResult<Self> {
        config.validate()?;
        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if config.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        let mut capabilities = Capabilities::empty();
        if config.dialects.iter().any(|d| *d >= Dialect::SMB_2_1) {
            capabilities |= Capabilities::LARGE_MTU | Capabilities::LEASING;
        }
        if config.encryption != EncryptionMode::Disabled && config.dialects.iter().any(|d| d.is_smb3()) {
            capabilities |= Capabilities::ENCRYPTION;
        }
        if config.dialects.iter().any(|d| d.is_smb3()) {
            capabilities |=
                Capabilities::MULTI_CHANNEL | Capabilities::DIRECTORY_LEASING | Capabilities::PERSISTENT_HANDLES;
        }

        let mut contexts = Vec::new();
        if config.dialects.contains(&Dialect::SMB_3_1_1) {
            let mut salt = vec![0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| ConnectorError::config("random generator failed"))?;
            contexts.push(NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HashAlgorithm::SHA_512],
                salt,
            });
            if config.encryption != EncryptionMode::Disabled {
                contexts.push(NegotiateContext::Encryption {
                    ciphers: config.ciphers.iter().map(|c| c.id()).collect(),
                });
            }
            contexts.push(NegotiateContext::Signing {
                algorithms: config.signing_algorithms.iter().map(|a| a.id()).collect(),
            });
            if !config.compression.is_empty() {
                contexts.push(NegotiateContext::Compression(CompressionCapabilities {
                    algorithms: config.compression.clone(),
                    chained: true,
                }));
            }
            if !server_name.is_empty() {
                contexts.push(NegotiateContext::NetName(server_name.to_owned()));
            }
        }

        let request = NegotiateRequest {
            security_mode,
            capabilities,
            client_guid: config.client_guid,
            dialects: config.dialects.clone(),
            contexts,
        };
        Ok(Self {
            config,
            server_name: server_name.to_owned(),
            request,
            preauth: PreauthHash::default(),
            sent: false,
            transport_security: false,
        })
    }

    /// The request to send, with `MessageId` 0 and no session.
    pub fn request(&self) -> &NegotiateRequest {
        &self.request
    }

    /// Records the request exactly as it was written (for the preauthentication hash).
    pub fn request_sent(&mut self, message: &[u8]) {
        self.preauth.update(message);
        self.sent = true;
    }

    /// Validates the response (`message` starts at the SMB2 header) and returns the connection parameters.
    pub fn response_received(mut self, message: &[u8]) -> ConnectorResult<ConnectionInfo> {
        if !self.sent {
            return Err(ConnectorError::InvalidState(
                "NEGOTIATE response before the request was sent",
            ));
        }
        let response = Message::decode_response(message)?;
        if response.header.command() != Some(Command::Negotiate) {
            return Err(ConnectorError::protocol("expected a NEGOTIATE response"));
        }
        let body = match response.body {
            ResponseBody::Negotiate(body) => body,
            ResponseBody::Error(_) => {
                return Err(ConnectorError::Status {
                    command: Command::Negotiate,
                    status: response.header.status,
                });
            }
            _ => return Err(ConnectorError::protocol("unexpected NEGOTIATE response body")),
        };
        let NegotiateResponse {
            security_mode,
            dialect,
            server_guid,
            capabilities,
            max_transact_size,
            max_read_size,
            max_write_size,
            system_time,
            security_buffer,
            contexts,
            ..
        } = body;

        if !self.config.dialects.contains(&dialect) {
            return Err(ConnectorError::protocol(format!(
                "server selected {dialect}, which was not offered"
            )));
        }
        tracing::debug!(%dialect, ?capabilities, ?security_mode, "negotiated");

        let mut cipher = None;
        let mut signing_id = None;
        let mut compression = None;
        let mut accept_transport_security = false;
        if dialect == Dialect::SMB_3_1_1 {
            self.preauth.update(message);
            let mut has_preauth = false;
            for context in &contexts {
                match context {
                    NegotiateContext::PreauthIntegrity { hash_algorithms, .. } => {
                        if hash_algorithms.as_slice() != [HashAlgorithm::SHA_512] {
                            return Err(ConnectorError::protocol("server selected an unknown preauth hash"));
                        }
                        has_preauth = true;
                    }
                    NegotiateContext::Encryption { ciphers } => match ciphers.as_slice() {
                        [CipherId::NONE] => {}
                        [id] => {
                            let selected = Cipher::from_id(*id)
                                .filter(|c| self.config.ciphers.contains(c))
                                .ok_or_else(|| ConnectorError::protocol("server selected a cipher not offered"))?;
                            cipher = Some(selected);
                        }
                        _ => return Err(ConnectorError::protocol("server must select exactly one cipher")),
                    },
                    NegotiateContext::Signing { algorithms } => match algorithms.as_slice() {
                        [id] => {
                            let selected = SigningAlgorithm::from_id(*id)
                                .filter(|a| self.config.signing_algorithms.contains(a))
                                .ok_or_else(|| {
                                    ConnectorError::protocol("server selected a signing algorithm not offered")
                                })?;
                            signing_id = Some(selected.id());
                        }
                        _ => return Err(ConnectorError::protocol("server must select one signing algorithm")),
                    },
                    NegotiateContext::Compression(selected) => {
                        compression = self.compression_selected(selected)?;
                    }
                    other => match other.transport_flags() {
                        Some(Ok(flags)) => {
                            accept_transport_security = self.transport_security
                                && flags & NegotiateContext::ACCEPT_TRANSPORT_LEVEL_SECURITY != 0;
                        }
                        Some(Err(())) => {
                            return Err(ConnectorError::protocol("short SMB2_TRANSPORT_CAPABILITIES context"));
                        }
                        None => {}
                    },
                }
            }
            if contexts.iter().filter(|c| c.transport_flags().is_some()).count() > 1 {
                return Err(ConnectorError::protocol(
                    "more than one SMB2_TRANSPORT_CAPABILITIES context",
                ));
            }
            if !has_preauth {
                return Err(ConnectorError::protocol("missing preauthentication integrity context"));
            }
        } else if dialect.is_smb3()
            && capabilities.contains(Capabilities::ENCRYPTION)
            && self.config.encryption != EncryptionMode::Disabled
        {
            cipher = Some(Cipher::Aes128Ccm);
        }
        if signing_id.is_none() && dialect == Dialect::SMB_3_1_1 {
            signing_id = Some(SigningAlgorithmId::AES_CMAC);
        }

        if self.config.encryption == EncryptionMode::Required && cipher.is_none() {
            return Err(ConnectorError::protocol(
                "encryption is required but the server does not support it",
            ));
        }

        Ok(ConnectionInfo {
            dialect,
            server_guid,
            server_capabilities: capabilities,
            server_security_mode: security_mode,
            max_transact_size,
            max_read_size,
            max_write_size,
            server_system_time: system_time,
            server_security_buffer: security_buffer,
            cipher,
            signing_algorithm: SigningAlgorithm::for_dialect(dialect, signing_id),
            preauth: self.preauth,
            require_signing: self.config.require_signing || security_mode.contains(SecurityMode::SIGNING_REQUIRED),
            always_sign: self.config.always_sign,
            encryption: self.config.encryption,
            client_guid: self.request.client_guid,
            client_security_mode: self.request.security_mode,
            client_capabilities: self.request.capabilities,
            offered_dialects: self.request.dialects,
            server_name: self.server_name,
            client_name: self.config.client_name,
            compression,
            compress_data: self.config.compress_data,
            accept_transport_security,
        })
    }

    /// Checks the server's SMB2_COMPRESSION_CAPABILITIES ([MS-SMB2] 3.2.5.2).
    fn compression_selected(&self, selected: &CompressionCapabilities) -> ConnectorResult<Option<CompressionContext>> {
        if self.config.compression.is_empty() {
            return Err(ConnectorError::protocol(
                "server selected compression, which was not offered",
            ));
        }
        let algorithms = &selected.algorithms;
        if algorithms.is_empty() {
            return Err(ConnectorError::protocol("server selected no compression algorithm"));
        }
        if algorithms.as_slice() == [CompressionAlgorithm::NONE] {
            return Ok(None);
        }
        for (i, algorithm) in algorithms.iter().enumerate() {
            if !self.config.compression.contains(algorithm) {
                return Err(ConnectorError::protocol(format!(
                    "server selected compression algorithm {}, which was not offered",
                    algorithm.0
                )));
            }
            if algorithms[..i].contains(algorithm) {
                return Err(ConnectorError::protocol(
                    "server selected a compression algorithm twice",
                ));
            }
        }
        tracing::debug!(?algorithms, chained = selected.chained, "compression negotiated");
        Ok(Some(CompressionContext {
            algorithms: algorithms.clone(),
            chained: selected.chained,
        }))
    }
}
