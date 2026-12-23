//! Negotiation, sessions and tree connects.

use std::sync::Arc;

use ironsmb_connector::codec::SessionCrypto;
use ironsmb_connector::{
    AsyncNetworkClient, ClientConfig, ConnectionInfo, Credentials, KdcClient, Negotiator, SessionInfo, SessionSetup,
    SessionStep,
};
use ironsmb_pdu::fscc::fsctl;
use ironsmb_pdu::{
    Command, Dialect, FileId, HeaderFlags, IoctlFlags, IoctlRequest, NtStatus, RequestBody, ResponseBody, ShareFlags,
    ShareType, TreeConnectRequest, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
};

use crate::connection::{Connection, Request, Response};
use crate::tree::Tree;
use crate::{Error, Result};

/// Largest read or write this client issues in one request.
const MAX_IO_SIZE: u32 = 1024 * 1024;
/// Largest read or write without multi-credit requests.
const SMALL_MTU: u32 = 65536;

/// Limits derived from the negotiation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
    pub(crate) max_transact: u32,
}

/// An SMB connection to a server, after NEGOTIATE.
#[derive(Debug, Clone)]
pub struct Client {
    connection: Connection,
    info: Arc<ConnectionInfo>,
    limits: Limits,
}

impl Client {
    /// Negotiates on `connection`, whose driver must be running.
    pub async fn negotiate(connection: Connection, server_name: &str, config: ClientConfig) -> Result<Self> {
        let mut negotiator = Negotiator::new(config, server_name)?;
        let body = RequestBody::Negotiate(negotiator.request().clone());
        let mut sent_bytes = Vec::new();
        let response = connection
            .send_inspect(Request::new(&body), |bytes| sent_bytes = bytes.to_vec())
            .await?;
        negotiator.request_sent(&sent_bytes);
        let info = negotiator.response_received(&response.raw)?;

        let large_mtu = info.supports_large_mtu();
        connection.set_large_mtu(large_mtu);
        connection.set_compression(info.compression.clone());
        let cap = if large_mtu { MAX_IO_SIZE } else { SMALL_MTU };
        let limits = Limits {
            max_read: info.max_read_size.clamp(1, cap),
            max_write: info.max_write_size.clamp(1, cap),
            max_transact: info.max_transact_size.clamp(1, cap),
        };
        Ok(Self {
            connection,
            info: Arc::new(info),
            limits,
        })
    }

    /// What was negotiated.
    pub fn connection_info(&self) -> &ConnectionInfo {
        &self.info
    }

    pub fn dialect(&self) -> Dialect {
        self.info.dialect
    }

    /// The connection, to close it.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The limits the server announced, lowered to what the credits it grants can pay for.
    pub(crate) fn limits(&self) -> Limits {
        let affordable = self.connection.affordable();
        Limits {
            max_read: self.limits.max_read.min(affordable),
            max_write: self.limits.max_write.min(affordable),
            max_transact: self.limits.max_transact.min(affordable),
        }
    }

    /// Sends an ECHO request.
    pub async fn echo(&self) -> Result<()> {
        self.connection
            .send(Request::new(&RequestBody::Echo))
            .await?
            .check(Command::Echo)?;
        Ok(())
    }

    /// Authenticates a new session. Kerberos reaches the KDC (or a KDC proxy) through `network`, without
    /// blocking; NTLM needs none ([`NoNetwork`](ironsmb_connector::NoNetwork)). The system security library
    /// (Windows SSPI) is used synchronously and may block, also with NTLM: call this on a thread that may wait then.
    pub async fn authenticate(&self, credentials: &Credentials, network: &dyn AsyncNetworkClient) -> Result<Session> {
        let setup = SessionSetup::new(&self.info, credentials, Arc::new(KdcClient))?;
        let info = match self.run_session_setup(setup, None, false, network).await? {
            SessionStep::Established(info) => info,
            _ => return Err(Error::protocol("SESSION_SETUP ended without a session")),
        };
        let crypto = Arc::new(SessionCrypto::from_session(&info));
        self.connection.register_session(info.session_id, Arc::clone(&crypto));
        Ok(Session {
            client: self.clone(),
            crypto,
            info: Arc::new(info),
        })
    }

    /// Runs a SESSION_SETUP exchange to its end. For a reauthentication, `crypto` signs or encrypts the requests.
    async fn run_session_setup(
        &self,
        mut setup: SessionSetup,
        crypto: Option<&SessionCrypto>,
        encrypt: bool,
        network: &dyn AsyncNetworkClient,
    ) -> Result<SessionStep> {
        let mut request = setup.start_async(network).await?;
        loop {
            let body = RequestBody::SessionSetup(request);
            let mut sent_bytes = Vec::new();
            let response = self
                .connection
                .send_inspect(
                    Request {
                        session_id: setup.session_id(),
                        encrypt,
                        crypto,
                        ..Request::new(&body)
                    },
                    |bytes| sent_bytes = bytes.to_vec(),
                )
                .await?;
            setup.request_sent(&sent_bytes);
            match setup.response_received_async(&response.raw, network).await? {
                SessionStep::Send(next) => request = next,
                done => return Ok(done),
            }
        }
    }
}

/// An authenticated session.
#[derive(Debug, Clone)]
pub struct Session {
    client: Client,
    crypto: Arc<SessionCrypto>,
    info: Arc<SessionInfo>,
}

impl Session {
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    pub fn session_id(&self) -> u64 {
        self.info.session_id
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// `true` when every message of the session is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.info.encrypt_data
    }

    /// The session's application key, for protocols layered on SMB (DCE/RPC over named pipes).
    pub fn application_key(&self) -> Option<&[u8]> {
        self.info.keys.as_ref().map(|k| k.application_key.as_slice())
    }

    /// Reauthenticates the session ([MS-SMB2] 3.2.4.2.3.1), with the same user's credentials. This client does
    /// not do it on its own: a request failing with `STATUS_NETWORK_SESSION_EXPIRED` returns the error, and
    /// can be sent again after this.
    pub async fn reauthenticate(&self, credentials: &Credentials, network: &dyn AsyncNetworkClient) -> Result<()> {
        let setup = SessionSetup::reauthenticate(
            &self.client.info,
            credentials,
            Arc::new(KdcClient),
            self.info.session_id,
        )?;
        let result = self
            .client
            .run_session_setup(setup, Some(&self.crypto), self.info.encrypt_data, network)
            .await;
        match result {
            Ok(SessionStep::Reauthenticated) => Ok(()),
            Ok(_) => Err(Error::protocol("unexpected end of the reauthentication")),
            Err(error) => {
                self.client.connection.unregister_session(self.info.session_id);
                Err(error)
            }
        }
    }

    pub(crate) fn request<'a>(
        &self,
        body: &'a RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload: usize,
    ) -> Request<'a> {
        Request {
            session_id: self.info.session_id,
            tree_id,
            encrypt: encrypt || self.info.encrypt_data,
            payload_size: payload,
            ..Request::new(body)
        }
    }

    pub(crate) async fn send(
        &self,
        body: &RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        flags: HeaderFlags,
    ) -> Result<Response> {
        self.send_compressed(body, tree_id, encrypt, payload_size, flags, false)
            .await
    }

    /// [`Session::send`], compressing the request when `compress` is set and the connection negotiated
    /// compression.
    pub(crate) async fn send_compressed(
        &self,
        body: &RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        flags: HeaderFlags,
        compress: bool,
    ) -> Result<Response> {
        let mut request = self.request(body, tree_id, encrypt, payload_size);
        request.flags = flags;
        request.compress = compress;
        self.client.connection.send(request).await
    }

    pub(crate) fn send_detached(&self, body: &RequestBody, tree_id: u32, encrypt: bool) {
        self.client
            .connection
            .send_detached(self.request(body, tree_id, encrypt, 0));
    }

    /// Connects to a share by name (`data`, `IPC$`) or path (`\\server\data`).
    pub async fn tree_connect(&self, share: &str) -> Result<Tree> {
        let path = if share.starts_with("\\\\") {
            share.to_owned()
        } else {
            format!(
                "\\\\{}\\{}",
                self.client.info.server_name,
                share.trim_start_matches(['\\', '/'])
            )
        };
        let body = RequestBody::TreeConnect(TreeConnectRequest {
            flags: 0,
            path: path.clone(),
        });
        let response = self
            .send(&body, 0, false, 0, HeaderFlags::empty())
            .await?
            .check(Command::TreeConnect)?;
        let ResponseBody::TreeConnect(body) = response.body else {
            return Err(Error::protocol("unexpected TREE_CONNECT response"));
        };
        let tree_id = response.header.tree_id;
        let encrypt = body.share_flags.contains(ShareFlags::ENCRYPT_DATA) && self.client.info.dialect.is_smb3();
        if encrypt && self.crypto.encryption.is_none() {
            return Err(Error::protocol("the share requires encryption, which is not available"));
        }
        let tree = Tree::new(self.clone(), tree_id, encrypt, body, path);
        if self.client.info.needs_validation()
            && self.info.keys.is_some()
            && tree.share_type() != ShareType::PRINT
            && let Err(error) = self.validate_negotiate(&tree).await
        {
            // [MS-SMB2] 3.2.5.14.12: neither its sessions nor the connection are to be trusted.
            self.client
                .connection
                .end(format!("the negotiation could not be validated: {error}"));
            return Err(error);
        }
        Ok(tree)
    }

    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5): checks that nobody tampered with the negotiation.
    async fn validate_negotiate(&self, tree: &Tree) -> Result<()> {
        let info = &self.client.info;
        let input = ValidateNegotiateInfoRequest {
            capabilities: info.client_capabilities,
            guid: info.client_guid,
            security_mode: info.client_security_mode,
            dialects: info.offered_dialects.clone(),
        }
        .encode()?;
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::RELATED,
            input,
            max_input_response: 0,
            max_output_response: 24,
            flags: IoctlFlags::IS_FSCTL,
        });
        let response = self
            .send(&body, tree.tree_id(), tree.is_encrypted(), 0, HeaderFlags::empty())
            .await?;
        let signed_or_encrypted = response.encrypted || response.header.flags.contains(HeaderFlags::SIGNED);
        match response.body {
            ResponseBody::Ioctl(body) => {
                if !signed_or_encrypted {
                    return Err(Error::protocol("unsigned VALIDATE_NEGOTIATE_INFO response"));
                }
                let output = ValidateNegotiateInfoResponse::decode(&body.output)?;
                if output.dialect != info.dialect
                    || output.guid != info.server_guid
                    || output.security_mode != info.server_security_mode
                    || output.capabilities != info.server_capabilities
                {
                    return Err(Error::protocol(
                        "VALIDATE_NEGOTIATE_INFO mismatch: the negotiation may have been tampered with",
                    ));
                }
                Ok(())
            }
            _ if signed_or_encrypted
                && matches!(
                    response.header.status,
                    NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::FILE_CLOSED
                ) =>
            {
                Ok(())
            }
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Logs the session off.
    pub async fn logoff(self) -> Result<()> {
        self.client.connection.begin_logoff(self.info.session_id);
        let result = self.send(&RequestBody::Logoff, 0, false, 0, HeaderFlags::empty()).await;
        self.client.connection.unregister_session(self.info.session_id);
        result?.check(Command::Logoff)?;
        Ok(())
    }
}
