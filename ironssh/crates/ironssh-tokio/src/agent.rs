//! A client of an SSH agent ([draft-ietf-sshm-ssh-agent]): lists the keys it holds and has it sign
//! `publickey` requests, so that private keys never enter the process.
//!
//! [draft-ietf-sshm-ssh-agent]: https://datatracker.ietf.org/doc/draft-ietf-sshm-ssh-agent/

use ironssh_pdu::{ReadCursor, WriteBuf};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{TokioError, TokioResult};

pub(crate) const SSH_AGENT_FAILURE: u8 = 5;
pub(crate) const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub(crate) const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub(crate) const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub(crate) const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub(crate) const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub(crate) const SSH_AGENT_RSA_SHA2_512: u32 = 4;

/// The largest agent message accepted: a list of many keys fits easily.
pub(crate) const MAX_MESSAGE_LEN: usize = 256 * 1024;

/// The named pipe of the Windows OpenSSH agent service.
#[cfg(windows)]
pub const WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

trait AgentStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AgentStream for S {}

/// A key the agent holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    /// The public key (or OpenSSH certificate) blob.
    pub public_key: Vec<u8>,
    pub comment: String,
}

/// A connection to an SSH agent.
pub struct Agent {
    stream: Box<dyn AgentStream>,
    /// A request was given up or failed before its answer was read: the next one would get that answer.
    is_broken: bool,
}

impl core::fmt::Debug for Agent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Agent").finish_non_exhaustive()
    }
}

impl Agent {
    /// An agent reached over `stream`.
    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            stream: Box::new(stream),
            is_broken: false,
        }
    }

    /// The agent of `SSH_AUTH_SOCK`, or on Windows, when it is unset, the OpenSSH agent service's pipe.
    pub async fn connect_default() -> TokioResult<Self> {
        match std::env::var("SSH_AUTH_SOCK") {
            Ok(path) if !path.is_empty() => Self::connect(&path).await,
            _ => {
                #[cfg(windows)]
                {
                    Self::connect(WINDOWS_AGENT_PIPE).await
                }
                #[cfg(not(windows))]
                {
                    Err(agent_error("SSH_AUTH_SOCK is not set"))
                }
            }
        }
    }

    /// The agent listening on `path`: a Unix socket, or on Windows a named pipe (`\\.\pipe\...`).
    pub async fn connect(path: &str) -> TokioResult<Self> {
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;

            const ERROR_PIPE_BUSY: i32 = 231;
            let mut attempts = 0;
            loop {
                match ClientOptions::new().open(path) {
                    Ok(pipe) => return Ok(Self::new(pipe)),
                    // Every instance is in use: another client is connecting; try again shortly.
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                        attempts += 1;
                        tokio::time::sleep(core::time::Duration::from_millis(50)).await;
                    }
                    Err(e) => return Err(agent_error(format!("{path}: {e}"))),
                }
            }
        }
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .map_err(|e| agent_error(format!("{path}: {e}")))?;
            Ok(Self::new(stream))
        }
        #[cfg(not(any(windows, unix)))]
        {
            Err(agent_error(format!("{path}: no agent transport on this platform")))
        }
    }

    /// PuTTY's agent, Pageant, or one that takes its place: by the named pipe that it has since PuTTY 0.75, or by its window.
    #[cfg(windows)]
    #[expect(clippy::unused_async, reason = "it needs the runtime")]
    pub async fn connect_pageant() -> TokioResult<Self> {
        match crate::pageant::connect().map_err(|e| agent_error(e.to_string()))? {
            crate::pageant::PageantStream::Pipe(pipe) => Ok(Self::new(pipe)),
            crate::pageant::PageantStream::Window(stream) => Ok(Self::new(stream)),
        }
    }

    /// Keys that sign in this process, such as [`Pkcs11Keys`](crate::Pkcs11Keys). Needs the runtime of Tokio.
    pub fn from_signer(signer: impl crate::Signer) -> Self {
        let (stream, other) = tokio::io::duplex(64 * 1024);
        tokio::spawn(crate::signer::serve(other, std::sync::Arc::new(signer)));
        Self::new(stream)
    }

    /// The connection itself, for relaying a forwarded agent channel.
    pub(crate) fn into_stream(self) -> impl AsyncRead + AsyncWrite + Send + Unpin {
        self.stream
    }

    /// The keys the agent holds.
    pub async fn identities(&mut self) -> TokioResult<Vec<AgentIdentity>> {
        let reply = self.request(&[SSH_AGENTC_REQUEST_IDENTITIES]).await?;
        let mut src = ReadCursor::new(&reply);
        expect_type(&mut src, SSH_AGENT_IDENTITIES_ANSWER, "the key list")?;
        let count = src.read_u32().map_err(decode_error)?;
        let mut identities = Vec::new();
        for _ in 0..count {
            let public_key = src.read_string().map_err(decode_error)?.to_vec();
            let comment = String::from_utf8_lossy(src.read_string().map_err(decode_error)?).into_owned();
            identities.push(AgentIdentity { public_key, comment });
        }
        Ok(identities)
    }

    /// Has the agent sign `data` with the key of `public_key`, using `algorithm` (`ssh-ed25519`,
    /// `rsa-sha2-256`, ...). Returns the signature blob (`string algorithm, string signature`).
    pub async fn sign(&mut self, public_key: &[u8], data: &[u8], algorithm: &str) -> TokioResult<Vec<u8>> {
        let flags = match algorithm {
            "rsa-sha2-256" => SSH_AGENT_RSA_SHA2_256,
            "rsa-sha2-512" => SSH_AGENT_RSA_SHA2_512,
            _ => 0,
        };
        let mut request = WriteBuf::new();
        request.write_u8(SSH_AGENTC_SIGN_REQUEST);
        request.write_string(public_key).map_err(encode_error)?;
        request.write_string(data).map_err(encode_error)?;
        request.write_u32(flags);
        let reply = self.request(request.as_slice()).await?;
        let mut src = ReadCursor::new(&reply);
        expect_type(&mut src, SSH_AGENT_SIGN_RESPONSE, "the signature")?;
        let signature = src.read_string().map_err(decode_error)?.to_vec();
        // An agent that ignores the RSA flags signs with SHA-1 `ssh-rsa`, which the server would refuse.
        let signed_with = ReadCursor::new(&signature).read_utf8().map_err(decode_error)?;
        if signed_with != algorithm {
            return Err(agent_error(format!("signed with `{signed_with}`, not `{algorithm}`")));
        }
        Ok(signature)
    }

    /// Sends one message and reads the answer (type byte and contents).
    async fn request(&mut self, message: &[u8]) -> TokioResult<Vec<u8>> {
        let len = u32::try_from(message.len()).map_err(|_| agent_error("request too large"))?;
        let mut framed = Vec::with_capacity(message.len() + 4);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(message);
        if core::mem::replace(&mut self.is_broken, true) {
            return Err(agent_error("an earlier request was given up, or failed"));
        }
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len).await?;
        let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
        if len == 0 || len > MAX_MESSAGE_LEN {
            return Err(agent_error(format!("answer of {len} bytes")));
        }
        let mut reply = vec![0u8; len];
        self.stream.read_exact(&mut reply).await?;
        self.is_broken = false;
        Ok(reply)
    }
}

fn expect_type(src: &mut ReadCursor<'_>, expected: u8, what: &str) -> TokioResult<()> {
    match src.read_u8().map_err(decode_error)? {
        t if t == expected => Ok(()),
        SSH_AGENT_FAILURE => Err(agent_error(format!("the agent refused to give {what}"))),
        other => Err(agent_error(format!("unexpected answer type {other} for {what}"))),
    }
}

fn agent_error(reason: impl Into<String>) -> TokioError {
    TokioError::Agent { reason: reason.into() }
}

fn decode_error(e: impl core::fmt::Display) -> TokioError {
    agent_error(format!("malformed answer: {e}"))
}

fn encode_error(e: impl core::fmt::Display) -> TokioError {
    agent_error(format!("request: {e}"))
}
