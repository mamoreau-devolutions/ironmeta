//! A duplex session over a protected stream, without I/O: the opening, then messages both ways.

use core::fmt;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use ironldap_connector::acceptor::{Acceptor, AuthPackage, AuthStep};
use ironldap_connector::{AsyncNetworkClient, ConnectorResult, Negotiation, ReceiveBuffer};

use crate::binary::{Limits, ReceivedStrings, SentStrings, decode_message, encode_message};
use crate::framing::{ENCODING_BINARY_SESSION, MODE_DUPLEX, Record, UPGRADE_NEGOTIATE, preamble};
use crate::negotiate::{Handshake, read_data, write_data};
use crate::xml::Element;
use crate::{AdwsError, AdwsResult};

/// The data that one frame protects. With what the protection adds, it stays under [`crate::negotiate::MAX_DATA`].
const CHUNK: usize = 0xF000;

/// Signs and encrypts the data of a session, once the two sides are authenticated.
pub trait Protection {
    fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>>;
    fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>>;
}

impl Protection for Negotiation {
    fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        self.seal(plaintext)
    }

    fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        self.unseal(token)
    }
}

impl Protection for Acceptor {
    fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        Ok(self.seal(plaintext)?)
    }

    fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        Ok(self.unseal(token)?)
    }
}

/// What the other side may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimits {
    /// The bytes of a message.
    pub message: usize,
    pub document: Limits,
}

impl Default for SessionLimits {
    /// Messages of 64 MiB, and the default [`Limits`].
    fn default() -> Self {
        Self {
            message: 64 << 20,
            document: Limits::default(),
        }
    }
}

/// What a [`Channel`] receives.
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum Incoming {
    Message(Element),
    /// The client has sent its preamble.
    PreambleEnd,
    /// The server is ready for messages.
    PreambleAck,
    /// The other side sends no more messages.
    End,
    /// The other side ends the session with this error.
    Fault(String),
}

/// The protected stream of an authenticated session, on either side. It keeps the strings that the messages share: they
/// must be sent in the order they are made.
pub struct Channel<P> {
    protection: P,
    limits: SessionLimits,
    /// What came from the network.
    raw: ReceiveBuffer,
    /// The records that it held.
    plain: ReceiveBuffer,
    received: ReceivedStrings,
    sent: SentStrings,
}

impl<P> fmt::Debug for Channel<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<P: Protection> Channel<P> {
    pub fn new(protection: P, limits: SessionLimits) -> Self {
        Self {
            protection,
            limits,
            raw: ReceiveBuffer::default(),
            plain: ReceiveBuffer::default(),
            received: ReceivedStrings::default(),
            sent: SentStrings::default(),
        }
    }

    /// The bytes of a message to send.
    pub fn message(&mut self, message: &Element) -> AdwsResult<Vec<u8>> {
        let payload = encode_message(message, &mut self.sent)?;
        self.record(&Record::SizedEnvelope(&payload))
    }

    /// The bytes of a record to send.
    pub fn record(&mut self, record: &Record<'_>) -> AdwsResult<Vec<u8>> {
        let mut plain = Vec::new();
        record.write(&mut plain)?;
        let mut bytes = Vec::with_capacity(plain.len() + plain.len() / CHUNK * 100 + 100);
        for chunk in plain.chunks(CHUNK) {
            write_data(&mut bytes, &self.protection.seal(chunk)?)?;
        }
        Ok(bytes)
    }

    /// Adds bytes that came from the network.
    pub fn receive(&mut self, bytes: &[u8]) {
        self.raw.tail().extend_from_slice(bytes);
    }

    /// The next thing that the other side sent; `None` when more bytes are needed. After an error, the session is over.
    pub fn read(&mut self) -> AdwsResult<Option<Incoming>> {
        loop {
            if let Some((record, len)) = Record::read(&self.plain, self.limits.message)? {
                let incoming = match record {
                    Record::SizedEnvelope(payload) => {
                        Incoming::Message(decode_message(payload, &mut self.received, &self.limits.document)?)
                    }
                    Record::PreambleEnd => Incoming::PreambleEnd,
                    Record::PreambleAck => Incoming::PreambleAck,
                    Record::End => Incoming::End,
                    Record::Fault(uri) => Incoming::Fault(uri.to_owned()),
                    other => return Err(AdwsError::protocol(format!("unexpected record: {other:?}"))),
                };
                self.plain.consume(len);
                return Ok(Some(incoming));
            }
            let Some((data, len)) = read_data(&self.raw)? else {
                return Ok(None);
            };
            let data = self.protection.unseal(data)?;
            self.raw.consume(len);
            self.plain.tail().extend_from_slice(&data);
        }
    }
}

/// What to do next to open a session.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// Send these bytes, then go on.
    Send(Vec<u8>),
    /// Receive more bytes, then go on.
    Receive,
    /// The session is open: see [`ClientSession::into_channel`].
    Open,
}

/// The opening of a session by the client.
///
/// Send the bytes of [`ClientSession::new`], then call [`ClientSession::advance`] and do what it says until the session
/// is open.
#[derive(Debug)]
pub struct ClientSession {
    state: State,
    limits: SessionLimits,
    buffer: Vec<u8>,
}

#[derive(Debug)]
enum State {
    /// Waits for the answer to the preamble.
    Upgrade(Negotiation),
    Handshake(Negotiation),
    /// Waits until the server accepts the end of the preamble.
    Preamble(Channel<Negotiation>),
    Open(Channel<Negotiation>),
    Failed,
}

impl ClientSession {
    /// Starts a session with the service at `via`, a `net.tcp://` URI, and gives the first bytes to send.
    pub fn new(via: &str, negotiation: Negotiation, limits: SessionLimits) -> AdwsResult<(Self, Vec<u8>)> {
        let session = Self {
            state: State::Upgrade(negotiation),
            limits,
            buffer: Vec::new(),
        };
        Ok((session, preamble(via)?))
    }

    /// Adds bytes that came from the network.
    pub fn receive(&mut self, bytes: &[u8]) {
        match &mut self.state {
            State::Preamble(channel) | State::Open(channel) => channel.receive(bytes),
            _ => self.buffer.extend_from_slice(bytes),
        }
    }

    /// `true` when [`ClientSession::advance`] may block, for Kerberos and the system library.
    pub fn may_block(&self) -> bool {
        match &self.state {
            State::Upgrade(negotiation) | State::Handshake(negotiation) => negotiation.may_block(),
            _ => false,
        }
    }

    /// Whether the server has the client's token and did not answer it yet. A connection that ends here was most likely
    /// refused: see [`AdwsError::Refused`].
    pub fn is_authenticating(&self) -> bool {
        matches!(self.state, State::Handshake(_))
    }

    /// Goes on with what was received. This may block ([`ClientSession::may_block`]).
    pub fn advance(&mut self) -> AdwsResult<Progress> {
        match pin!(self.advance_with(None)).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(AdwsError::protocol("the network client is not blocking")),
        }
    }

    /// [`ClientSession::advance`], with the requests of sspi-rs to the KDC sent through `network`, asynchronously.
    pub async fn advance_async(&mut self, network: &dyn AsyncNetworkClient) -> AdwsResult<Progress> {
        self.advance_with(Some(network)).await
    }

    async fn advance_with(&mut self, network: Option<&dyn AsyncNetworkClient>) -> AdwsResult<Progress> {
        // An error leaves the state as failed.
        match core::mem::replace(&mut self.state, State::Failed) {
            State::Upgrade(mut negotiation) => {
                let Some((record, len)) = Record::read(&self.buffer, 0)? else {
                    self.state = State::Upgrade(negotiation);
                    return Ok(Progress::Receive);
                };
                match record {
                    Record::UpgradeResponse => {}
                    Record::Fault(uri) => return Err(AdwsError::Framing(uri.to_owned())),
                    other => return Err(AdwsError::protocol(format!("unexpected record: {other:?}"))),
                }
                self.buffer.drain(..len);
                let token = step(&mut negotiation, None, network).await?;
                self.state = State::Handshake(negotiation);
                Self::token(&token, false)
            }
            State::Handshake(mut negotiation) => {
                let Some((frame, len)) = Handshake::read(&self.buffer)? else {
                    self.state = State::Handshake(negotiation);
                    return Ok(Progress::Receive);
                };
                let mut bytes = Vec::new();
                match frame {
                    Handshake::Error(code) => return Err(AdwsError::Refused(code)),
                    Handshake::InProgress(token) => {
                        let token = step(&mut negotiation, Some(token), network).await?;
                        self.buffer.drain(..len);
                        let complete = negotiation.is_complete();
                        self.state = State::Handshake(negotiation);
                        return Self::token(&token, complete);
                    }
                    Handshake::Done(token) => {
                        if !token.is_empty() {
                            let answer = step(&mut negotiation, Some(token), network).await?;
                            if !answer.is_empty() {
                                Handshake::Done(&answer).write(&mut bytes)?;
                            }
                        }
                        if !negotiation.is_complete() {
                            return Err(AdwsError::protocol("the server ended the authentication too early"));
                        }
                    }
                }
                self.buffer.drain(..len);
                let mut channel = Channel::new(negotiation, self.limits);
                channel.receive(&core::mem::take(&mut self.buffer));
                bytes.extend(channel.record(&Record::PreambleEnd)?);
                self.state = State::Preamble(channel);
                Ok(Progress::Send(bytes))
            }
            State::Preamble(mut channel) => match channel.read()? {
                None => {
                    self.state = State::Preamble(channel);
                    Ok(Progress::Receive)
                }
                Some(Incoming::PreambleAck) => {
                    self.state = State::Open(channel);
                    Ok(Progress::Open)
                }
                Some(Incoming::Fault(uri)) => Err(AdwsError::Framing(uri)),
                Some(_) => Err(AdwsError::protocol("the server did not acknowledge the preamble")),
            },
            State::Open(channel) => {
                self.state = State::Open(channel);
                Ok(Progress::Open)
            }
            State::Failed => Err(AdwsError::protocol("the session has failed")),
        }
    }

    fn token(token: &[u8], complete: bool) -> AdwsResult<Progress> {
        let mut bytes = Vec::new();
        if complete {
            Handshake::Done(token).write(&mut bytes)?;
        } else {
            Handshake::InProgress(token).write(&mut bytes)?;
        }
        Ok(Progress::Send(bytes))
    }

    /// The channel of the open session.
    pub fn into_channel(self) -> AdwsResult<Channel<Negotiation>> {
        match self.state {
            State::Open(channel) => Ok(channel),
            _ => Err(AdwsError::protocol("the session is not open")),
        }
    }
}

async fn step(
    negotiation: &mut Negotiation,
    token: Option<&[u8]>,
    network: Option<&dyn AsyncNetworkClient>,
) -> ConnectorResult<Vec<u8>> {
    match network {
        Some(network) => negotiation.step_async(token, network).await,
        None => negotiation.step(token),
    }
}

/// Who a [`ServerSession`] authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub account: String,
    pub domain: String,
    pub package: AuthPackage,
}

/// The opening of a session by the server: call [`ServerSession::advance`] and do what it says until the session is open.
#[derive(Debug)]
pub struct ServerSession {
    state: ServerState,
    limits: SessionLimits,
    buffer: Vec<u8>,
    via: String,
    client: Option<Client>,
}

#[derive(Debug)]
enum ServerState {
    Preamble(Box<Acceptor>),
    Handshake(Box<Acceptor>),
    Channel(Channel<Acceptor>),
    Open(Channel<Acceptor>),
    Failed,
}

impl ServerSession {
    pub fn new(acceptor: Acceptor, limits: SessionLimits) -> Self {
        Self {
            state: ServerState::Preamble(Box::new(acceptor)),
            limits,
            buffer: Vec::new(),
            via: String::new(),
            client: None,
        }
    }

    /// The URI of the service that the client asked for: check it, as the session does not.
    pub fn via(&self) -> &str {
        &self.via
    }

    /// The client, once it is authenticated.
    pub fn client(&self) -> Option<&Client> {
        self.client.as_ref()
    }

    /// Adds bytes that came from the network.
    pub fn receive(&mut self, bytes: &[u8]) {
        match &mut self.state {
            ServerState::Channel(channel) | ServerState::Open(channel) => channel.receive(bytes),
            _ => self.buffer.extend_from_slice(bytes),
        }
    }

    /// Goes on with what was received. After an error, send [`ServerSession::refusal`] and close the connection.
    pub fn advance(&mut self) -> AdwsResult<Progress> {
        match core::mem::replace(&mut self.state, ServerState::Failed) {
            ServerState::Preamble(acceptor) => {
                let Some((record, len)) = Record::read(&self.buffer, 0)? else {
                    self.state = ServerState::Preamble(acceptor);
                    return Ok(Progress::Receive);
                };
                let mut upgrade = false;
                match record {
                    Record::Version { major: 1, .. }
                    | Record::Mode(MODE_DUPLEX)
                    | Record::KnownEncoding(ENCODING_BINARY_SESSION) => {}
                    Record::Via(via) => self.via = via.to_owned(),
                    Record::UpgradeRequest(UPGRADE_NEGOTIATE) if !self.via.is_empty() => upgrade = true,
                    other => return Err(AdwsError::protocol(format!("unexpected record: {other:?}"))),
                }
                self.buffer.drain(..len);
                if !upgrade {
                    self.state = ServerState::Preamble(acceptor);
                    return self.advance();
                }
                self.state = ServerState::Handshake(acceptor);
                let mut bytes = Vec::new();
                Record::UpgradeResponse.write(&mut bytes)?;
                Ok(Progress::Send(bytes))
            }
            ServerState::Handshake(mut acceptor) => {
                let Some((frame, len)) = Handshake::read(&self.buffer)? else {
                    self.state = ServerState::Handshake(acceptor);
                    return Ok(Progress::Receive);
                };
                let step = match frame {
                    Handshake::InProgress(token) | Handshake::Done(token) => acceptor.step(token),
                    Handshake::Error(code) => return Err(AdwsError::Refused(code)),
                };
                self.buffer.drain(..len);
                let mut bytes = Vec::new();
                match step.map_err(ironldap_connector::ConnectorError::from)? {
                    AuthStep::Continue(token) => {
                        Handshake::InProgress(&token).write(&mut bytes)?;
                        self.state = ServerState::Handshake(acceptor);
                    }
                    AuthStep::Done {
                        token,
                        account,
                        domain,
                        package,
                    } => {
                        Handshake::Done(&token).write(&mut bytes)?;
                        self.client = Some(Client {
                            account,
                            domain,
                            package,
                        });
                        let mut channel = Channel::new(*acceptor, self.limits);
                        channel.receive(&core::mem::take(&mut self.buffer));
                        self.state = ServerState::Channel(channel);
                    }
                }
                Ok(Progress::Send(bytes))
            }
            ServerState::Channel(mut channel) => match channel.read()? {
                None => {
                    self.state = ServerState::Channel(channel);
                    Ok(Progress::Receive)
                }
                Some(Incoming::PreambleEnd) => {
                    let bytes = channel.record(&Record::PreambleAck)?;
                    self.state = ServerState::Open(channel);
                    Ok(Progress::Send(bytes))
                }
                Some(_) => Err(AdwsError::protocol("the client did not end the preamble")),
            },
            ServerState::Open(channel) => {
                self.state = ServerState::Open(channel);
                Ok(Progress::Open)
            }
            ServerState::Failed => Err(AdwsError::protocol("the session has failed")),
        }
    }

    /// What tells a client that its authentication failed with `error`; empty for another error.
    pub fn refusal(error: &AdwsError) -> AdwsResult<Vec<u8>> {
        /// `SEC_E_LOGON_DENIED`.
        const LOGON_DENIED: u32 = 0x8009_030C;
        let mut bytes = Vec::new();
        if matches!(error, AdwsError::Connector(_)) {
            Handshake::Error(LOGON_DENIED).write(&mut bytes)?;
        }
        Ok(bytes)
    }

    /// The channel of the open session.
    pub fn into_channel(self) -> AdwsResult<Channel<Acceptor>> {
        match self.state {
            ServerState::Open(channel) => Ok(channel),
            _ => Err(AdwsError::protocol("the session is not open")),
        }
    }
}
