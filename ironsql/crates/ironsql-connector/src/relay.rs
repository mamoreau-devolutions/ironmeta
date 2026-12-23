//! A sans-I/O TDS relay: the core of a proxy between a client and SQL Server that lets a filter see, allow, deny
//! or rewrite each message.
//!
//! [`Relay`] takes the bytes read from either side ([`Relay::from_client`], [`Relay::from_server`]), frames them
//! into TDS messages (packets up to the one marked end of message), hands each one to a [`MessageFilter`] with its
//! decoded [`Content`], and returns what to write where ([`Output`]). A message the filter forwards goes out as the
//! very packets that came in; a rewritten one is split into packets of the negotiated size.
//!
//! # What the relay sees
//!
//! The relay is a byte pipe that understands TDS: it terminates nothing. What it can see depends on the
//! encryption the client and the server negotiate in PRELOGIN ([MS-TDS] 2.2.6.5), which the relay follows:
//!
//! | Encryption | Visible to the filter |
//! |---|---|
//! | none (`Encrypt=NotSupported` or a server without TLS) | everything, LOGIN7 included (its password is only obfuscated) |
//! | login only (`Encrypt=False`, server `ENCRYPT_OFF`) | PRELOGIN, then every message after LOGIN7: requests, responses, SSPI exchanges. LOGIN7 itself travels in TLS records the relay passes through unseen |
//! | full (`Encrypt=True`, or a server that requires it) | PRELOGIN only: after the TLS handshake (carried in PRELOGIN packets), the traffic is TLS records end to end |
//! | strict (TDS 8.0, `Encrypt=Strict`) | nothing: TLS starts before PRELOGIN |
//!
//! Once the traffic is encrypted end to end, the relay passes it through ([`Output::Opaque`]), or closes the
//! connection when [`RelayOptions::allow_opaque`] is off. MARS ([MC-SMP]) also hides the TDS messages inside SMP
//! packets: unless [`RelayOptions::allow_mars`] is set, the relay turns MARS off in both PRELOGIN messages, so clients
//! run one request at a time and stay visible.
//!
//! A proxy that must see every message whatever the client asks terminates the connection instead: it is the
//! server for the client (with its own certificate) and a client of the real server, with credentials of its own
//! (credential injection). The Tokio driver (`ironsql-proxy`) offers both.
//!
//! [MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
//! [MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/

use ironsql_core::{Decode, Encode, ReadCursor, WriteBuf, encode_vec};
use ironsql_pdu::login7::Login7;
use ironsql_pdu::packet::{
    DEFAULT_PACKET_SIZE, HEADER_SIZE, MAX_PACKET_SIZE, MIN_PACKET_SIZE, PacketHeader, PacketStatus, PacketType,
    write_message,
};
use ironsql_pdu::prelogin::{Encryption, PreLogin};
use ironsql_pdu::rpc::RpcRequest;
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::TransactionManagerRequest;
use ironsql_pdu::token::{Done, DoneStatus, EnvChange, ServerMessage, Token, TokenDecoder};
use ironsql_pdu::{EncodeResult, TdsVersion};

use crate::{ConnectorError, ConnectorResult, NegotiatedEncryption};

/// The largest message the relay buffers by default: 64 MiB.
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// First byte of an [MC-SMP] packet.
const SMP_ID: u8 = 0x53;
/// TLS record content types: change_cipher_spec, alert, handshake, application_data.
const TLS_RECORD_TYPES: core::ops::RangeInclusive<u8> = 0x14..=0x17;
/// TLS handshake record type: a TDS 8.0 client starts with a ClientHello.
const TLS_HANDSHAKE: u8 = 0x16;
/// Size of a TLS record header.
const TLS_RECORD_HEADER: usize = 5;

/// The way a message travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// A request (PRELOGIN, LOGIN7, SQL batch, RPC, attention...) from the client.
    ClientToServer,
    /// A response from the server.
    ServerToClient,
}

/// A whole TDS message.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub ty: PacketType,
    /// Status of the first packet, without `END_OF_MESSAGE` (it carries `RESETCONNECTION`), and `IGNORE` when the
    /// last packet has it: the client abandoned the message ([MS-TDS] 2.2.1.6).
    pub status: PacketStatus,
    pub payload: Vec<u8>,
}

/// Without the payload: that of LOGIN7 has credentials.
impl core::fmt::Debug for Message {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Message")
            .field("ty", &self.ty)
            .field("status", &self.status)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl Message {
    pub fn new(ty: PacketType, payload: Vec<u8>) -> Self {
        Self {
            ty,
            status: PacketStatus::empty(),
            payload,
        }
    }

    /// A message of the same type and status with another payload, such as a rewritten SQL batch or RPC request.
    pub fn with_payload(&self, payload: &impl Encode) -> EncodeResult<Self> {
        Ok(Self {
            ty: self.ty,
            status: self.status,
            payload: encode_vec(payload)?,
        })
    }

    /// A response holding an ERROR token and a final DONE with the error flag, as a server sends for a request it
    /// refuses.
    pub fn error_response(error: &ServerMessage) -> EncodeResult<Self> {
        let mut buf = WriteBuf::new();
        error.encode(&mut buf, false)?;
        Done {
            status: DoneStatus::ERROR,
            cur_cmd: 0,
            row_count: 0,
        }
        .encode(&mut buf);
        Ok(Self::new(PacketType::TabularResult, buf.into_inner()))
    }

    /// Splits the message into packets of `packet_size` bytes at most.
    pub fn to_packets(&self, packet_size: usize) -> Vec<u8> {
        let mut buf = WriteBuf::with_capacity(self.payload.len() + HEADER_SIZE * (self.payload.len() / 512 + 1));
        let mut packet_id = 1;
        write_message(
            &mut buf,
            self.ty,
            &self.payload,
            packet_size,
            self.status,
            &mut packet_id,
        );
        buf.into_inner()
    }
}

/// A message, decoded for the filter. Requests the relay cannot decode are [`Content::Other`].
#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    /// The client's PRELOGIN request, or the server's PRELOGIN response.
    PreLogin(PreLogin),
    /// The client's login (visible only without encryption).
    Login(Box<Login7>),
    SqlBatch(SqlBatch<'static>),
    Rpc(RpcRequest<'static>),
    TransactionManager(TransactionManagerRequest),
    Attention,
    /// A bulk load (`INSERT BULK` data); its rows are not decoded.
    BulkLoad,
    /// An SSPI token from the client (NTLM, Kerberos, SPNEGO), after the one in LOGIN7.
    Sspi,
    /// A federated authentication token from the client.
    FedAuthToken,
    /// A server response: the token stream is left to the filter (see [`decode_tokens`]).
    Response,
    /// Something else, or a message that could not be decoded.
    Other,
}

/// Decodes a message from the client (after PRELOGIN).
pub fn decode_request(message: &Message) -> Content {
    let payload = &message.payload;
    let decoded = match message.ty {
        PacketType::PreLogin => decode::<PreLogin>(payload).map(Content::PreLogin),
        PacketType::Login7 => decode::<Login7>(payload).map(|login| Content::Login(Box::new(login))),
        PacketType::SqlBatch => decode::<SqlBatch<'static>>(payload).map(Content::SqlBatch),
        PacketType::Rpc => decode::<RpcRequest<'static>>(payload).map(Content::Rpc),
        PacketType::TransactionManager => decode::<TransactionManagerRequest>(payload).map(Content::TransactionManager),
        PacketType::Attention => Some(Content::Attention),
        PacketType::BulkLoad => Some(Content::BulkLoad),
        PacketType::Sspi => Some(Content::Sspi),
        PacketType::FedAuthToken => Some(Content::FedAuthToken),
        _ => None,
    };
    decoded.unwrap_or(Content::Other)
}

/// Decodes the tokens of a server response, such as one a filter inspects (`version` from the login).
pub fn decode_tokens(payload: &[u8], version: TdsVersion) -> ConnectorResult<Vec<Token>> {
    let mut decoder = TokenDecoder::new(version);
    let mut cursor = ReadCursor::new(payload);
    let mut tokens = Vec::new();
    while !cursor.is_empty() {
        tokens.push(decoder.decode(&mut cursor)?);
    }
    Ok(tokens)
}

/// What to do with a message.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Send it on, unchanged: the packets that came in go out.
    Forward,
    /// Send this message in its place (see [`Message::with_payload`]). A rewritten request keeps its
    /// `ALL_HEADERS` when the filter keeps them: they carry the transaction descriptor.
    Rewrite(Message),
    /// For a request: answer the client with this error ([`Message::error_response`]) and send nothing to the
    /// server; a denied login or PRELOGIN also closes the connection, and a denied attention is dropped. For a
    /// response: send this error in its place.
    Deny(ServerMessage),
    /// Send nothing.
    Drop,
    /// Close both connections.
    Disconnect,
}

/// Session resets asked for by requests that did not reach the server, for proxies that send messages themselves
/// ([`Relay`] does it for its own).
///
/// `RESETCONNECTION` travels on a request ([MS-TDS] 2.2.3.1.2): when a filter keeps that request from the server, the
/// session is still to be reset before the next one, or it would run in the state a pool's previous user left.
#[derive(Debug, Clone, Copy, Default)]
pub struct PendingReset(PacketStatus);

impl PendingReset {
    /// A request the server does not get.
    pub fn withheld(&mut self, request: &Message) {
        if may_reset(request.ty) {
            self.0 = Self::merge(self.0, request.status);
        }
    }

    /// The status to send a request of type `ty` with, given its own: with the reset that is still to be done.
    pub fn apply(&mut self, ty: PacketType, status: PacketStatus) -> PacketStatus {
        if self.0.is_empty() || !may_reset(ty) {
            return status;
        }
        (status - RESET_BITS) | Self::merge(core::mem::take(&mut self.0), status)
    }

    /// One reset for two: the flags exclude each other, and the one that also ends the transaction wins.
    fn merge(a: PacketStatus, b: PacketStatus) -> PacketStatus {
        let both = (a | b) & RESET_BITS;
        if both.contains(PacketStatus::RESET_CONNECTION) {
            PacketStatus::RESET_CONNECTION
        } else {
            both
        }
    }
}

const RESET_BITS: PacketStatus = PacketStatus::RESET_CONNECTION.union(PacketStatus::RESET_CONNECTION_SKIP_TRAN);

/// The requests that may carry a reset.
fn may_reset(ty: PacketType) -> bool {
    matches!(
        ty,
        PacketType::SqlBatch | PacketType::Rpc | PacketType::TransactionManager
    )
}

/// Decides the fate of each message the relay frames.
pub trait MessageFilter {
    fn filter(&mut self, direction: Direction, message: &Message, content: &Content) -> Verdict;
}

impl<F: FnMut(Direction, &Message, &Content) -> Verdict> MessageFilter for F {
    fn filter(&mut self, direction: Direction, message: &Message, content: &Content) -> Verdict {
        self(direction, message, content)
    }
}

/// A filter that forwards everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForwardAll;

impl MessageFilter for ForwardAll {
    fn filter(&mut self, _: Direction, _: &Message, _: &Content) -> Verdict {
        Verdict::Forward
    }
}

/// Settings of a [`Relay`].
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Pass through traffic the relay cannot see (TLS end to end, MARS). When `false`, the relay fails once the
    /// traffic is hidden.
    pub allow_opaque: bool,
    /// Let MARS be negotiated. When `false`, the PRELOGIN messages are rewritten without it: the server is not asked for
    /// it (it would otherwise expect SMP packets), and the messages stay visible.
    pub allow_mars: bool,
    /// Hand server responses to the filter. Responses are then buffered whole (up to `max_message_len`); when
    /// `false` (the default), they stream through packet by packet once the login is over.
    pub filter_responses: bool,
    /// The largest message buffered from either side.
    pub max_message_len: usize,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            allow_opaque: true,
            allow_mars: false,
            filter_responses: false,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
        }
    }
}

/// What the driver should do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Write these bytes to the server.
    ToServer(Vec<u8>),
    /// Write these bytes to the client.
    ToClient(Vec<u8>),
    /// The traffic is encrypted end to end (or multiplexed with MARS) from here on: the relay passes it through
    /// unseen.
    Opaque,
    /// Close both connections, after writing every output before this one.
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the PRELOGIN exchange.
    PreLogin,
    /// The TLS handshake runs inside PRELOGIN packets.
    Handshake,
    /// LOGIN7 and the authentication exchange.
    Login,
    /// Requests and responses.
    LoggedIn,
    /// Passing bytes through.
    Opaque,
    Closed,
}

/// Framing state of one direction.
#[derive(Debug, Default)]
struct Side {
    /// Bytes received and not framed yet.
    buf: Vec<u8>,
    /// Packets of the message being received, as they came.
    raw: Vec<u8>,
    payload: Vec<u8>,
    first: Option<(PacketType, PacketStatus)>,
    /// The message being received streams through (server responses that are not filtered).
    streaming: bool,
}

impl Side {
    fn reset_message(&mut self) {
        self.raw.clear();
        self.payload.clear();
        self.first = None;
        self.streaming = false;
    }
}

/// One unit framed from a side.
enum Unit {
    /// A whole message: its packets and the message.
    Message(Vec<u8>, Message),
    /// A packet of a message that streams through.
    StreamedPacket(Vec<u8>),
    /// A TLS record outside TDS packets.
    TlsRecord(Vec<u8>),
    /// A packet of a message that is not complete yet.
    Partial,
    /// An SMP packet or a TLS ClientHello: the rest is opaque.
    Opaque,
}

/// The sans-I/O relay between one client and one server.
#[derive(Debug)]
pub struct Relay<F> {
    filter: F,
    options: RelayOptions,
    client: Side,
    server: Side,
    phase: Phase,
    client_encryption: Option<Encryption>,
    encryption: Option<NegotiatedEncryption>,
    /// The size the server granted. No TLS limit applies: the relay only sees, and splits, messages that travel in
    /// clear text.
    packet_size: usize,
    version: TdsVersion,
    /// The client's PRELOGIN went through; the next one from either side is TLS.
    client_prelogin_seen: bool,
    pending_reset: PendingReset,
}

impl<F: MessageFilter> Relay<F> {
    pub fn new(filter: F, options: RelayOptions) -> Self {
        Self {
            filter,
            options,
            client: Side::default(),
            server: Side::default(),
            phase: Phase::PreLogin,
            client_encryption: None,
            encryption: None,
            packet_size: DEFAULT_PACKET_SIZE,
            version: TdsVersion::V7_4,
            client_prelogin_seen: false,
            pending_reset: PendingReset::default(),
        }
    }

    pub fn filter(&self) -> &F {
        &self.filter
    }

    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    pub fn into_filter(self) -> F {
        self.filter
    }

    /// `true` once the traffic passes through unseen.
    pub fn is_opaque(&self) -> bool {
        self.phase == Phase::Opaque
    }

    /// The encryption negotiated in PRELOGIN, once known.
    pub fn encryption(&self) -> Option<NegotiatedEncryption> {
        self.encryption
    }

    /// `true` once the server accepted the login.
    pub fn is_logged_in(&self) -> bool {
        self.phase == Phase::LoggedIn
    }

    /// The packet size the server granted (4096 until the login response says otherwise).
    pub fn packet_size(&self) -> usize {
        self.packet_size
    }

    /// Handles bytes read from the client.
    pub fn from_client(&mut self, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        self.receive(Direction::ClientToServer, bytes)
    }

    /// Handles bytes read from the server.
    pub fn from_server(&mut self, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        self.receive(Direction::ServerToClient, bytes)
    }

    fn receive(&mut self, direction: Direction, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        let mut out = Vec::new();
        match self.phase {
            Phase::Closed => return Ok(out),
            Phase::Opaque => {
                if !bytes.is_empty() {
                    out.push(to(direction, bytes.to_vec()));
                }
                return Ok(out);
            }
            _ => {}
        }
        self.side(direction).buf.extend_from_slice(bytes);
        while let Some(unit) = self.next_unit(direction)? {
            match unit {
                Unit::Message(raw, message) => self.on_message(direction, raw, message, &mut out)?,
                Unit::StreamedPacket(raw) => out.push(to(direction, raw)),
                Unit::Partial => {}
                Unit::TlsRecord(raw) => {
                    out.push(to(direction, raw));
                    self.on_tls_record(direction, &mut out)?;
                }
                Unit::Opaque => self.go_opaque(&mut out)?,
            }
            if matches!(self.phase, Phase::Opaque | Phase::Closed) {
                break;
            }
        }
        if self.phase == Phase::Opaque {
            // Whatever is buffered on either side goes through as it is.
            for direction in [Direction::ClientToServer, Direction::ServerToClient] {
                let side = self.side(direction);
                let mut rest = core::mem::take(&mut side.raw);
                rest.append(&mut side.buf);
                side.reset_message();
                if !rest.is_empty() {
                    out.push(to(direction, rest));
                }
            }
        }
        Ok(out)
    }

    fn side(&mut self, direction: Direction) -> &mut Side {
        match direction {
            Direction::ClientToServer => &mut self.client,
            Direction::ServerToClient => &mut self.server,
        }
    }

    fn go_opaque(&mut self, out: &mut Vec<Output>) -> ConnectorResult<()> {
        if !self.options.allow_opaque {
            return Err(ConnectorError::protocol(
                "the traffic is encrypted end to end or multiplexed (MARS), and opaque traffic is not allowed",
            ));
        }
        self.phase = Phase::Opaque;
        out.push(Output::Opaque);
        Ok(())
    }

    /// Frames the next unit from a side's buffer.
    fn next_unit(&mut self, direction: Direction) -> ConnectorResult<Option<Unit>> {
        let max = self.options.max_message_len;
        let stream_responses =
            direction == Direction::ServerToClient && self.phase == Phase::LoggedIn && !self.options.filter_responses;
        let at_start = self.phase == Phase::PreLogin && direction == Direction::ClientToServer;
        let side = self.side(direction);
        let Some(&first) = side.buf.first() else {
            return Ok(None);
        };
        let between_messages = side.first.is_none();

        if between_messages && (first == SMP_ID || (at_start && first == TLS_HANDSHAKE)) {
            return Ok(Some(Unit::Opaque));
        }
        if between_messages && TLS_RECORD_TYPES.contains(&first) {
            if side.buf.len() < TLS_RECORD_HEADER {
                return Ok(None);
            }
            let len = TLS_RECORD_HEADER + usize::from(u16::from_be_bytes([side.buf[3], side.buf[4]]));
            if side.buf.len() < len {
                return Ok(None);
            }
            return Ok(Some(Unit::TlsRecord(side.buf.drain(..len).collect())));
        }

        if side.buf.len() < HEADER_SIZE {
            return Ok(None);
        }
        let header = PacketHeader::decode(&mut ReadCursor::new(&side.buf[..HEADER_SIZE]))?;
        let len = usize::from(header.length);
        if len < HEADER_SIZE {
            return Err(ConnectorError::protocol("TDS packet shorter than its header"));
        }
        if side.buf.len() < len {
            return Ok(None);
        }
        let packet: Vec<u8> = side.buf.drain(..len).collect();
        if let Some((ty, _)) = side.first
            && ty != header.ty
        {
            return Err(ConnectorError::protocol("packet type changed inside a message"));
        }
        if direction == Direction::ClientToServer
            && header.status.contains(PacketStatus::IGNORE)
            && !header.is_end_of_message()
        {
            // [MS-TDS] 2.2.3.1.2: END_OF_MESSAGE must be set too. The message may still run (the server goes by its
            // last packet), so it must not pass for an abandoned one, which the filter does not see.
            return Err(ConnectorError::protocol(
                "IGNORE on a packet that does not end its message",
            ));
        }
        if side.first.is_none() {
            side.first = Some((header.ty, header.status - PacketStatus::END_OF_MESSAGE));
            side.streaming = stream_responses && header.ty == PacketType::TabularResult;
        }
        if side.streaming {
            if header.is_end_of_message() {
                side.reset_message();
            }
            return Ok(Some(Unit::StreamedPacket(packet)));
        }
        if side.payload.len() + len > max {
            return Err(ConnectorError::protocol(format!("message larger than {max} bytes")));
        }
        side.payload.extend_from_slice(&packet[HEADER_SIZE..]);
        side.raw.extend_from_slice(&packet);
        if !header.is_end_of_message() {
            return Ok(Some(Unit::Partial));
        }
        let (ty, mut status) = side.first.unwrap_or((header.ty, PacketStatus::empty()));
        // IGNORE comes with END_OF_MESSAGE, on the last packet.
        status |= header.status & PacketStatus::IGNORE;
        let raw = core::mem::take(&mut side.raw);
        let payload = core::mem::take(&mut side.payload);
        side.reset_message();
        Ok(Some(Unit::Message(raw, Message { ty, status, payload })))
    }

    fn on_tls_record(&mut self, direction: Direction, out: &mut Vec<Output>) -> ConnectorResult<()> {
        match (self.phase, self.encryption) {
            // The TLS handshake ended and LOGIN7 travels in TLS records; the server answers in clear text.
            (Phase::Handshake | Phase::Login, Some(NegotiatedEncryption::LoginOnly))
                if direction == Direction::ClientToServer =>
            {
                self.phase = Phase::Login;
                Ok(())
            }
            _ => self.go_opaque(out),
        }
    }

    fn on_message(
        &mut self,
        direction: Direction,
        raw: Vec<u8>,
        message: Message,
        out: &mut Vec<Output>,
    ) -> ConnectorResult<()> {
        // TLS handshake records inside PRELOGIN packets: passed through.
        if self.phase == Phase::Handshake && message.ty == PacketType::PreLogin
            || (self.phase == Phase::Handshake && direction == Direction::ServerToClient)
        {
            out.push(to(direction, raw));
            return Ok(());
        }

        if direction == Direction::ClientToServer && message.status.contains(PacketStatus::IGNORE) {
            // An abandoned message: the server discards it, whatever it holds. It goes through as it is, so that it
            // stays abandoned (a rewritten one would lose its IGNORE flag and run).
            out.push(to(direction, raw));
            return Ok(());
        }

        let content = self.decode(direction, &message);
        let verdict = self.filter.filter(direction, &message, &content);
        if direction == Direction::ClientToServer && matches!(verdict, Verdict::Deny(_) | Verdict::Drop) {
            self.pending_reset.withheld(&message);
        }
        let (mut message, mut raw) = match verdict {
            Verdict::Forward => (message, Some(raw)),
            Verdict::Rewrite(rewritten) => (rewritten, None),
            Verdict::Drop => return Ok(()),
            Verdict::Disconnect => {
                self.phase = Phase::Closed;
                out.push(Output::Close);
                return Ok(());
            }
            Verdict::Deny(error) => {
                let response = Message::error_response(&error)?;
                match (direction, &content) {
                    (Direction::ClientToServer, Content::Attention) => {}
                    (Direction::ClientToServer, Content::PreLogin(_)) => {
                        self.phase = Phase::Closed;
                        out.push(Output::Close);
                    }
                    (Direction::ClientToServer, Content::Login(_) | Content::Sspi | Content::FedAuthToken) => {
                        out.push(Output::ToClient(response.to_packets(self.packet_size)));
                        self.phase = Phase::Closed;
                        out.push(Output::Close);
                    }
                    (Direction::ClientToServer, _) => {
                        out.push(Output::ToClient(response.to_packets(self.packet_size)));
                    }
                    (Direction::ServerToClient, _) => {
                        out.push(Output::ToClient(response.to_packets(self.packet_size)));
                    }
                }
                return Ok(());
            }
        };

        if direction == Direction::ClientToServer {
            let status = self.pending_reset.apply(message.ty, message.status);
            if status != message.status {
                message.status = status;
                // The status byte of the first packet header.
                if let Some(byte) = raw.as_mut().and_then(|raw| raw.get_mut(1)) {
                    *byte = (*byte & !RESET_BITS.bits()) | status.bits();
                }
            }
        }

        // Track the connection state from what actually goes out.
        let message = self.track(direction, message, raw.is_some())?;
        let bytes = match (raw, message) {
            (Some(raw), None) => raw,
            (_, Some(message)) => message.to_packets(self.packet_size),
            (None, None) => return Ok(()),
        };
        out.push(to(direction, bytes));
        Ok(())
    }

    fn decode(&self, direction: Direction, message: &Message) -> Content {
        let payload = &message.payload;
        let decoded = match (direction, message.ty) {
            (_, PacketType::PreLogin) | (Direction::ServerToClient, _) if self.phase == Phase::PreLogin => {
                decode::<PreLogin>(payload).map(Content::PreLogin)
            }
            (Direction::ServerToClient, _) => Some(Content::Response),
            // Before TDS 7.2, requests have no ALL_HEADERS: the start of their text could pass for them, and hide the
            // rest. The version is only certain once the server confirmed it.
            (Direction::ClientToServer, PacketType::SqlBatch | PacketType::Rpc | PacketType::TransactionManager)
                if self.phase != Phase::LoggedIn || !self.version.is_7_2_or_later() =>
            {
                None
            }
            (Direction::ClientToServer, _) => Some(decode_request(message)),
        };
        decoded.unwrap_or(Content::Other)
    }

    /// Follows the connection state from a message that goes out; returns a replacement when the relay itself
    /// changes the message (MARS).
    fn track(&mut self, direction: Direction, message: Message, forwarded: bool) -> ConnectorResult<Option<Message>> {
        let replacement = if forwarded { None } else { Some(message.clone()) };
        match (self.phase, direction) {
            (Phase::PreLogin, Direction::ClientToServer) if message.ty == PacketType::PreLogin => {
                let mut prelogin = decode::<PreLogin>(&message.payload)
                    .ok_or_else(|| ConnectorError::protocol("malformed PRELOGIN request"))?;
                self.client_encryption = Some(prelogin.encryption);
                self.client_prelogin_seen = true;
                if prelogin.mars && !self.options.allow_mars {
                    prelogin.mars = false;
                    return Ok(Some(message.with_payload(&prelogin)?));
                }
                Ok(replacement)
            }
            (Phase::PreLogin, Direction::ServerToClient) if self.client_prelogin_seen => {
                let mut prelogin = decode::<PreLogin>(&message.payload)
                    .ok_or_else(|| ConnectorError::protocol("malformed PRELOGIN response"))?;
                let client = self.client_encryption.unwrap_or(Encryption::Off);
                let encryption = negotiate(client, prelogin.encryption);
                self.encryption = encryption;
                self.phase = match encryption {
                    Some(NegotiatedEncryption::None) => Phase::Login,
                    // A client and server that cannot agree end the connection themselves.
                    _ => Phase::Handshake,
                };
                if prelogin.mars && !self.options.allow_mars {
                    prelogin.mars = false;
                    return Ok(Some(message.with_payload(&prelogin)?));
                }
                Ok(replacement)
            }
            (Phase::Login, Direction::ClientToServer) if message.ty == PacketType::Login7 => {
                if let Some(login) = decode::<Login7>(&message.payload) {
                    self.version = login.tds_version;
                }
                Ok(replacement)
            }
            (Phase::Login, Direction::ServerToClient) => {
                // A LOGIN7 inside TLS does not tell its version, and tokens changed with TDS 7.2. Errors are ignored: a
                // login response the relay cannot decode is still passed on.
                let tokens = decode_tokens(&message.payload, self.version)
                    .or_else(|_| decode_tokens(&message.payload, TdsVersion::V7_1));
                if let Ok(tokens) = tokens {
                    for token in tokens {
                        match token {
                            Token::LoginAck(ack) => {
                                self.version = ack.tds_version;
                                self.phase = Phase::LoggedIn;
                            }
                            Token::EnvChange(EnvChange::PacketSize { new, .. }) => {
                                if let Ok(size) = usize::try_from(new) {
                                    self.packet_size = size.clamp(MIN_PACKET_SIZE, MAX_PACKET_SIZE);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Ok(replacement)
            }
            _ => Ok(replacement),
        }
    }
}

fn to(direction: Direction, bytes: Vec<u8>) -> Output {
    match direction {
        Direction::ClientToServer => Output::ToServer(bytes),
        Direction::ServerToClient => Output::ToClient(bytes),
    }
}

fn decode<T: for<'de> Decode<'de>>(payload: &[u8]) -> Option<T> {
    T::decode(&mut ReadCursor::new(payload)).ok()
}

/// The negotiation table of [MS-TDS] 2.2.6.5, from both PRELOGIN values; `None` when the two cannot agree (one of
/// them then closes the connection).
fn negotiate(client: Encryption, server: Encryption) -> Option<NegotiatedEncryption> {
    use Encryption::{NotSupported, Off, On, Required};
    use NegotiatedEncryption as N;

    match (client, server) {
        (NotSupported, NotSupported | Off) | (Off, NotSupported) => Some(N::None),
        (Off, Off) => Some(N::LoginOnly),
        (Off | On | Required, On | Required) | (On | Required, Off) => Some(N::Full),
        (On | Required, NotSupported) | (NotSupported, On | Required) => None,
    }
}

#[cfg(test)]
mod tests {
    use ironsql_pdu::prelogin::PreloginVersion;

    use super::*;

    fn prelogin(encryption: Encryption, mars: bool) -> Vec<u8> {
        let prelogin = PreLogin {
            version: PreloginVersion::default(),
            encryption,
            mars,
            ..PreLogin::default()
        };
        encode_vec(&prelogin).unwrap()
    }

    /// A filter may log what it gets, and anyone can read the password of a LOGIN7.
    #[test]
    fn debug_hides_the_payload() {
        let text = format!("{:?}", Message::new(PacketType::Login7, vec![211, 212, 213]));
        assert!(text.contains("Login7") && !text.contains("211"), "{text}");
    }

    fn concat(outputs: &[Output], server: bool) -> Vec<u8> {
        outputs
            .iter()
            .filter_map(|o| match (o, server) {
                (Output::ToServer(b), true) | (Output::ToClient(b), false) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    /// A login response with an INFO, whose line number is shorter before TDS 7.2.
    fn login_ack(version: TdsVersion) -> Vec<u8> {
        let line: &[u8] = if version.is_7_2_or_later() {
            &[1, 0, 0, 0]
        } else {
            &[1, 0]
        };
        let mut info = vec![0, 0, 0, 0, 1, 0, 1, 0, b'x', 0, 0, 0];
        info.extend_from_slice(line);
        let mut buf = WriteBuf::new();
        buf.write_u8(0xAB);
        buf.write_u16(u16::try_from(info.len()).unwrap());
        buf.write_slice(&info);
        ironsql_pdu::token::LoginAck {
            interface: 1,
            tds_version: version,
            prog_name: String::from("SQL"),
            major: 16,
            minor: 0,
            build: 0,
        }
        .encode(&mut buf)
        .unwrap();
        Message::new(PacketType::TabularResult, buf.into_inner()).to_packets(4096)
    }

    /// Before TDS 7.2, what looks like ALL_HEADERS is text that runs. A filter must not be told that it is anything else,
    /// nor before the server tells the version, which a LOGIN7 inside TLS does not.
    #[test]
    fn text_is_not_taken_for_headers() {
        for (encryption, version, readable) in [
            (Encryption::NotSupported, None, false),
            (Encryption::NotSupported, Some(TdsVersion::V7_1), false),
            (Encryption::NotSupported, Some(TdsVersion::V7_2), true),
            (Encryption::Off, Some(TdsVersion::V7_1), false),
            (Encryption::Off, Some(TdsVersion::V7_4), true),
        ] {
            let mut seen = None;
            let mut relay = Relay::new(
                |_: Direction, message: &Message, content: &Content| {
                    if message.ty == PacketType::SqlBatch {
                        seen = Some(matches!(content, Content::SqlBatch(_)));
                    }
                    Verdict::Forward
                },
                RelayOptions::default(),
            );
            let hello = |ty| Message::new(ty, prelogin(encryption, false)).to_packets(4096);
            relay.from_client(&hello(PacketType::PreLogin)).unwrap();
            relay.from_server(&hello(PacketType::TabularResult)).unwrap();
            if encryption == Encryption::Off {
                relay.from_client(&[0x17, 3, 3, 0, 2, 0xAA, 0xBB]).unwrap();
            }
            if let Some(version) = version {
                relay.from_server(&login_ack(version)).unwrap();
                assert!(relay.is_logged_in(), "{version}");
            }
            relay
                .from_client(&batch("SELECT 1", PacketStatus::empty()).to_packets(4096))
                .unwrap();
            drop(relay);
            assert_eq!(seen, Some(readable), "{encryption:?} {version:?}");
        }
    }

    #[test]
    fn negotiation_table() {
        use Encryption::{NotSupported, Off, On, Required};
        use NegotiatedEncryption as N;
        assert_eq!(negotiate(Off, Off), Some(N::LoginOnly));
        assert_eq!(negotiate(Off, NotSupported), Some(N::None));
        assert_eq!(negotiate(NotSupported, Off), Some(N::None));
        assert_eq!(negotiate(Off, Required), Some(N::Full));
        assert_eq!(negotiate(On, Off), Some(N::Full));
        assert_eq!(negotiate(On, NotSupported), None);
        assert_eq!(negotiate(NotSupported, Required), None);
    }

    /// Bytes fed one at a time come out whole and unchanged; packets of several messages are framed apart.
    #[test]
    fn frames_byte_by_byte() {
        let mut relay = Relay::new(ForwardAll, RelayOptions::default());
        let request = Message::new(PacketType::PreLogin, prelogin(Encryption::NotSupported, false)).to_packets(16);
        let mut outputs = Vec::new();
        for byte in &request {
            outputs.extend(relay.from_client(core::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(concat(&outputs, true), request);

        let response = Message::new(PacketType::TabularResult, prelogin(Encryption::NotSupported, false));
        let outputs = relay.from_server(&response.to_packets(4096)).unwrap();
        assert_eq!(concat(&outputs, false), response.to_packets(4096));
        assert_eq!(relay.encryption(), Some(NegotiatedEncryption::None));
        assert!(!relay.is_logged_in());

        // Two batches in one read reach the filter apart.
        let mut seen = Vec::new();
        let mut relay = Relay::new(
            |_: Direction, _: &Message, content: &Content| {
                seen.push(matches!(content, Content::SqlBatch(_)));
                Verdict::Forward
            },
            RelayOptions::default(),
        );
        relay.from_client(&request).unwrap();
        relay.from_server(&response.to_packets(4096)).unwrap();
        relay.from_server(&login_ack(TdsVersion::V7_4)).unwrap();
        let batch = Message::new(
            PacketType::SqlBatch,
            encode_vec(&SqlBatch {
                headers: ironsql_pdu::headers::AllHeaders::with_transaction(0),
                sql: "SELECT 1".into(),
            })
            .unwrap(),
        )
        .to_packets(4096);
        let mut two = batch.clone();
        two.extend_from_slice(&batch);
        let outputs = relay.from_client(&two).unwrap();
        assert_eq!(concat(&outputs, true), two);
        drop(relay);
        assert_eq!(seen, [false, false, false, true, true]);
    }

    /// A message the client abandons (IGNORE on its last packet) stays abandoned, even with a filter that rewrites
    /// requests.
    #[test]
    fn abandoned_message_stays_abandoned() {
        let mut relay = Relay::new(
            |_: Direction, message: &Message, content: &Content| match content {
                Content::SqlBatch(_) => Verdict::Rewrite(message.clone()),
                _ => Verdict::Forward,
            },
            RelayOptions::default(),
        );
        relay
            .from_client(
                &Message::new(PacketType::PreLogin, prelogin(Encryption::NotSupported, false)).to_packets(4096),
            )
            .unwrap();
        relay
            .from_server(
                &Message::new(PacketType::TabularResult, prelogin(Encryption::NotSupported, false)).to_packets(4096),
            )
            .unwrap();
        relay.from_server(&login_ack(TdsVersion::V7_4)).unwrap();

        // A batch in two packets, the second one abandoning it.
        let batch = encode_vec(&SqlBatch {
            headers: ironsql_pdu::headers::AllHeaders::with_transaction(0),
            sql: "DELETE FROM t WHERE id = 1".into(),
        })
        .unwrap();
        let (first, second) = batch.split_at(30);
        let mut packets = WriteBuf::new();
        let length = |data: &[u8]| u16::try_from(data.len() + HEADER_SIZE).unwrap();
        PacketHeader::new(PacketType::SqlBatch, PacketStatus::empty(), length(first), 1).encode(&mut packets);
        packets.write_slice(first);
        let last = PacketStatus::END_OF_MESSAGE | PacketStatus::IGNORE;
        PacketHeader::new(PacketType::SqlBatch, last, length(second), 2).encode(&mut packets);
        packets.write_slice(second);

        let outputs = relay.from_client(packets.as_slice()).unwrap();
        let sent = concat(&outputs, true);
        let mut cursor = ReadCursor::new(&sent);
        let mut statuses = Vec::new();
        while !cursor.is_empty() {
            let header = PacketHeader::decode(&mut cursor).unwrap();
            cursor.advance(header.payload_len()).unwrap();
            statuses.push(header.status);
        }
        assert_eq!(statuses.last(), Some(&last), "{statuses:?}");
    }

    /// A relay past an unencrypted PRELOGIN, whose filter denies batches with `DROP`.
    fn denying_relay() -> Relay<impl MessageFilter> {
        let mut relay = Relay::new(
            |_: Direction, _: &Message, content: &Content| match content {
                Content::SqlBatch(batch) if batch.sql.contains("DROP") => Verdict::Deny(ServerMessage {
                    number: 50000,
                    state: 1,
                    class: 16,
                    message: String::from("no"),
                    server: String::new(),
                    procedure: String::new(),
                    line: 1,
                }),
                _ => Verdict::Forward,
            },
            RelayOptions::default(),
        );
        let hello = |ty| Message::new(ty, prelogin(Encryption::NotSupported, false)).to_packets(4096);
        relay.from_client(&hello(PacketType::PreLogin)).unwrap();
        relay.from_server(&hello(PacketType::TabularResult)).unwrap();
        relay.from_server(&login_ack(TdsVersion::V7_4)).unwrap();
        relay
    }

    fn batch(sql: &str, status: PacketStatus) -> Message {
        let mut message = Message::new(
            PacketType::SqlBatch,
            encode_vec(&SqlBatch {
                headers: ironsql_pdu::headers::AllHeaders::with_transaction(0),
                sql: sql.into(),
            })
            .unwrap(),
        );
        message.status = status;
        message
    }

    /// IGNORE counts on the last packet only: on another, the server still runs the message, so it must not go
    /// around the filter.
    #[test]
    fn stray_ignore_does_not_bypass_the_filter() {
        let mut relay = denying_relay();
        // Two packets: `to_packets` puts the status on the first, and END_OF_MESSAGE alone on the last.
        let sql = format!("DROP TABLE t{}", " ".repeat(400));
        let packets = batch(&sql, PacketStatus::IGNORE).to_packets(512);
        assert_eq!(packets[1], PacketStatus::IGNORE.bits());
        let outputs = relay.from_client(&packets);
        assert!(outputs.is_err(), "{outputs:?}");
    }

    /// The reset asked for by a request the server does not get is done with the next one it gets.
    #[test]
    fn denied_request_leaves_its_reset_to_the_next() {
        let mut relay = denying_relay();
        let reset = PacketStatus::RESET_CONNECTION;
        let outputs = relay
            .from_client(&batch("DROP TABLE t", reset).to_packets(4096))
            .unwrap();
        assert_eq!(concat(&outputs, true), []);
        let attention = Message::new(PacketType::Attention, Vec::new()).to_packets(4096);
        assert_eq!(concat(&relay.from_client(&attention).unwrap(), true), attention);

        // Then once, and in place of a reset that keeps the transaction.
        let select = |status| batch("SELECT 1", status).to_packets(4096);
        let mut send = |status| concat(&relay.from_client(&select(status)).unwrap(), true);
        assert_eq!(send(PacketStatus::RESET_CONNECTION_SKIP_TRAN), select(reset));
        assert_eq!(send(PacketStatus::empty()), select(PacketStatus::empty()));
    }

    #[test]
    fn clears_mars_and_follows_tls() {
        let mut relay = Relay::new(ForwardAll, RelayOptions::default());
        // Asked for, the server would expect SMP packets.
        let request = Message::new(PacketType::PreLogin, prelogin(Encryption::On, true)).to_packets(4096);
        assert_eq!(
            relay.from_client(&request).unwrap(),
            [Output::ToServer(
                Message::new(PacketType::PreLogin, prelogin(Encryption::On, false)).to_packets(4096)
            )]
        );
        let outputs = relay
            .from_server(&Message::new(PacketType::TabularResult, prelogin(Encryption::Off, true)).to_packets(4096))
            .unwrap();
        let [Output::ToClient(bytes)] = outputs.as_slice() else {
            panic!("{outputs:?}")
        };
        let response = PreLogin::decode(&mut ReadCursor::new(&bytes[HEADER_SIZE..])).unwrap();
        assert!(!response.mars);
        assert_eq!(relay.encryption(), Some(NegotiatedEncryption::Full));

        // The handshake inside PRELOGIN packets passes through, then TLS records make the traffic opaque.
        let handshake = Message::new(PacketType::PreLogin, vec![0x16, 3, 3, 0, 1, 0]).to_packets(4096);
        assert_eq!(
            relay.from_client(&handshake).unwrap(),
            [Output::ToServer(handshake.clone())]
        );
        let record = [0x17, 3, 3, 0, 2, 0xAA, 0xBB];
        let outputs = relay.from_client(&record).unwrap();
        assert_eq!(outputs[0], Output::ToServer(record.to_vec()));
        assert_eq!(outputs[1], Output::Opaque);
        assert!(relay.is_opaque());
        assert_eq!(
            relay.from_server(&[1, 2, 3]).unwrap(),
            [Output::ToClient(vec![1, 2, 3])]
        );
    }

    #[test]
    fn strict_clients_are_opaque_and_can_be_refused() {
        let mut relay = Relay::new(ForwardAll, RelayOptions::default());
        let hello = [0x16, 3, 1, 0, 1, 0];
        let outputs = relay.from_client(&hello).unwrap();
        assert_eq!(outputs, [Output::Opaque, Output::ToServer(hello.to_vec())]);

        let options = RelayOptions {
            allow_opaque: false,
            ..RelayOptions::default()
        };
        let mut relay = Relay::new(ForwardAll, options);
        assert!(relay.from_client(&hello).is_err());
    }

    /// A post-quantum ClientHello takes more than one TCP segment: its first byte tells TDS 8.0, and every byte goes
    /// through, in order.
    #[test]
    fn strict_client_hello_in_pieces() {
        let mut hello = vec![0x16, 3, 1, 0x07, 0x00];
        hello.extend((0..0x0700_u32).map(|n| n.to_le_bytes()[0]));
        for size in [1, 100, 1_460] {
            let mut relay = Relay::new(ForwardAll, RelayOptions::default());
            let (first, rest) = hello.split_at(1);
            assert_eq!(
                relay.from_client(first).unwrap(),
                [Output::Opaque, Output::ToServer(first.to_vec())]
            );
            let mut sent = first.to_vec();
            for piece in rest.chunks(size) {
                sent.extend(concat(&relay.from_client(piece).unwrap(), true));
            }
            assert_eq!(sent, hello, "{size}");
        }

        let options = RelayOptions {
            allow_opaque: false,
            ..RelayOptions::default()
        };
        assert!(Relay::new(ForwardAll, options).from_client(&hello[..1]).is_err());
    }

    #[test]
    fn denied_requests_are_answered_locally() {
        let mut relay = Relay::new(
            |_: Direction, _: &Message, content: &Content| match content {
                Content::SqlBatch(_) => Verdict::Deny(ServerMessage {
                    number: 50000,
                    state: 1,
                    class: 16,
                    message: String::from("no"),
                    server: String::new(),
                    procedure: String::new(),
                    line: 1,
                }),
                _ => Verdict::Forward,
            },
            RelayOptions::default(),
        );
        relay
            .from_client(
                &Message::new(PacketType::PreLogin, prelogin(Encryption::NotSupported, false)).to_packets(4096),
            )
            .unwrap();
        relay
            .from_server(
                &Message::new(PacketType::TabularResult, prelogin(Encryption::NotSupported, false)).to_packets(4096),
            )
            .unwrap();
        relay.from_server(&login_ack(TdsVersion::V7_4)).unwrap();
        let batch = Message::new(
            PacketType::SqlBatch,
            encode_vec(&SqlBatch {
                headers: ironsql_pdu::headers::AllHeaders::with_transaction(0),
                sql: "DROP TABLE t".into(),
            })
            .unwrap(),
        );
        let outputs = relay.from_client(&batch.to_packets(4096)).unwrap();
        let [Output::ToClient(bytes)] = outputs.as_slice() else {
            panic!("{outputs:?}")
        };
        let tokens = decode_tokens(&bytes[HEADER_SIZE..], TdsVersion::V7_4).unwrap();
        assert!(matches!(&tokens[0], Token::Error(e) if e.number == 50000));
        assert!(matches!(&tokens[1], Token::Done(d) if d.status.contains(DoneStatus::ERROR)));
    }
}
