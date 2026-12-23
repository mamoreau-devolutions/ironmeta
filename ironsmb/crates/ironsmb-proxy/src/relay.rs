//! The sans-I/O relay: forwards whole SMB2 frames between a client and a server, follows the trees and opens,
//! and applies a [`Filter`] to every request it can read.

use std::collections::{HashMap, HashSet};

use ironsmb_pdu::compression::{CompressionAlgorithm, CompressionContext, decompress_message};
use ironsmb_pdu::{
    Command, ErrorResponse, FileId, FrameKind, HEADER_SIZE, Header, HeaderFlags, MAX_TRANSPORT_FRAME, Message,
    NtStatus, ReadCursor, RequestBody, ResponseBody, SessionFlags, chain_compound, split_compound, transport_frame_len,
};

use crate::filter::{Filter, OpaqueFrame, RequestInfo, Verdict, Visibility, is_dfs_share, request_file_id};

/// Why the relay gave up on a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayError(pub String);

impl core::fmt::Display for RelayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for RelayError {}

pub type RelayResult<T> = Result<T, RelayError>;

fn error(e: impl core::fmt::Display) -> RelayError {
    RelayError(e.to_string())
}

/// What to send after a frame, each a frame without its 4-byte Direct TCP header.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Output {
    pub to_client: Vec<Vec<u8>>,
    pub to_server: Vec<Vec<u8>>,
    /// Close both connections after sending the above: a signed request was denied, or an opaque frame refused.
    pub close: bool,
}

/// The bytes of the requests without an answer that a relay keeps: 8192 credits, the most a Windows server grants, of
/// 64 KiB each.
const MAX_PENDING: usize = 8192 * 65536;

/// What a request without an answer costs on top of its bytes.
const PENDING_COST: usize = 1024;

/// Cuts Direct TCP frames ([MS-SMB2] 2.1) out of a byte stream.
#[derive(Debug, Default)]
pub struct FrameReader {
    buffer: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds bytes read from the stream.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// The next whole frame (without its 4-byte header), if one was received.
    pub fn next_frame(&mut self) -> RelayResult<Option<Vec<u8>>> {
        let Some(header) = self.buffer.get(..4) else {
            return Ok(None);
        };
        let len = transport_frame_len([header[0], header[1], header[2], header[3]]).map_err(error)?;
        if self.buffer.len() < 4 + len {
            return Ok(None);
        }
        let frame = self.buffer[4..4 + len].to_vec();
        self.buffer.drain(..4 + len);
        Ok(Some(frame))
    }
}

#[derive(Debug, Clone)]
struct OpenInfo {
    share: Option<String>,
    path: String,
    session_id: u64,
    tree_id: u32,
}

#[derive(Debug)]
enum Pending {
    /// Forwarded: the filter hears of its response.
    Forwarded {
        info: Box<RequestInfo>,
        /// The CREATE of the same compound that opens the handle this request means: its `FileId` is known when
        /// that one is answered.
        opener: Option<u64>,
    },
    /// Replaced with an ECHO: its response becomes an error response with this status.
    Denied { header: Header, status: NtStatus },
}

/// The requests without an answer, by message ID, with their sizes.
#[derive(Debug)]
struct PendingRequests {
    requests: HashMap<u64, (Pending, usize)>,
    size: usize,
    limit: usize,
}

impl PendingRequests {
    fn new(limit: usize) -> Self {
        Self {
            requests: HashMap::new(),
            size: 0,
            limit,
        }
    }

    /// Fails when they would be too many: a server that answers nothing has no say in what the relay holds.
    fn insert(&mut self, message_id: u64, request: Pending, size: usize) -> RelayResult<()> {
        self.remove(message_id);
        self.size += size + PENDING_COST;
        if self.size > self.limit {
            return Err(RelayError("too many requests without an answer".to_owned()));
        }
        self.requests.insert(message_id, (request, size));
        Ok(())
    }

    fn remove(&mut self, message_id: u64) -> Option<(Pending, usize)> {
        let removed = self.requests.remove(&message_id)?;
        self.size -= removed.1 + PENDING_COST;
        Some(removed)
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut Pending> {
        self.requests.values_mut().map(|(request, _)| request)
    }
}

/// The relay of one client connection to one server connection.
///
/// It forwards every frame byte for byte unless the filter denies or rewrites a request. A denied request that
/// is not signed is sent to the server as an ECHO with the same message ID and credit charge (so both sides keep
/// the same message sequence and credits) and the client gets an error response carrying the credits the server
/// granted. A denied or rewritten signed request ends the connection ([`Output::close`]).
#[derive(Debug)]
pub struct Relay<F> {
    filter: F,
    /// The path of each tree, and whether its share is a DFS one.
    trees: HashMap<(u64, u32), (String, bool)>,
    opens: HashMap<FileId, OpenInfo>,
    pending: PendingRequests,
    encrypted_sessions: HashSet<u64>,
    /// The client sent something that cannot be read: no telling whether it is answered.
    is_opaque: bool,
    /// An SMB1 message went to the server, which has said nothing since.
    is_negotiating: bool,
}

impl<F: Filter> Relay<F> {
    pub fn new(filter: F) -> Self {
        Self {
            filter,
            trees: HashMap::new(),
            opens: HashMap::new(),
            pending: PendingRequests::new(MAX_PENDING),
            encrypted_sessions: HashSet::new(),
            is_opaque: false,
            is_negotiating: false,
        }
    }

    /// The server answered every request, as far as the relay can tell: nothing more is due to the client.
    #[cfg(feature = "tokio")]
    pub(crate) fn is_answered(&self) -> bool {
        self.pending.requests.is_empty() && !self.is_opaque && !self.is_negotiating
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

    /// Sessions the server asked to encrypt (`SMB2_SESSION_FLAG_ENCRYPT_DATA`), as far as the relay saw.
    pub fn is_session_encrypted(&self, session_id: u64) -> bool {
        self.encrypted_sessions.contains(&session_id)
    }

    /// A frame from the client (without its 4-byte header).
    pub fn from_client(&mut self, frame: &[u8]) -> RelayResult<Output> {
        let mut output = Output::default();
        let kind = FrameKind::detect(frame).map_err(error)?;
        // A compressed frame that is not encrypted is read like any other, and forwarded as it came unless the
        // filter changes it ([MS-SMB2] 2.2.42).
        if kind == FrameKind::Compressed
            && let Some(plain) = decompress(frame)
        {
            self.client_messages(&plain, frame, &mut output)?;
            return Ok(output);
        }
        match kind {
            // An SMB1 NEGOTIATE may open an SMB2 connection ([MS-SMB2] 3.3.5.3); what follows it in SMB1 is
            // something the filter cannot read.
            FrameKind::Smb1 => {
                const SMB1_NEGOTIATE: u8 = 0x72;
                let opaque = OpaqueFrame {
                    session_id: None,
                    encrypted: false,
                };
                self.is_negotiating = true;
                if frame.get(4) == Some(&SMB1_NEGOTIATE) || self.filter.on_opaque(&opaque) {
                    output.to_server.push(frame.to_vec());
                } else {
                    output.close = true;
                }
            }
            kind @ (FrameKind::Transform | FrameKind::Compressed) => {
                self.is_opaque = true;
                let opaque = OpaqueFrame {
                    session_id: (kind == FrameKind::Transform)
                        .then(|| ironsmb_crypto::transform_session_id(frame))
                        .flatten(),
                    encrypted: kind == FrameKind::Transform,
                };
                if self.filter.on_opaque(&opaque) {
                    output.to_server.push(frame.to_vec());
                } else {
                    output.close = true;
                }
            }
            FrameKind::Smb2 => self.client_messages(frame, frame, &mut output)?,
        }
        Ok(output)
    }

    /// The messages of `frame`, which came as `original` (the same, or compressed).
    fn client_messages(&mut self, frame: &[u8], original: &[u8], output: &mut Output) -> RelayResult<()> {
        let messages = split_compound(frame).map_err(error)?;
        struct Decided {
            header: Header,
            info: RequestInfo,
            verdict: Verdict,
            opener: Option<u64>,
            /// Connects a tree, or is related to a request that does: the server uses that tree, whose id is not
            /// known yet, whatever the header says.
            connects: bool,
        }
        let mut decided: Vec<Decided> = Vec::with_capacity(messages.len());
        for raw in &messages {
            let mut header = Header::decode(&mut ReadCursor::new(raw)).map_err(error)?;
            let command = header
                .command()
                .ok_or_else(|| RelayError(format!("unknown command 0x{:04X}", header.command)))?;
            let related = header.flags.contains(HeaderFlags::RELATED_OPERATIONS);
            let previous = decided.last();
            if related && previous.is_some_and(|previous| previous.info.command == Command::Cancel) {
                // Servers may relate it to the request before the CANCEL, or not: no telling what it is about.
                return Err(RelayError("a request related to a CANCEL".to_owned()));
            }
            if related && let Some(previous) = previous {
                // [MS-SMB2] 3.3.5.2.7.2: related requests use the session and tree of the previous one.
                header.session_id = previous.header.session_id;
                header.tree_id = previous.header.tree_id;
            }
            let body = Message::decode_request(raw).ok().map(|m| m.body);
            let mut info = self.describe(&header, command, body);
            let mut connects = command == Command::TreeConnect;
            if related
                && !connects
                && let Some(previous) = previous.filter(|previous| previous.connects)
            {
                connects = true;
                info.share = previous.info.share.clone();
                info.dfs_share = false;
            }
            let mut opener = (command == Command::Create).then_some(header.message_id);
            if related
                && info.file_id == Some(FileId::RELATED)
                && let Some(previous) = previous
            {
                info.path = previous.info.path.clone();
                // The handle of the previous request, unless a CREATE of this frame opens it.
                info.file_id = previous.info.file_id.or(info.file_id);
                opener = previous.opener;
            }
            let verdict = match previous {
                // A related request after a denied one fails with it.
                Some(previous) if related && matches!(previous.verdict, Verdict::Deny(_)) => previous.verdict.clone(),
                _ => self.filter.on_request(&info),
            };
            decided.push(Decided {
                header,
                info,
                verdict,
                opener,
                connects,
            });
        }

        let unchanged = decided.iter().all(|d| d.verdict == Verdict::Allow);
        let signed = decided.iter().any(|d| d.info.visibility == Visibility::Signed);
        if !unchanged && signed {
            tracing::info!("a signed request was denied or rewritten: closing the connection");
            output.close = true;
            return Ok(());
        }
        if unchanged {
            output.to_server.push(original.to_vec());
            for (d, raw) in decided.into_iter().zip(&messages) {
                self.remember(d.header.message_id, d.info, d.opener, raw.len())?;
            }
            return Ok(());
        }

        let mut rebuilt = Vec::with_capacity(decided.len());
        for (d, raw) in decided.into_iter().zip(&messages) {
            let message_id = d.header.message_id;
            match d.verdict {
                Verdict::Allow => {
                    rebuilt.push(trim_padding(raw)?);
                    self.remember(message_id, d.info, d.opener, raw.len())?;
                }
                Verdict::Rewrite(body) => {
                    let mut header = Header::decode(&mut ReadCursor::new(raw)).map_err(error)?;
                    header.next_command = 0;
                    rebuilt.push(body.encode_request(&header).map_err(error)?);
                    let info = RequestInfo {
                        file_id: request_file_id(&body)
                            .filter(|id| *id != FileId::RELATED)
                            .or(d.info.file_id),
                        body: Some(body),
                        ..d.info
                    };
                    self.remember(message_id, info, d.opener, raw.len())?;
                }
                Verdict::Deny(status) => {
                    let original = Header::decode(&mut ReadCursor::new(raw)).map_err(error)?;
                    let echo = Header {
                        credit_charge: original.credit_charge,
                        credits: original.credits,
                        message_id,
                        ..Header::new(Command::Echo)
                    };
                    rebuilt.push(RequestBody::Echo.encode_request(&echo).map_err(error)?);
                    tracing::debug!(command = ?d.info.command, %status, "request denied");
                    let denied = Pending::Denied {
                        header: original,
                        status,
                    };
                    self.pending.insert(message_id, denied, 0)?;
                }
            }
        }
        // The relay re-chains every message, so a related flag stays on messages whose predecessor is still
        // the request they relate to: a denied request takes its related followers with it.
        chain_compound(&mut rebuilt);
        output.to_server.push(rebuilt.concat());
        Ok(())
    }

    fn describe(&self, header: &Header, command: Command, body: Option<RequestBody>) -> RequestInfo {
        let visibility = if header.flags.contains(HeaderFlags::SIGNED) {
            Visibility::Signed
        } else {
            Visibility::Clear
        };
        let file_id = body.as_ref().and_then(request_file_id);
        let open = file_id.and_then(|id| self.opens.get(&id));
        let tree = self.trees.get(&(header.session_id, header.tree_id));
        let share = match &body {
            Some(RequestBody::TreeConnect(tc)) => Some(tc.path.clone()),
            _ => tree
                .map(|(share, _)| share.clone())
                .or_else(|| open.and_then(|o| o.share.clone())),
        };
        let path = match &body {
            Some(RequestBody::Create(create)) => Some(create.name.clone()),
            _ => open.map(|o| o.path.clone()),
        };
        RequestInfo {
            command,
            message_id: header.message_id,
            session_id: header.session_id,
            tree_id: header.tree_id,
            share,
            path,
            dfs: header.flags.contains(HeaderFlags::DFS_OPERATIONS),
            dfs_share: tree.is_some_and(|(_, dfs)| *dfs),
            file_id,
            visibility,
            body,
        }
    }

    fn remember(&mut self, message_id: u64, info: RequestInfo, opener: Option<u64>, size: usize) -> RelayResult<()> {
        if info.command != Command::Cancel {
            let info = Box::new(info);
            self.pending
                .insert(message_id, Pending::Forwarded { info, opener }, size)?;
        }
        Ok(())
    }

    /// A frame from the server (without its 4-byte header).
    pub fn from_server(&mut self, original: &[u8]) -> RelayResult<Output> {
        self.is_negotiating = false;
        let mut output = Output::default();
        let decompressed;
        let frame = match FrameKind::detect(original).map_err(error)? {
            FrameKind::Smb2 => original,
            FrameKind::Compressed => match decompress(original) {
                Some(plain) => {
                    decompressed = plain;
                    &decompressed
                }
                None => {
                    output.to_client.push(original.to_vec());
                    return Ok(output);
                }
            },
            _ => {
                output.to_client.push(original.to_vec());
                return Ok(output);
            }
        };
        let messages = split_compound(frame).map_err(error)?;
        let mut changed = false;
        let mut rebuilt = Vec::with_capacity(messages.len());
        for raw in messages {
            let header = Header::decode(&mut ReadCursor::new(raw)).map_err(error)?;
            let interim = header.status == NtStatus::PENDING && header.is_async();
            match self.pending.remove(header.message_id) {
                Some((
                    Pending::Denied {
                        header: request,
                        status,
                    },
                    _,
                )) => {
                    changed = true;
                    let reply = Header {
                        credit_charge: request.credit_charge,
                        status,
                        command: request.command,
                        credits: header.credits,
                        flags: HeaderFlags::SERVER_TO_REDIR,
                        next_command: 0,
                        message_id: request.message_id,
                        async_id: 0,
                        tree_id: request.tree_id,
                        session_id: request.session_id,
                        signature: [0; 16],
                    };
                    let error = Message::response(reply, ResponseBody::Error(ErrorResponse::default()));
                    rebuilt.push(error.encode().map_err(self::error)?);
                }
                Some((forwarded @ Pending::Forwarded { .. }, size)) if interim => {
                    self.pending.insert(header.message_id, forwarded, size)?;
                    rebuilt.push(trim_padding(raw)?);
                }
                Some((Pending::Forwarded { info, .. }, _)) => {
                    self.learn(&info, &header, raw);
                    self.filter.on_response(&info, header.status);
                    rebuilt.push(trim_padding(raw)?);
                }
                None => rebuilt.push(trim_padding(raw)?),
            }
        }
        if changed {
            chain_compound(&mut rebuilt);
            output.to_client.push(rebuilt.concat());
        } else {
            output.to_client.push(original.to_vec());
        }
        Ok(output)
    }

    /// Follows the trees, opens and sessions from a final response.
    fn learn(&mut self, request: &RequestInfo, header: &Header, raw: &[u8]) {
        let success = header.status.is_success();
        match request.command {
            Command::SessionSetup if header.status == NtStatus::SUCCESS => {
                if let Ok(Message {
                    body: ResponseBody::SessionSetup(response),
                    ..
                }) = Message::decode_response(raw)
                    && response.session_flags.contains(SessionFlags::ENCRYPT_DATA)
                {
                    self.encrypted_sessions.insert(header.session_id);
                }
            }
            Command::Logoff => {
                self.trees.retain(|(session, _), _| *session != request.session_id);
                self.opens.retain(|_, open| open.session_id != request.session_id);
                self.encrypted_sessions.remove(&request.session_id);
            }
            Command::TreeConnect if success => {
                if let Some(share) = &request.share {
                    let dfs = matches!(
                        Message::decode_response(raw),
                        Ok(Message { body: ResponseBody::TreeConnect(response), .. }) if is_dfs_share(&response)
                    );
                    self.trees
                        .insert((header.session_id, header.tree_id), (share.clone(), dfs));
                }
            }
            Command::TreeDisconnect => {
                self.trees.remove(&(request.session_id, request.tree_id));
                self.opens
                    .retain(|_, open| (open.session_id, open.tree_id) != (request.session_id, request.tree_id));
            }
            Command::Create if success => {
                if let Ok(Message {
                    body: ResponseBody::Create(response),
                    ..
                }) = Message::decode_response(raw)
                {
                    self.opens.insert(
                        response.file_id,
                        OpenInfo {
                            share: request.share.clone(),
                            path: request.path.clone().unwrap_or_default(),
                            session_id: request.session_id,
                            tree_id: request.tree_id,
                        },
                    );
                    // The requests of its compound that use the handle it opened.
                    for pending in self.pending.values_mut() {
                        if let Pending::Forwarded { info, opener } = pending
                            && *opener == Some(request.message_id)
                        {
                            info.file_id = Some(response.file_id);
                        }
                    }
                }
            }
            Command::Close => {
                if let Some(file_id) = request.file_id {
                    self.opens.remove(&file_id);
                }
            }
            _ => {}
        }
    }
}

/// A message of a compound without its padding and with `NextCommand` cleared, ready to be chained again.
///
/// Only used for frames the relay changes, which are not signed (a signature covers `NextCommand`).
fn trim_padding(raw: &[u8]) -> RelayResult<Vec<u8>> {
    let mut message = raw.to_vec();
    if message.len() < HEADER_SIZE {
        return Err(RelayError("message shorter than its header".to_owned()));
    }
    message[ironsmb_pdu::NEXT_COMMAND_OFFSET..ironsmb_pdu::NEXT_COMMAND_OFFSET + 4].fill(0);
    Ok(message)
}

/// Decompresses a compressed frame that is not encrypted. The relay does not track what the connection negotiated:
/// it accepts every algorithm it knows, chained or not, and leaves the checks to the peers.
fn decompress(frame: &[u8]) -> Option<Vec<u8>> {
    let any = CompressionContext {
        algorithms: CompressionAlgorithm::SUPPORTED.to_vec(),
        chained: true,
    };
    let plain = decompress_message(frame, &any, MAX_TRANSPORT_FRAME).ok()?;
    (FrameKind::detect(&plain).ok() == Some(FrameKind::Smb2)).then_some(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::AllowAll;

    fn echo(message_id: u64) -> Header {
        Header {
            message_id,
            ..Header::new(Command::Echo)
        }
    }

    /// The relay does not hold any amount of requests that the server leaves unanswered; those answered cost nothing.
    #[test]
    fn requests_without_an_answer_are_limited() {
        let mut relay = Relay::new(AllowAll);
        relay.pending.limit = 10 * PENDING_COST;
        let request = |id| RequestBody::Echo.encode_request(&echo(id)).unwrap();
        for id in 0..100 {
            relay.from_client(&request(id)).unwrap();
            let mut header = echo(id);
            header.flags = HeaderFlags::SERVER_TO_REDIR;
            let answer = Message::response(header, ResponseBody::Echo).encode().unwrap();
            relay.from_server(&answer).unwrap();
        }
        assert_eq!(relay.pending.size, 0);
        let taken = (100..200)
            .take_while(|id| relay.from_client(&request(*id)).is_ok())
            .count();
        assert_eq!(taken, 9);
    }
}
