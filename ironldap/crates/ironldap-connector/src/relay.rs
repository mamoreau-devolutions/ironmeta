//! A sans-I/O LDAP relay: the core of a proxy that sits between a client and a server and lets a filter see,
//! allow, deny or rewrite each message.
//!
//! [`Relay`] takes the bytes read from either side ([`Relay::from_client`], [`Relay::from_server`]), frames them
//! into `LDAPMessage`s, hands each one to a [`MessageFilter`] and returns what to write where ([`Output`]). A
//! message the filter forwards goes out as the very bytes that came in, so the relay changes nothing it is not
//! told to change.
//!
//! What the relay sees depends on the protection in place:
//!
//! - TLS (LDAPS, StartTLS) is terminated at the proxy, so the relay sees every message. StartTLS is answered by
//!   the server ([`StartTlsMode::Forward`], when the upstream connection is plain) or by the relay itself
//!   ([`StartTlsMode::Local`], when the upstream connection already uses TLS); either way the driver then runs
//!   the TLS handshakes ([`Output::StartTls`]).
//! - A SASL security layer (`GSS-SPNEGO` or `GSSAPI` with signing or sealing, Sicily NTLM) is negotiated between
//!   the client and the server, end to end: once the bind succeeds, the messages are signed or encrypted with
//!   keys the proxy does not have. The relay notices the first wrapped buffer ([`Output::SaslLayer`]) and from
//!   then on passes the bytes through without seeing them, or refuses them ([`RelayOptions::allow_sasl_layer`]).
//!   A proxy that must see everything terminates the bind instead: it authenticates the client itself and binds
//!   to the server with credentials of its own (credential injection), which the Tokio driver offers.

use std::collections::HashMap;

use ironldap_pdu::extended::START_TLS_OID;
use ironldap_pdu::{
    Authentication, BindResponse, ExtendedResponse, LdapMessage, LdapResult, ProtocolOp, ResultCode, decode_exact,
    encode_vec, message_len,
};

use crate::bind::EXTERNAL;
use crate::{ConnectorError, ConnectorResult, ReceiveBuffer};

/// The largest LDAP message the relay accepts by default: 64 MiB.
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// The way a message travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// A request (or an abandon, an unbind) from the client.
    ClientToServer,
    /// A response (or an unsolicited notification) from the server.
    ServerToClient,
}

/// What to do with a message.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Send it on, unchanged: the bytes that came in go out.
    Forward,
    /// Send this message in its place. A rewritten request keeps its message id, so its responses still
    /// reach the client.
    Rewrite(LdapMessage),
    /// For a request: answer the client with this result (in the response of the request's type) and send
    /// nothing to the server; an abandon or unbind request is dropped. For a final response (such as a
    /// `SearchResultDone`): send the response with this result instead. For another response (a search entry or
    /// reference, an intermediate response): drop it.
    Deny(LdapResult),
    /// Send nothing.
    Drop,
    /// Close both connections.
    Disconnect,
}

/// Decides the fate of each message the relay frames.
pub trait MessageFilter {
    fn filter(&mut self, direction: Direction, message: &LdapMessage) -> Verdict;
}

impl<F: FnMut(Direction, &LdapMessage) -> Verdict> MessageFilter for F {
    fn filter(&mut self, direction: Direction, message: &LdapMessage) -> Verdict {
        self(direction, message)
    }
}

/// How the relay handles a StartTLS request the filter lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartTlsMode {
    /// Answer it with `unavailable`: the proxy cannot offer TLS to the client.
    Deny,
    /// Send it to the server; on success, TLS starts with the server, then with the client.
    Forward,
    /// Answer it with success: the upstream connection already uses TLS, and TLS starts with the client only.
    Local,
}

/// Settings of a [`Relay`].
#[derive(Debug, Clone)]
pub struct RelayOptions {
    pub start_tls: StartTlsMode,
    /// Pass through the traffic a SASL security layer protects, unseen. When `false`, the relay fails once a
    /// layer is in place.
    pub allow_sasl_layer: bool,
    /// The largest message accepted from either side.
    pub max_message_len: usize,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            start_tls: StartTlsMode::Deny,
            allow_sasl_layer: true,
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
    /// Start TLS, after writing every output before this one: with the server first when `upstream` (as a
    /// client), then with the client (as a server). Then call [`Relay::tls_started`].
    StartTls { upstream: bool },
    /// A SASL security layer protects the traffic from here on: the relay passes the bytes through unseen.
    SaslLayer,
    /// Close both connections.
    Close,
}

/// The kind of a request waiting for its responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// A bind that ends with a SASL security layer when it succeeds (SASL other than `EXTERNAL`, or the last
    /// Sicily step).
    LayeredBind,
    /// Any other bind.
    Bind,
    StartTls,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Framing and filtering messages.
    Messages,
    /// A bind that may install a security layer succeeded: the next bytes tell whether one is in place.
    AfterLayeredBind,
    /// Waiting for the server's StartTLS response, or for the driver to run the handshakes.
    StartingTls,
    /// Passing the bytes through.
    Opaque,
}

/// The sans-I/O relay between one client and one server.
#[derive(Debug)]
pub struct Relay<F> {
    filter: F,
    options: RelayOptions,
    client: ReceiveBuffer,
    server: ReceiveBuffer,
    pending: HashMap<u32, Pending>,
    mode: Mode,
    /// Why nothing more can be relayed, once the driver has what came before.
    failure: Option<ConnectorError>,
}

impl<F: MessageFilter> Relay<F> {
    pub fn new(filter: F, options: RelayOptions) -> Self {
        Self {
            filter,
            options,
            client: ReceiveBuffer::default(),
            server: ReceiveBuffer::default(),
            pending: HashMap::new(),
            mode: Mode::Messages,
            failure: None,
        }
    }

    pub fn filter(&self) -> &F {
        &self.filter
    }

    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    /// `true` once a SASL security layer hides the messages.
    pub fn is_opaque(&self) -> bool {
        self.mode == Mode::Opaque
    }

    /// Handles bytes read from the client. When a message cannot be relayed, what came before it is returned if there
    /// is any, and [`check`](Self::check) then fails.
    pub fn from_client(&mut self, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        self.receive(Direction::ClientToServer, bytes)
    }

    /// Handles bytes read from the server, as [`from_client`](Self::from_client) does.
    pub fn from_server(&mut self, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        self.receive(Direction::ServerToClient, bytes)
    }

    /// The driver ran the handshakes of [`Output::StartTls`]: messages flow again.
    pub fn tls_started(&mut self) -> ConnectorResult<()> {
        if self.mode != Mode::StartingTls {
            return Err(ConnectorError::InvalidState("TLS is not starting"));
        }
        // Sent in clear after the StartTLS response: it must not pass for something TLS carried.
        if !self.server.is_empty() {
            return Err(ConnectorError::protocol("the server sent data before TLS started"));
        }
        self.mode = Mode::Messages;
        Ok(())
    }

    /// Fails when a message could not be relayed: call it once the outputs of [`from_client`](Self::from_client) or
    /// [`from_server`](Self::from_server) are handled. The connections must then close.
    pub fn check(&mut self) -> ConnectorResult<()> {
        self.failure.take().map_or(Ok(()), Err)
    }

    fn receive(&mut self, direction: Direction, bytes: &[u8]) -> ConnectorResult<Vec<Output>> {
        self.check()?;
        let mut out = Vec::new();
        match self.relay(direction, bytes, &mut out) {
            Ok(()) => {}
            // No handshake starts over what must not be there.
            Err(error) if out.is_empty() || self.mode == Mode::StartingTls => return Err(error),
            Err(error) => self.failure = Some(error),
        }
        Ok(out)
    }

    fn relay(&mut self, direction: Direction, bytes: &[u8], out: &mut Vec<Output>) -> ConnectorResult<()> {
        if self.mode == Mode::Opaque {
            if !bytes.is_empty() {
                out.push(pass(direction, bytes.to_vec()));
            }
            return Ok(());
        }
        if self.mode == Mode::StartingTls && direction == Direction::ClientToServer && !bytes.is_empty() {
            return Err(ConnectorError::protocol("the client sent data before TLS started"));
        }
        self.buffer(direction).tail().extend_from_slice(bytes);
        loop {
            if self.mode == Mode::AfterLayeredBind {
                match self.buffer(direction).first() {
                    None => break,
                    // An LDAPMessage: no layer (the bind ran on TLS, or without integrity).
                    Some(0x30) => self.mode = Mode::Messages,
                    // A SASL buffer starts with its 4-byte length, whose first byte is 0 for any buffer under
                    // 16 MiB.
                    Some(_) => {
                        if !self.options.allow_sasl_layer {
                            return Err(ConnectorError::protocol(
                                "a SASL security layer hides the messages, and the relay does not pass them through",
                            ));
                        }
                        self.mode = Mode::Opaque;
                        out.push(Output::SaslLayer);
                        let rest = core::mem::take(self.buffer(direction).tail());
                        out.push(pass(direction, rest));
                        return Ok(());
                    }
                }
            }
            let max_message_len = self.options.max_message_len;
            let buffer = self.buffer(direction);
            let len = match message_len(buffer) {
                Ok(len) => len,
                Err(e) if e.is_incomplete() => break,
                Err(e) => return Err(ConnectorError::Decode(e)),
            };
            if len > max_message_len {
                return Err(ConnectorError::protocol(format!("message of {len} bytes")));
            }
            if buffer.len() < len {
                break;
            }
            let frame = buffer[..len].to_vec();
            buffer.consume(len);
            let message: LdapMessage = decode_exact(&frame).map_err(ConnectorError::Decode)?;
            match direction {
                Direction::ClientToServer => self.request(message, frame, out)?,
                Direction::ServerToClient => self.response(message, frame, out)?,
            }
            if out.last() == Some(&Output::Close) {
                return Ok(());
            }
            if self.mode == Mode::StartingTls {
                // Nothing else may come before TLS: the client waits for the StartTLS response.
                if !self.client.is_empty() {
                    return Err(ConnectorError::protocol("the client sent data before TLS started"));
                }
                // The server may still answer earlier requests, up to its StartTLS response.
                if direction == Direction::ClientToServer || matches!(out.last(), Some(Output::StartTls { .. })) {
                    break;
                }
            }
        }
        Ok(())
    }

    fn buffer(&mut self, direction: Direction) -> &mut ReceiveBuffer {
        match direction {
            Direction::ClientToServer => &mut self.client,
            Direction::ServerToClient => &mut self.server,
        }
    }

    fn request(&mut self, message: LdapMessage, frame: Vec<u8>, out: &mut Vec<Output>) -> ConnectorResult<()> {
        let verdict = self.filter.filter(Direction::ClientToServer, &message);
        let (message, bytes) = match verdict {
            Verdict::Forward => (message, frame),
            Verdict::Rewrite(rewritten) => {
                let bytes = encode_vec(&rewritten).map_err(ConnectorError::Encode)?;
                (rewritten, bytes)
            }
            Verdict::Deny(result) => {
                if let Some(op) = response_to(&message.protocol_op, result) {
                    out.push(to_client(&LdapMessage::new(message.message_id, op))?);
                }
                return Ok(());
            }
            Verdict::Drop => return Ok(()),
            Verdict::Disconnect => {
                out.push(Output::Close);
                return Ok(());
            }
        };
        let id = message.message_id;
        match &message.protocol_op {
            ProtocolOp::ExtendedRequest(request) if request.request_name == START_TLS_OID => {
                let binding = |pending: &Pending| matches!(pending, Pending::LayeredBind | Pending::Bind);
                match self.options.start_tls {
                    // RFC 4511 4.14.1. The response to the bind tells how to read what follows it.
                    StartTlsMode::Forward | StartTlsMode::Local if self.pending.values().any(binding) => {
                        let response = ExtendedResponse {
                            result: LdapResult::new(ResultCode::OPERATIONS_ERROR, "a bind is in progress"),
                            response_name: Some(START_TLS_OID.to_owned()),
                            response_value: None,
                        };
                        out.push(to_client(&LdapMessage::new(
                            id,
                            ProtocolOp::ExtendedResponse(response),
                        ))?);
                    }
                    StartTlsMode::Deny => {
                        let result = LdapResult::new(ResultCode::UNAVAILABLE, "StartTLS is not available");
                        let response = ExtendedResponse {
                            result,
                            response_name: Some(START_TLS_OID.to_owned()),
                            response_value: None,
                        };
                        out.push(to_client(&LdapMessage::new(
                            id,
                            ProtocolOp::ExtendedResponse(response),
                        ))?);
                    }
                    StartTlsMode::Forward => {
                        self.pending.insert(id, Pending::StartTls);
                        self.mode = Mode::StartingTls;
                        out.push(Output::ToServer(bytes));
                    }
                    StartTlsMode::Local => {
                        let response = ExtendedResponse {
                            result: LdapResult::success(),
                            response_name: Some(START_TLS_OID.to_owned()),
                            response_value: None,
                        };
                        out.push(to_client(&LdapMessage::new(
                            id,
                            ProtocolOp::ExtendedResponse(response),
                        ))?);
                        self.mode = Mode::StartingTls;
                        out.push(Output::StartTls { upstream: false });
                    }
                }
                return Ok(());
            }
            ProtocolOp::BindRequest(bind) => {
                let layered = match &bind.authentication {
                    Authentication::Sasl(sasl) => sasl.mechanism != EXTERNAL,
                    Authentication::SicilyResponse(_) => true,
                    _ => false,
                };
                self.pending
                    .insert(id, if layered { Pending::LayeredBind } else { Pending::Bind });
            }
            // The server answers an abandoned request no more. A bind or StartTLS cannot be abandoned (RFC 4511
            // 4.11): what its response changes still counts.
            ProtocolOp::AbandonRequest(abandon) => {
                if self.pending.get(&abandon.message_id) == Some(&Pending::Other) {
                    self.pending.remove(&abandon.message_id);
                }
            }
            ProtocolOp::UnbindRequest => {}
            _ => {
                self.pending.insert(id, Pending::Other);
            }
        }
        out.push(Output::ToServer(bytes));
        Ok(())
    }

    fn response(&mut self, message: LdapMessage, frame: Vec<u8>, out: &mut Vec<Output>) -> ConnectorResult<()> {
        let id = message.message_id;
        let final_response = !matches!(
            message.protocol_op,
            ProtocolOp::SearchResultEntry(_)
                | ProtocolOp::SearchResultReference(_)
                | ProtocolOp::IntermediateResponse(_)
        );
        let pending = if final_response {
            self.pending.remove(&id)
        } else {
            self.pending.get(&id).copied()
        };
        let succeeded = message.protocol_op.result().is_some_and(LdapResult::is_success);
        let verdict = self.filter.filter(Direction::ServerToClient, &message);
        // A refused StartTLS or bind still changes nothing on the wire, whatever the client is told.
        let delivered = match verdict {
            Verdict::Forward => {
                out.push(Output::ToClient(frame));
                true
            }
            Verdict::Rewrite(rewritten) => {
                out.push(to_client(&rewritten)?);
                true
            }
            Verdict::Deny(result) if final_response => {
                let mut denied = message;
                if let Some(slot) = result_mut(&mut denied.protocol_op) {
                    *slot = result;
                }
                out.push(to_client(&denied)?);
                false
            }
            Verdict::Deny(_) | Verdict::Drop => false,
            Verdict::Disconnect => {
                out.push(Output::Close);
                return Ok(());
            }
        };
        match pending {
            Some(Pending::StartTls) if final_response => {
                if succeeded {
                    if !delivered {
                        // The server runs TLS now; the client, told otherwise, would not.
                        out.push(Output::Close);
                        return Ok(());
                    }
                    out.push(Output::StartTls { upstream: true });
                } else {
                    self.mode = Mode::Messages;
                }
            }
            Some(Pending::LayeredBind) if final_response && succeeded => self.mode = Mode::AfterLayeredBind,
            _ => {}
        }
        Ok(())
    }
}

fn pass(direction: Direction, bytes: Vec<u8>) -> Output {
    match direction {
        Direction::ClientToServer => Output::ToServer(bytes),
        Direction::ServerToClient => Output::ToClient(bytes),
    }
}

fn to_client(message: &LdapMessage) -> ConnectorResult<Output> {
    Ok(Output::ToClient(encode_vec(message).map_err(ConnectorError::Encode)?))
}

/// The response that answers `request` with `result`; `None` for the requests without a response.
pub fn response_to(request: &ProtocolOp, result: LdapResult) -> Option<ProtocolOp> {
    Some(match request {
        ProtocolOp::BindRequest(_) => ProtocolOp::BindResponse(BindResponse {
            result,
            server_sasl_creds: None,
        }),
        ProtocolOp::SearchRequest(_) => ProtocolOp::SearchResultDone(result),
        ProtocolOp::ModifyRequest(_) => ProtocolOp::ModifyResponse(result),
        ProtocolOp::AddRequest(_) => ProtocolOp::AddResponse(result),
        ProtocolOp::DelRequest(_) => ProtocolOp::DelResponse(result),
        ProtocolOp::ModifyDnRequest(_) => ProtocolOp::ModifyDnResponse(result),
        ProtocolOp::CompareRequest(_) => ProtocolOp::CompareResponse(result),
        ProtocolOp::ExtendedRequest(request) => ProtocolOp::ExtendedResponse(ExtendedResponse {
            result,
            response_name: Some(request.request_name.clone()),
            response_value: None,
        }),
        _ => return None,
    })
}

/// Why a client cannot send `op` as an ordinary request and wait for its response: it has none, or it changes the
/// connection itself (a bind, StartTLS). `None` for the requests it can.
pub fn request_refusal(op: &ProtocolOp) -> Option<&'static str> {
    match op {
        ProtocolOp::BindRequest(_) => Some("a bind is not an ordinary request: use the client's bind"),
        ProtocolOp::UnbindRequest => Some("an unbind has no response: use the client's unbind"),
        ProtocolOp::AbandonRequest(_) => Some("an abandon has no response: use the client's abandon"),
        ProtocolOp::ExtendedRequest(request) if request.request_name == START_TLS_OID => {
            Some("StartTLS is not an ordinary request: it runs when the connection opens")
        }
        ProtocolOp::SearchRequest(_)
        | ProtocolOp::ModifyRequest(_)
        | ProtocolOp::AddRequest(_)
        | ProtocolOp::DelRequest(_)
        | ProtocolOp::ModifyDnRequest(_)
        | ProtocolOp::CompareRequest(_)
        | ProtocolOp::ExtendedRequest(_) => None,
        _ => Some("not a request"),
    }
}

/// The result of a response that has one (every final response), to change it.
pub fn result_mut(op: &mut ProtocolOp) -> Option<&mut LdapResult> {
    match op {
        ProtocolOp::BindResponse(response) => Some(&mut response.result),
        ProtocolOp::ExtendedResponse(response) => Some(&mut response.result),
        ProtocolOp::SearchResultDone(result)
        | ProtocolOp::ModifyResponse(result)
        | ProtocolOp::AddResponse(result)
        | ProtocolOp::DelResponse(result)
        | ProtocolOp::ModifyDnResponse(result)
        | ProtocolOp::CompareResponse(result) => Some(result),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::{
        BindRequest, DelRequest, ExtendedRequest, Filter, SaslCredentials, SearchRequest, SearchResultEntry,
        SearchScope,
    };

    use super::*;

    fn bytes(message: &LdapMessage) -> Vec<u8> {
        encode_vec(message).unwrap()
    }

    fn search(id: u32, base: &str) -> LdapMessage {
        LdapMessage::new(
            id,
            ProtocolOp::SearchRequest(SearchRequest::new(
                base,
                SearchScope::WholeSubtree,
                Filter::present("objectClass"),
            )),
        )
    }

    fn decode(output: &Output) -> LdapMessage {
        match output {
            Output::ToClient(bytes) | Output::ToServer(bytes) => decode_exact(bytes).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn allow_all(_: Direction, _: &LdapMessage) -> Verdict {
        Verdict::Forward
    }

    /// Many small messages at once, as a caller with a large read buffer gives them: each must not move the others.
    #[test]
    fn many_messages_in_one_read() {
        const COUNT: usize = 400_000;
        let abandon = bytes(&LdapMessage::new(
            2,
            ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: 1 }),
        ));
        let mut relay = forwarding();
        let started = std::time::Instant::now();
        let forwarded: usize = relay
            .from_client(&abandon.repeat(COUNT))
            .unwrap()
            .iter()
            .map(|output| match output {
                Output::ToServer(bytes) => bytes.len(),
                other => panic!("{other:?}"),
            })
            .sum();
        assert_eq!(forwarded, abandon.len() * COUNT);
        // Far less than a second; minutes when each message moves the rest.
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    fn forwarding() -> Relay<fn(Direction, &LdapMessage) -> Verdict> {
        Relay::new(
            allow_all,
            RelayOptions {
                start_tls: StartTlsMode::Forward,
                ..RelayOptions::default()
            },
        )
    }

    fn start_tls_answered(id: u32) -> Vec<u8> {
        bytes(&LdapMessage::new(
            id,
            ProtocolOp::ExtendedResponse(ExtendedResponse {
                result: LdapResult::success(),
                response_name: Some(START_TLS_OID.to_owned()),
                response_value: None,
            }),
        ))
    }

    /// The server's last answers and its StartTLS response in one read: all go through, then TLS starts.
    #[test]
    fn start_tls_response_behind_other_responses() {
        let mut relay = forwarding();
        relay.from_client(&bytes(&search(1, "DC=example,DC=com"))).unwrap();
        let start_tls = LdapMessage::new(2, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
        relay.from_client(&bytes(&start_tls)).unwrap();
        let mut answers = bytes(&LdapMessage::new(
            1,
            ProtocolOp::SearchResultDone(LdapResult::success()),
        ));
        answers.extend(start_tls_answered(2));
        let out = relay.from_server(&answers).unwrap();
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(out[2], Output::StartTls { upstream: true });
        relay.tls_started().unwrap();
    }

    /// A response injected in clear behind the StartTLS response does not come out as if TLS had carried it.
    #[test]
    fn clear_response_behind_the_start_tls_response() {
        let mut relay = forwarding();
        let start_tls = LdapMessage::new(2, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
        relay.from_client(&bytes(&start_tls)).unwrap();
        let mut answers = start_tls_answered(2);
        answers.extend(bytes(&LdapMessage::new(
            3,
            ProtocolOp::SearchResultDone(LdapResult::success()),
        )));
        relay.from_server(&answers).unwrap();
        assert!(relay.tls_started().is_err());
    }

    /// Only its final response answers StartTLS: until then, the client sends nothing.
    #[test]
    fn intermediate_response_to_start_tls() {
        let mut relay = forwarding();
        let start_tls = LdapMessage::new(1, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
        relay.from_client(&bytes(&start_tls)).unwrap();
        let intermediate = ironldap_pdu::IntermediateResponse {
            response_name: Some(String::from("1.2.3")),
            response_value: None,
        };
        let intermediate = LdapMessage::new(1, ProtocolOp::IntermediateResponse(intermediate));
        relay.from_server(&bytes(&intermediate)).unwrap();
        assert!(relay.from_client(&bytes(&search(2, ""))).is_err());
        let out = relay.from_server(&start_tls_answered(1)).unwrap();
        assert_eq!(out.last(), Some(&Output::StartTls { upstream: true }));
        relay.tls_started().unwrap();
    }

    /// StartTLS does not go out while a bind waits for its response, which tells what follows it.
    #[test]
    fn start_tls_behind_a_bind() {
        for start_tls in [StartTlsMode::Forward, StartTlsMode::Local] {
            let mut relay = Relay::new(
                allow_all,
                RelayOptions {
                    start_tls,
                    ..RelayOptions::default()
                },
            );
            let bind = LdapMessage::new(1, ProtocolOp::BindRequest(BindRequest::sasl("GSS-SPNEGO", None)));
            relay.from_client(&bytes(&bind)).unwrap();
            let ask = LdapMessage::new(2, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
            let out = relay.from_client(&bytes(&ask)).unwrap();
            let [Output::ToClient(refused)] = out.as_slice() else {
                panic!("{out:?}");
            };
            let refused: LdapMessage = decode_exact(refused).unwrap();
            assert_eq!(
                refused.protocol_op.result().map(|result| result.result_code),
                Some(ResultCode::OPERATIONS_ERROR)
            );
            let bound = ProtocolOp::BindResponse(BindResponse {
                result: LdapResult::success(),
                server_sasl_creds: None,
            });
            assert_eq!(relay.from_server(&bytes(&LdapMessage::new(1, bound))).unwrap().len(), 1);
            let wrapped = [0, 0, 0, 1, 9];
            assert_eq!(
                relay.from_client(&wrapped).unwrap(),
                [Output::SaslLayer, Output::ToServer(wrapped.to_vec())]
            );
        }
    }

    /// An abandoned request is forgotten, since no response will end it; a bind is not.
    #[test]
    fn abandoned_requests_are_forgotten() {
        let mut relay = Relay::new(allow_all, RelayOptions::default());
        let abandon = |id: u32, message_id: u32| {
            LdapMessage::new(
                id,
                ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id }),
            )
        };
        relay.from_client(&bytes(&search(1, "DC=example,DC=com"))).unwrap();
        relay.from_client(&bytes(&abandon(2, 1))).unwrap();
        assert!(relay.pending.is_empty());
        let bind = LdapMessage::new(3, ProtocolOp::BindRequest(BindRequest::sasl("GSS-SPNEGO", None)));
        relay.from_client(&bytes(&bind)).unwrap();
        relay.from_client(&bytes(&abandon(4, 3))).unwrap();
        assert_eq!(relay.pending.get(&3), Some(&Pending::LayeredBind));
    }

    #[test]
    fn forwards_the_same_bytes_across_reads() {
        let mut relay = Relay::new(allow_all, RelayOptions::default());
        let first = bytes(&search(1, "DC=example,DC=com"));
        let second = bytes(&LdapMessage::new(
            2,
            ProtocolOp::DelRequest(DelRequest {
                entry: String::from("CN=x"),
            }),
        ));
        let mut stream = first.clone();
        stream.extend_from_slice(&second);
        // Split in the middle of the second message.
        let (a, b) = stream.split_at(first.len() + 3);
        assert_eq!(relay.from_client(a).unwrap(), [Output::ToServer(first)]);
        assert_eq!(relay.from_client(b).unwrap(), [Output::ToServer(second)]);

        let entry = bytes(&LdapMessage::new(
            1,
            ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=x"),
                attributes: Vec::new(),
            }),
        ));
        assert_eq!(
            relay.from_server(&entry).unwrap(),
            [Output::ToServer(entry.clone()).swap()]
        );
    }

    impl Output {
        fn swap(self) -> Self {
            match self {
                Self::ToServer(b) => Self::ToClient(b),
                other => other,
            }
        }
    }

    #[test]
    fn denies_rewrites_and_drops() {
        let filter = |direction: Direction, message: &LdapMessage| match (&message.protocol_op, direction) {
            (ProtocolOp::DelRequest(_), _) => Verdict::Deny(LdapResult::new(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                "deletes are not allowed",
            )),
            (ProtocolOp::SearchRequest(request), _) if request.base_object.is_empty() => {
                let mut rewritten = search(message.message_id, "DC=example,DC=com");
                rewritten.controls.clone_from(&message.controls);
                Verdict::Rewrite(rewritten)
            }
            (ProtocolOp::SearchResultEntry(entry), _) if entry.object_name.contains("secret") => Verdict::Drop,
            (ProtocolOp::SearchResultDone(_), _) => {
                Verdict::Deny(LdapResult::new(ResultCode::SIZE_LIMIT_EXCEEDED, "trimmed"))
            }
            _ => Verdict::Forward,
        };
        let mut relay = Relay::new(filter, RelayOptions::default());

        let out = relay
            .from_client(&bytes(&LdapMessage::new(
                5,
                ProtocolOp::DelRequest(DelRequest {
                    entry: String::from("CN=x"),
                }),
            )))
            .unwrap();
        assert_eq!(out.len(), 1);
        let response = decode(&out[0]);
        assert!(matches!(&out[0], Output::ToClient(_)));
        assert_eq!(response.message_id, 5);
        let ProtocolOp::DelResponse(result) = response.protocol_op else {
            panic!("{response:?}")
        };
        assert_eq!(result.result_code, ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        let out = relay.from_client(&bytes(&search(6, ""))).unwrap();
        let ProtocolOp::SearchRequest(request) = decode(&out[0]).protocol_op else {
            panic!()
        };
        assert_eq!(request.base_object, "DC=example,DC=com");

        let entry = |name: &str| {
            bytes(&LdapMessage::new(
                6,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: String::from(name),
                    attributes: Vec::new(),
                }),
            ))
        };
        assert_eq!(relay.from_server(&entry("CN=secret")).unwrap(), []);
        assert_eq!(relay.from_server(&entry("CN=public")).unwrap().len(), 1);
        let done = bytes(&LdapMessage::new(
            6,
            ProtocolOp::SearchResultDone(LdapResult::success()),
        ));
        let out = relay.from_server(&done).unwrap();
        let ProtocolOp::SearchResultDone(result) = decode(&out[0]).protocol_op else {
            panic!()
        };
        assert_eq!(result.result_code, ResultCode::SIZE_LIMIT_EXCEEDED);
    }

    #[test]
    fn disconnects_and_rejects_garbage() {
        let mut relay = Relay::new(
            |_: Direction, _: &LdapMessage| Verdict::Disconnect,
            RelayOptions::default(),
        );
        assert_eq!(relay.from_client(&bytes(&search(1, ""))).unwrap(), [Output::Close]);

        let mut relay = Relay::new(allow_all, RelayOptions::default());
        assert!(relay.from_client(b"\x04\x00").is_err());
        let options = RelayOptions {
            max_message_len: 16,
            ..RelayOptions::default()
        };
        let mut relay = Relay::new(allow_all, options);
        assert!(relay.from_client(&bytes(&search(1, "DC=example,DC=com"))).is_err());
    }

    fn start_tls(id: u32) -> Vec<u8> {
        bytes(&LdapMessage::new(
            id,
            ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()),
        ))
    }

    fn start_tls_response(id: u32, result: LdapResult) -> Vec<u8> {
        bytes(&LdapMessage::new(
            id,
            ProtocolOp::ExtendedResponse(ExtendedResponse {
                result,
                response_name: Some(START_TLS_OID.to_owned()),
                response_value: None,
            }),
        ))
    }

    #[test]
    fn start_tls_modes() {
        // Forward: the server answers, then both handshakes.
        let options = |start_tls| RelayOptions {
            start_tls,
            ..RelayOptions::default()
        };
        let mut relay = Relay::new(allow_all, options(StartTlsMode::Forward));
        assert_eq!(
            relay.from_client(&start_tls(1)).unwrap(),
            [Output::ToServer(start_tls(1))]
        );
        // Nothing may come before TLS.
        let mut early = Relay::new(allow_all, options(StartTlsMode::Forward));
        let mut both = start_tls(1);
        both.extend_from_slice(&bytes(&search(2, "")));
        assert!(early.from_client(&both).is_err());

        let response = start_tls_response(1, LdapResult::success());
        assert_eq!(
            relay.from_server(&response).unwrap(),
            [Output::ToClient(response), Output::StartTls { upstream: true }]
        );
        relay.tls_started().unwrap();
        assert_eq!(relay.from_client(&bytes(&search(2, ""))).unwrap().len(), 1);

        // A refused StartTLS leaves the connection as it was.
        let mut relay = Relay::new(allow_all, options(StartTlsMode::Forward));
        relay.from_client(&start_tls(1)).unwrap();
        let refused = start_tls_response(1, LdapResult::new(ResultCode::UNAVAILABLE, "no"));
        assert_eq!(relay.from_server(&refused).unwrap(), [Output::ToClient(refused)]);
        assert!(relay.tls_started().is_err());
        assert_eq!(relay.from_client(&bytes(&search(2, ""))).unwrap().len(), 1);

        // Local: the relay answers.
        let mut relay = Relay::new(allow_all, options(StartTlsMode::Local));
        let out = relay.from_client(&start_tls(3)).unwrap();
        assert_eq!(out[1], Output::StartTls { upstream: false });
        let ProtocolOp::ExtendedResponse(response) = decode(&out[0]).protocol_op else {
            panic!()
        };
        assert!(response.result.is_success());

        // Deny: unavailable.
        let mut relay = Relay::new(allow_all, options(StartTlsMode::Deny));
        let out = relay.from_client(&start_tls(4)).unwrap();
        let ProtocolOp::ExtendedResponse(response) = decode(&out[0]).protocol_op else {
            panic!()
        };
        assert_eq!(response.result.result_code, ResultCode::UNAVAILABLE);
    }

    fn sasl_bind(id: u32) -> Vec<u8> {
        bytes(&LdapMessage::new(
            id,
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: String::new(),
                authentication: Authentication::Sasl(SaslCredentials {
                    mechanism: String::from("GSS-SPNEGO"),
                    credentials: Some(vec![1, 2, 3]),
                }),
            }),
        ))
    }

    fn bind_response(id: u32, result: LdapResult) -> Vec<u8> {
        bytes(&LdapMessage::new(
            id,
            ProtocolOp::BindResponse(BindResponse {
                result,
                server_sasl_creds: Some(vec![4, 5]),
            }),
        ))
    }

    #[test]
    fn sasl_layer_turns_opaque() {
        let mut relay = Relay::new(allow_all, RelayOptions::default());
        relay.from_client(&sasl_bind(1)).unwrap();
        relay
            .from_server(&bind_response(
                1,
                LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS, ""),
            ))
            .unwrap();
        relay.from_client(&sasl_bind(2)).unwrap();
        relay.from_server(&bind_response(2, LdapResult::success())).unwrap();
        // A wrapped buffer: passed through from now on, both ways.
        let wrapped = b"\0\0\0\x05abcde".to_vec();
        assert_eq!(
            relay.from_client(&wrapped).unwrap(),
            [Output::SaslLayer, Output::ToServer(wrapped.clone())]
        );
        assert!(relay.is_opaque());
        assert_eq!(relay.from_server(&wrapped).unwrap(), [Output::ToClient(wrapped)]);

        // Without a layer (on TLS), messages are still seen.
        let mut relay = Relay::new(allow_all, RelayOptions::default());
        relay.from_client(&sasl_bind(1)).unwrap();
        relay.from_server(&bind_response(1, LdapResult::success())).unwrap();
        assert_eq!(relay.from_client(&bytes(&search(2, ""))).unwrap().len(), 1);
        assert!(!relay.is_opaque());

        // Refused when the options say so.
        let options = RelayOptions {
            allow_sasl_layer: false,
            ..RelayOptions::default()
        };
        let mut relay = Relay::new(allow_all, options);
        relay.from_client(&sasl_bind(1)).unwrap();
        relay.from_server(&bind_response(1, LdapResult::success())).unwrap();
        assert!(relay.from_client(b"\0\0\0\x01x").is_err());
    }

    /// Random and mutated input from both sides, split at random points, through filters with every verdict:
    /// the relay must fail cleanly, never panic, and only ever emit whole messages while it sees them.
    #[test]
    fn survives_random_input() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let seeds = [
            bytes(&search(1, "DC=example,DC=com")),
            sasl_bind(2),
            bind_response(2, LdapResult::success()),
            start_tls(3),
            start_tls_response(3, LdapResult::success()),
            bytes(&LdapMessage::new(
                4,
                ProtocolOp::DelRequest(DelRequest {
                    entry: String::from("CN=x"),
                }),
            )),
        ];
        for _ in 0..20_000 {
            let verdict = (next() % 5) as u8;
            let filter = move |_: Direction, message: &LdapMessage| match verdict {
                0 => Verdict::Forward,
                1 => Verdict::Rewrite(message.clone()),
                2 => Verdict::Deny(LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "no")),
                3 => Verdict::Drop,
                _ => Verdict::Disconnect,
            };
            let start_tls = [StartTlsMode::Deny, StartTlsMode::Forward, StartTlsMode::Local][(next() % 3) as usize];
            let options = RelayOptions {
                start_tls,
                allow_sasl_layer: next() % 2 == 0,
                max_message_len: 1 << (next() % 12),
            };
            let mut relay = Relay::new(filter, options);
            for _ in 0..4 {
                let mut data = seeds[(next() % seeds.len() as u64) as usize].clone();
                for _ in 0..next() % 4 {
                    if data.is_empty() {
                        break;
                    }
                    let at = (next() % data.len() as u64) as usize;
                    match next() % 3 {
                        0 => data[at] = next() as u8,
                        1 => {
                            data.remove(at);
                        }
                        _ => data.insert(at, next() as u8),
                    }
                }
                let split = (next() % (data.len() as u64 + 1)) as usize;
                let from_client = next() % 2 == 0;
                for part in [&data[..split], &data[split..]] {
                    let result = if from_client {
                        relay.from_client(part)
                    } else {
                        relay.from_server(part)
                    };
                    let Ok(outputs) = result else {
                        break;
                    };
                    for output in outputs {
                        if let (Output::ToClient(b) | Output::ToServer(b), false) = (&output, relay.is_opaque()) {
                            assert!(decode_exact::<LdapMessage>(b).is_ok(), "{output:?}");
                        }
                    }
                    if relay.tls_started().is_err() {
                        continue;
                    }
                }
            }
        }
    }
}
