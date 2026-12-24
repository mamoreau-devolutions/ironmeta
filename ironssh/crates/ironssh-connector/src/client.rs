//! The client connection state machine.

use std::collections::{BTreeMap, VecDeque};

use ironssh_crypto::kex::KexOutput;
use ironssh_crypto::{EcdhExchange, HostKey, PacketOpener, PacketSealer, SessionKeys, Transcript};
use ironssh_pdu::kex::KEX_STRICT_C;
use ironssh_pdu::transport::SERVICE_USERAUTH;
use ironssh_pdu::userauth::KRB5_MECHANISM_OID;
use ironssh_pdu::{
    AuthMethod, ChannelClose, ChannelData, ChannelEof, ChannelFailure, ChannelOpen, ChannelOpenConfirmation,
    ChannelOpenFailure, ChannelOpenFailureReason, ChannelRequest, ChannelRequestKind, ChannelType, ChannelWindowAdjust,
    DecodeErrorKind, Disconnect, DisconnectReason, GlobalRequest, GlobalRequestKind, Identification, KexEcdhReply,
    KexInit, Message, NameList, PasswordAuth, Prompt, ServiceRequest, Size, Unimplemented, UserauthFailure,
    UserauthGssapiMic, UserauthGssapiResponse, UserauthGssapiToken, UserauthInfoRequest, UserauthInfoResponse,
    UserauthRequest, VersionLine, encode_vec, gssapi_mic_data, msg, read_version_line,
};
use zeroize::Zeroizing;

use crate::hostkeys;
use crate::negotiate::{NegotiatedAlgorithms, negotiate, wrong_guess};
use crate::packet::{Deferred, PacketLayer, take_front};
use crate::{AuthMethodKind, Config, ConnectorError, ConnectorResult, HostKeyPolicy, KnownHostStatus};

/// The window this client grants each channel, and the size it tops it back up to.
const LOCAL_WINDOW: u32 = 2 * 1024 * 1024;
/// The largest data packet this client accepts.
const LOCAL_MAX_PACKET: u32 = 32 * 1024;
/// Rounds of `keyboard-interactive` prompts answered before giving up on the method.
const MAX_INFO_REQUESTS: usize = 8;
/// How often a server may take a method and ask for more: past it, its answers are failures like others.
const MAX_PARTIAL_SUCCESSES: u32 = 8;
/// The longest server preamble (lines before its identification) accepted.
const MAX_PREAMBLE: usize = 64 * 1024;

/// A channel, by the number this client gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(pub u32);

/// Something that happened on the connection. `Debug` prints the sizes of tokens and channel data.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A key exchange finished; the first one comes before authentication starts.
    KeyExchangeDone,
    /// A message the server wants shown to the user before authentication. Those past 1 MiB in all are dropped.
    Banner(String),
    /// The user is authenticated: channels can be opened.
    Authenticated,
    /// With [`HostKeyPolicy::Ask`]: the server proved that it holds `key`. Nothing goes on until
    /// [`ClientConnector::accept_host_key`], or [`ClientConnector::reject_host_key`].
    HostKeyReceived {
        key: Box<HostKey>,
        status: KnownHostStatus,
        /// The line behind the status ([`KnownHosts::line_number`](crate::KnownHosts::line_number)).
        line: Option<usize>,
    },
    /// With [`Config::ask_password`]: the password is missing, or was refused. `attempt` is the number of this one, from 1.
    /// Answer with [`ClientConnector::provide_password`].
    PasswordRequest {
        attempt: usize,
    },
    /// With [`Config::ask_prompts`]: the prompts of `keyboard-interactive`, possibly none. Answer with
    /// [`ClientConnector::answer_prompts`].
    PromptRequest {
        name: String,
        instruction: String,
        prompts: Vec<Prompt>,
    },
    ChannelOpened(ChannelId),
    ChannelOpenFailed {
        channel: ChannelId,
        reason: ChannelOpenFailureReason,
        description: String,
    },
    ChannelData {
        channel: ChannelId,
        data: Vec<u8>,
    },
    /// Extended data, such as standard error (`data_type` 1).
    ChannelExtendedData {
        channel: ChannelId,
        data_type: u32,
        data: Vec<u8>,
    },
    ChannelEof(ChannelId),
    /// The server answered a channel request sent with `want_reply`.
    ChannelRequestResult {
        channel: ChannelId,
        success: bool,
    },
    ExitStatus {
        channel: ChannelId,
        status: u32,
    },
    ExitSignal {
        channel: ChannelId,
        signal: String,
        core_dumped: bool,
        message: String,
    },
    /// Both sides closed the channel; its number may be reused.
    ChannelClosed(ChannelId),
    /// `gssapi-with-mic` needs the next token of the client's GSS-API (Kerberos) context: run one
    /// `GSS_Init_sec_context` step with `server_token` (`None` for the first step) and answer with
    /// [`ClientConnector::gssapi_step`], or [`ClientConnector::gssapi_failed`] if the context fails.
    GssapiStep {
        server_token: Option<Vec<u8>>,
    },
    /// `publickey` with one of [`Credentials::external_keys`](crate::Credentials::external_keys) needs a
    /// signature: sign `data` with the private key of `public_key` (for a certificate, of the key it
    /// certifies) using `algorithm` (such as `ssh-ed25519` or `rsa-sha2-512`), and answer with
    /// [`ClientConnector::sign_response`], or [`ClientConnector::sign_failed`] to skip the key.
    SignRequest {
        public_key: Vec<u8>,
        algorithm: String,
        data: Vec<u8>,
    },
    /// The answer to a [`ClientConnector::global_request`], in the order the requests were sent. `data` holds
    /// request specific data, such as the bound port of `tcpip-forward` for port 0 (see [`bound_port`]).
    GlobalRequestResult {
        success: bool,
        data: Vec<u8>,
    },
    /// The server opened an `auth-agent@openssh.com` channel after [`AUTH_AGENT_REQUEST`] on a session: a
    /// program on the server wants the client's SSH agent. The channel is open; relay its data to and from an
    /// agent connection, and close it when done.
    AgentChannelOpened(ChannelId),
    /// The server opened an `x11` channel after an `x11-req` on a session: an X client on the server connected
    /// to the forwarded display. The channel is open; relay it to the local X server, replacing the fake
    /// authorization cookie sent in `x11-req` with the real one in the connection setup.
    X11ChannelOpened {
        channel: ChannelId,
        originator_address: String,
        originator_port: u32,
    },
    /// The server opened a `forwarded-tcpip` channel for a connection to a port it listens on for us (remote
    /// forwarding). The channel is open and its data comes as [`Event::ChannelData`].
    ForwardedChannelOpened {
        channel: ChannelId,
        connected_address: String,
        connected_port: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// The server opened a `forwarded-streamlocal@openssh.com` channel for a connection to a Unix socket it
    /// listens on for us ([`ClientConnector::streamlocal_forward`]). The channel is open.
    ForwardedStreamlocalOpened {
        channel: ChannelId,
        socket_path: String,
    },
    /// With [`Config::update_host_keys`]: every host key the server holds, as plain key blobs, each proven
    /// (the key exchange's by the exchange, the others by `hostkeys-prove-00@openssh.com`). Keys of types this
    /// crate does not support are left out. Record them as the server's keys (replacing the ones known for it),
    /// so a key the server rotates in is trusted before the old one goes.
    HostKeys {
        keys: Vec<Vec<u8>>,
    },
}

impl core::fmt::Debug for Event {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        ironssh_pdu::debug_variants!(
            self, f,
            {
                Self::ChannelData { channel, data } => f
                    .debug_struct("ChannelData")
                    .field("channel", channel)
                    .field("data", &Size(data))
                    .finish(),
                Self::ChannelExtendedData { channel, data_type, data } => f
                    .debug_struct("ChannelExtendedData")
                    .field("channel", channel)
                    .field("data_type", data_type)
                    .field("data", &Size(data))
                    .finish(),
                Self::GssapiStep { server_token } => f
                    .debug_struct("GssapiStep")
                    .field("server_token", &server_token.as_deref().map(Size))
                    .finish(),
            }
            unit: [KeyExchangeDone, Authenticated]
            tuple: [Banner, ChannelOpened, ChannelEof, ChannelClosed, AgentChannelOpened]
            fields: [
                HostKeyReceived { key, status, line },
                PasswordRequest { attempt },
                PromptRequest { name, instruction, prompts },
                ChannelOpenFailed { channel, reason, description },
                ChannelRequestResult { channel, success },
                ExitStatus { channel, status },
                ExitSignal { channel, signal, core_dumped, message },
                SignRequest { public_key, algorithm, data },
                GlobalRequestResult { success, data },
                X11ChannelOpened { channel, originator_address, originator_port },
                ForwardedChannelOpened {
                    channel, connected_address, connected_port, originator_address, originator_port,
                },
                ForwardedStreamlocalOpened { channel, socket_path },
                HostKeys { keys },
            ]
        )
    }
}

/// What a forwarding request asked the server to listen on.
#[derive(Debug)]
enum Forward {
    /// `tcpip-forward`: the port (0 for one the server picks).
    Port(u32),
    /// `streamlocal-forward@openssh.com`: the socket path.
    Socket(String),
}

/// A global request sent with `want_reply`, waiting for its answer.
#[derive(Debug)]
enum PendingGlobal {
    /// The application's; `Some` with what a forwarding request asked for.
    Application(Option<Forward>),
    /// Our `hostkeys-prove-00@openssh.com` for these keys (the key exchange's is first in `known`).
    HostKeysProve {
        known: Vec<Vec<u8>>,
        to_prove: Vec<HostKey>,
    },
}

/// The session channel request asking the server to forward agent connections (OpenSSH `PROTOCOL`, section
/// 2.8 of `PROTOCOL.agent`); send it with [`ClientConnector::channel_request`]. The server then opens
/// [`AUTH_AGENT_CHANNEL`] channels, reported as [`Event::AgentChannelOpened`].
pub const AUTH_AGENT_REQUEST: &str = "auth-agent-req@openssh.com";

/// The channel type of a forwarded agent connection.
pub const AUTH_AGENT_CHANNEL: &str = "auth-agent@openssh.com";

/// Where `gssapi-with-mic` stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GssapiPhase {
    /// The request is sent; the server's choice of mechanism is awaited.
    AwaitResponse,
    /// [`Event::GssapiStep`] is out; the application's answer is awaited.
    AwaitApplication,
    /// Our token is sent; the server's next token is awaited.
    AwaitServerToken,
    /// The MIC is sent; success or failure is awaited.
    MicSent,
}

enum KexState {
    /// No key exchange in progress.
    Idle,
    /// Our `KEXINIT` is sent, the server's is awaited.
    AwaitKexInit { ours: Vec<u8> },
    AwaitReply {
        ours: Vec<u8>,
        theirs: Vec<u8>,
        negotiated: NegotiatedAlgorithms,
        exchange: EcdhExchange,
        skip_next: bool,
    },
    /// The application decides on the host key.
    AwaitDecision {
        negotiated: NegotiatedAlgorithms,
        host_key: Box<HostKey>,
        output: KexOutput,
    },
    AwaitNewKeys {
        negotiated: NegotiatedAlgorithms,
        opener: PacketOpener,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthState {
    /// The first key exchange is still running.
    NotStarted,
    AwaitServiceAccept,
    /// A request is outstanding; `None` is the initial `none` request.
    Pending {
        method: Option<AuthMethodKind>,
        info_requests: usize,
    },
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelState {
    Opening,
    Open,
}

struct Channel {
    state: ChannelState,
    remote_id: u32,
    remote_window: u32,
    remote_max_packet: u32,
    local_window: u32,
    /// Bytes the application consumed that the server has not been granted again yet.
    consumed: u32,
    /// Data not sent yet for lack of window.
    pending: VecDeque<u8>,
    eof_requested: bool,
    eof_sent: bool,
    /// The application closed the channel: CLOSE goes out behind the queued data.
    close_requested: bool,
    close_sent: bool,
    eof_received: bool,
    /// An exit status or signal was reported: a command ends once.
    exit_reported: bool,
    /// Channel requests sent with `want_reply`, awaiting an answer, in order.
    outstanding_requests: usize,
}

/// What the banners of one login may take in all; the others are dropped.
const MAX_BANNERS: usize = 1 << 20;

/// A sans-I/O SSH client connection.
///
/// Feed it what the server sends with [`receive`](Self::receive), write what [`take_output`](Self::take_output)
/// returns to the server, and handle the [`Event`]s from [`poll_event`](Self::poll_event). Errors are fatal:
/// after one, drop the connection.
pub struct ClientConnector {
    config: Config,
    identification: Identification,
    server_identification: Option<String>,
    preamble_len: usize,
    input: Vec<u8>,
    output: Vec<u8>,
    /// The bytes of `output` that carry no channel data.
    control_len: usize,
    packets: PacketLayer,
    kex: KexState,
    /// Whether the first key exchange finished.
    initial_kex_done: bool,
    strict_kex: bool,
    /// The sequence number of the server's last `SSH_MSG_KEXINIT` (strict key exchange: 0 the first time).
    peer_kexinit_seq: u32,
    session_id: Option<Vec<u8>>,
    host_key: Option<HostKey>,
    negotiated: Option<NegotiatedAlgorithms>,
    server_sig_algs: Option<NameList>,
    /// Messages held back while a key exchange runs.
    deferred: Deferred,
    auth: AuthState,
    /// The methods that failed, once per attempt.
    tried_methods: Vec<AuthMethodKind>,
    /// Those not to try again.
    abandoned_methods: Vec<AuthMethodKind>,
    /// [`Event::PasswordRequest`] is out.
    awaits_password: bool,
    /// [`Event::PromptRequest`] is out: how many answers it takes.
    awaited_answers: Option<usize>,
    /// The next private key `publickey` tries.
    next_key: usize,
    /// The keys that the server took with a partial success.
    used_keys: Vec<usize>,
    partial_successes: u32,
    /// The method of the last partial success.
    last_success: Option<AuthMethodKind>,
    /// A `publickey` request for an external key, waiting for its signature.
    pending_signature: Option<UserauthRequest>,
    gssapi: Option<GssapiPhase>,
    /// Payload bytes sent and received since the last key exchange started.
    bytes_since_kex: u64,
    /// Global requests sent with `want_reply` and not answered yet, with the `tcpip-forward` port each asked
    /// for (`Some` only for those).
    pending_global: VecDeque<PendingGlobal>,
    /// The sequence numbers of those that went out, in the same order: the others wait for a key exchange.
    global_request_seqs: VecDeque<u32>,
    /// Whether the server's `hostkeys-00@openssh.com` was handled (only the first one is).
    host_keys_seen: bool,
    /// Ports the server listens on for us: `forwarded-tcpip` channels to other ports are refused.
    remote_forwards: Vec<u32>,
    /// Unix sockets the server listens on for us (`streamlocal-forward@openssh.com` accepted).
    remote_socket_forwards: Vec<String>,
    /// An `auth-agent-req@openssh.com` was sent: the server may open agent channels.
    agent_forwarding: bool,
    /// An `x11-req` was sent: the server may open `x11` channels.
    x11_forwarding: bool,
    /// The methods the server last said can continue.
    can_continue: NameList,
    channels: BTreeMap<u32, Channel>,
    next_channel: u32,
    events: VecDeque<Event>,
    /// What the banners of the server may still take.
    banner_room: usize,
}

impl core::fmt::Debug for ClientConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnector")
            .field("server_identification", &self.server_identification)
            .field("negotiated", &self.negotiated)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

fn is_kex_message(number: u8) -> bool {
    // Transport layer generic (except the service messages) and key exchange messages may be sent while a key
    // exchange runs (RFC 4253 section 7.1).
    matches!(number, 1..=4 | 20..=49)
}

/// Whether `payload` is a `SSH_MSG_GLOBAL_REQUEST` with `want_reply`.
fn is_global_request_to_answer(payload: &[u8]) -> bool {
    let Some((&msg::GLOBAL_REQUEST, rest)) = payload.split_first() else {
        return false;
    };
    let mut rest = ironssh_pdu::ReadCursor::new(rest);
    rest.read_string().is_ok() && rest.read_bool().unwrap_or(false)
}

impl ClientConnector {
    /// Starts a connection: the identification line and the first `KEXINIT` are ready to send right away.
    pub fn new(config: Config) -> ConnectorResult<Self> {
        let identification = Identification::new(config.software_version.clone());
        let mut connector = Self {
            config,
            identification,
            server_identification: None,
            preamble_len: 0,
            input: Vec::new(),
            output: Vec::new(),
            control_len: 0,
            packets: PacketLayer::new(),
            kex: KexState::Idle,
            initial_kex_done: false,
            strict_kex: false,
            peer_kexinit_seq: 0,
            session_id: None,
            host_key: None,
            negotiated: None,
            server_sig_algs: None,
            deferred: Deferred::default(),
            auth: AuthState::NotStarted,
            tried_methods: Vec::new(),
            abandoned_methods: Vec::new(),
            awaits_password: false,
            awaited_answers: None,
            next_key: 0,
            used_keys: Vec::new(),
            partial_successes: 0,
            last_success: None,
            pending_signature: None,
            gssapi: None,
            bytes_since_kex: 0,
            pending_global: VecDeque::new(),
            global_request_seqs: VecDeque::new(),
            host_keys_seen: false,
            remote_forwards: Vec::new(),
            remote_socket_forwards: Vec::new(),
            agent_forwarding: false,
            x11_forwarding: false,
            can_continue: NameList::new(),
            channels: BTreeMap::new(),
            next_channel: 0,
            events: VecDeque::new(),
            banner_room: MAX_BANNERS,
        };
        let line = encode_vec(&connector.identification)?;
        connector.output.extend_from_slice(&line);
        connector.start_kex()?;
        Ok(connector)
    }

    /// Sends a raw message payload as is, for fuzzing and protocol tests (held during a key exchange, like
    /// every other message). Nothing checks it: it may break the connection on purpose.
    pub fn send_raw_payload(&mut self, payload: &[u8]) -> ConnectorResult<()> {
        self.send_payload(payload.to_vec())
    }

    /// Bytes to write to the server.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.control_len = 0;
        core::mem::take(&mut self.output)
    }

    /// The bytes that [`take_output`](Self::take_output) would return besides channel data, most of them answers. Data
    /// waits for the server's window, but nothing holds the answers to a server that asks and does not read them: stop
    /// reading from it while too many are not written yet.
    pub fn control_output_len(&self) -> usize {
        self.control_len
    }

    pub fn has_output(&self) -> bool {
        !self.output.is_empty()
    }

    /// The bytes that [`take_output`](Self::take_output) would return. A server may open its windows as far as it likes:
    /// hold the writers back while much waits here or for the connection.
    pub fn output_len(&self) -> usize {
        self.output.len()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn is_authenticated(&self) -> bool {
        self.auth == AuthState::Done
    }

    /// The server's identification line, once received.
    pub fn server_identification(&self) -> Option<&str> {
        self.server_identification.as_deref()
    }

    /// The server's host key, once the first key exchange checked it.
    pub fn host_key(&self) -> Option<&HostKey> {
        self.host_key.as_ref()
    }

    /// The algorithms of the last key exchange.
    pub fn negotiated(&self) -> Option<&NegotiatedAlgorithms> {
        self.negotiated.as_ref()
    }

    /// The signature algorithms the server accepts for user authentication (`server-sig-algs`), if it said.
    pub fn server_sig_algs(&self) -> Option<&NameList> {
        self.server_sig_algs.as_ref()
    }

    /// The session identifier (the exchange hash of the first key exchange).
    pub fn session_id(&self) -> Option<&[u8]> {
        self.session_id.as_deref()
    }

    /// Processes bytes received from the server.
    pub fn receive(&mut self, data: &[u8]) -> ConnectorResult<()> {
        self.input.extend_from_slice(data);
        if self.server_identification.is_none() && !self.read_identification()? {
            return Ok(());
        }
        self.process_input()
    }

    fn process_input(&mut self) -> ConnectorResult<()> {
        let mut input = core::mem::take(&mut self.input);
        let mut rest = input.as_slice();
        let result: ConnectorResult<()> = (|| {
            // What follows the host key waits for the decision on it.
            while !matches!(self.kex, KexState::AwaitDecision { .. })
                && let Some((seq, payload)) = self.packets.receive(&mut rest)?
            {
                // Key exchange messages do not count, or a small limit would rekey after every exchange.
                if !is_kex_message(payload.first().copied().unwrap_or_default()) {
                    self.count_bytes(payload.len());
                }
                self.handle_packet(seq, &payload)?;
            }
            Ok(())
        })();
        // Once for all the packets: each time, what follows moves to the front.
        let used = input.len() - rest.len();
        input.drain(..used);
        self.input = input;
        result?;
        self.rekey_if_due()
    }

    fn count_bytes(&mut self, len: usize) {
        self.bytes_since_kex = self
            .bytes_since_kex
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    }

    /// Starts a rekey when [`Config::rekey_after_bytes`] have gone either way since the last one.
    fn rekey_if_due(&mut self) -> ConnectorResult<()> {
        let due = self
            .config
            .rekey_after_bytes
            .is_some_and(|limit| self.bytes_since_kex >= limit)
            || self.packets.keys_worn();
        if due && self.initial_kex_done && matches!(self.kex, KexState::Idle) {
            self.start_kex()?;
        }
        Ok(())
    }

    /// Payload bytes sent and received since the last key exchange started.
    pub fn bytes_since_kex(&self) -> u64 {
        self.bytes_since_kex
    }

    /// The configuration the connector was created with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Sends a `keepalive@openssh.com` global request asking for a reply: any answer (servers answer it
    /// with `SSH_MSG_REQUEST_FAILURE`) shows the connection is alive. The reply comes as
    /// [`Event::GlobalRequestResult`], in order with the other global requests.
    pub fn keepalive(&mut self) -> ConnectorResult<()> {
        self.global_request(
            GlobalRequestKind::Other {
                name: "keepalive@openssh.com".to_owned(),
                data: Vec::new(),
            },
            true,
        )
    }

    /// Starts a key exchange (rekeying), if none is running.
    pub fn rekey(&mut self) -> ConnectorResult<()> {
        if !self.initial_kex_done {
            return Err(ConnectorError::InvalidState {
                reason: "the first key exchange is not done",
            });
        }
        if matches!(self.kex, KexState::Idle) {
            self.start_kex()?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_DISCONNECT`. Close the connection once the output is written.
    pub fn disconnect(&mut self, description: &str) -> ConnectorResult<()> {
        self.send(&Message::Disconnect(Disconnect {
            reason_code: DisconnectReason::BY_APPLICATION,
            description: description.to_owned(),
            language_tag: String::new(),
        }))
    }

    fn read_identification(&mut self) -> ConnectorResult<bool> {
        loop {
            match read_version_line(&self.input) {
                Ok((line, consumed)) => {
                    let identification = match line {
                        VersionLine::Identification(identification) => Some(identification.to_line()),
                        VersionLine::Other(_) => None,
                    };
                    self.input.drain(..consumed);
                    self.preamble_len += consumed;
                    if let Some(line) = identification {
                        if !line.starts_with("SSH-2.0-") && !line.starts_with("SSH-1.99-") {
                            return Err(ConnectorError::protocol("the server does not speak SSH 2.0"));
                        }
                        self.server_identification = Some(line);
                        return Ok(true);
                    }
                    if self.preamble_len > MAX_PREAMBLE {
                        return Err(ConnectorError::protocol("no identification line from the server"));
                    }
                }
                Err(e) if matches!(e.kind, DecodeErrorKind::NotEnoughBytes { .. }) => {
                    if self.input.len() > MAX_PREAMBLE {
                        return Err(ConnectorError::protocol("no identification line from the server"));
                    }
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Sends a message now, or holds it back until the running key exchange ends.
    fn send(&mut self, message: &Message) -> ConnectorResult<()> {
        self.send_payload(encode_vec(message)?)
    }

    pub(crate) fn send_payload(&mut self, payload: Vec<u8>) -> ConnectorResult<()> {
        let number = payload.first().copied().unwrap_or_default();
        if !matches!(self.kex, KexState::Idle) && !is_kex_message(number) {
            return self.deferred.push(payload);
        }
        self.transmit(&payload)?;
        self.rekey_if_due()
    }

    /// Sends a message, whatever the state.
    fn transmit(&mut self, payload: &[u8]) -> ConnectorResult<()> {
        if !is_kex_message(payload.first().copied().unwrap_or_default()) {
            self.count_bytes(payload.len());
        }
        if is_global_request_to_answer(payload) {
            self.global_request_seqs.push_back(self.packets.next_send_seq());
        }
        let before = self.output.len();
        self.packets.send(payload, &mut self.output)?;
        if !matches!(payload.first(), Some(&(msg::CHANNEL_DATA | msg::CHANNEL_EXTENDED_DATA))) {
            self.control_len += self.output.len() - before;
        }
        Ok(())
    }

    /// The configured host key algorithms; with a `known_hosts` policy, those whose key type is listed for the
    /// host come first, so the server presents a key the client can check (as OpenSSH does).
    fn host_key_algorithms(&self) -> Vec<String> {
        let mut algorithms = self.config.algorithms.host_key.clone();
        if let Some((known_hosts, name)) = self.config.host_key_policy.lookup() {
            let types = known_hosts.key_types(&name);
            // A stable sort keeps the configured order within each group.
            algorithms.sort_by_key(|algorithm| {
                !types
                    .iter()
                    .any(|t| t == crate::known_hosts::key_type_of_algorithm(algorithm))
            });
            // A CA trusted for the host: ask for a certificate first, as OpenSSH does. Certificate algorithms
            // the configuration lists already are kept, moved first; otherwise all of them are added.
            if known_hosts.has_cert_authority(&name) {
                let is_certificate =
                    |name: &String| ironssh_crypto::host_key::HOST_CERT_ALGORITHMS.contains(&name.as_str());
                if algorithms.iter().any(is_certificate) {
                    algorithms.sort_by_key(|name| !is_certificate(name));
                } else {
                    algorithms = ironssh_crypto::host_key::HOST_CERT_ALGORITHMS
                        .iter()
                        .map(|&name| name.to_owned())
                        .chain(algorithms)
                        .collect();
                }
            }
        }
        algorithms
    }

    fn client_kexinit(&self) -> ConnectorResult<KexInit> {
        let mut cookie = [0u8; 16];
        getrandom::fill(&mut cookie)
            .map_err(|e| ConnectorError::Crypto(ironssh_crypto::CryptoError::Random { reason: e.to_string() }))?;
        let algorithms = &self.config.algorithms;
        let list = |names: &[String]| names.iter().map(String::as_str).collect::<NameList>();
        let kex = if self.initial_kex_done {
            // The extension markers are only sent in the first key exchange.
            list(&algorithms.kex)
        } else {
            algorithms.kex_list()
        };
        Ok(KexInit {
            cookie,
            kex_algorithms: kex,
            server_host_key_algorithms: self.host_key_algorithms().iter().map(String::as_str).collect(),
            encryption_algorithms_client_to_server: list(&algorithms.ciphers),
            encryption_algorithms_server_to_client: list(&algorithms.ciphers),
            mac_algorithms_client_to_server: list(&algorithms.macs),
            mac_algorithms_server_to_client: list(&algorithms.macs),
            compression_algorithms_client_to_server: algorithms.compression_list(),
            compression_algorithms_server_to_client: algorithms.compression_list(),
            languages_client_to_server: NameList::new(),
            languages_server_to_client: NameList::new(),
            first_kex_packet_follows: false,
            reserved: 0,
        })
    }

    fn start_kex(&mut self) -> ConnectorResult<()> {
        let kexinit = self.client_kexinit()?;
        let ours = encode_vec(&kexinit)?;
        self.packets.send(&ours, &mut self.output)?;
        self.kex = KexState::AwaitKexInit { ours };
        self.bytes_since_kex = 0;
        Ok(())
    }

    fn handle_packet(&mut self, seq: u32, payload: &[u8]) -> ConnectorResult<()> {
        let message = Message::decode_payload(payload)?;

        match &message {
            Message::Disconnect(m) => {
                return Err(ConnectorError::Disconnected {
                    reason: m.reason_code,
                    description: m.description.clone(),
                });
            }
            Message::Ignore(_) | Message::Debug(_) | Message::Unimplemented(_) => {
                // A strict key exchange tolerates nothing but the expected messages until the first NEWKEYS.
                if !self.initial_kex_done && self.strict_kex {
                    return Err(ConnectorError::protocol(
                        "unexpected message during a strict key exchange",
                    ));
                }
                // Some servers answer the global requests they do not know with this. They answer in order.
                if let Message::Unimplemented(m) = &message
                    && self.global_request_seqs.front() == Some(&m.sequence_number)
                {
                    return self.handle_global_result(false, Vec::new());
                }
                return Ok(());
            }
            Message::KexInit(_) | Message::KexMethod(_) | Message::NewKeys => {
                if matches!(message, Message::KexInit(_)) {
                    self.peer_kexinit_seq = seq;
                }
                return self.handle_kex(message, payload);
            }
            _ => {}
        }
        if !self.initial_kex_done {
            return Err(ConnectorError::protocol(format!(
                "message {} before the first key exchange ended",
                message.number()
            )));
        }
        match message {
            Message::ExtInfo(ext_info) => {
                if let Some(algs) = ext_info.server_sig_algs() {
                    self.server_sig_algs = Some(algs);
                }
                Ok(())
            }
            Message::ServiceAccept(_) => self.handle_service_accept(),
            Message::UserauthBanner(banner) => {
                // They come before the end of the login (RFC 4252 section 5.4), as many as the server likes. An empty one
                // counts too, for what it takes to keep it.
                let left = self.banner_room.checked_sub(banner.message.len().saturating_add(64));
                if let (false, Some(left)) = (self.is_authenticated(), left) {
                    self.banner_room = left;
                    self.events.push_back(Event::Banner(banner.message));
                }
                Ok(())
            }
            Message::UserauthFailure(failure) => self.handle_auth_failure(&failure),
            Message::UserauthSuccess => self.handle_auth_success(),
            Message::UserauthMethod(raw) => self.handle_auth_method(&raw),
            Message::GlobalRequest(GlobalRequest {
                request: GlobalRequestKind::Other { name, data },
                want_reply: false,
            }) if name == hostkeys::HOSTKEYS => self.handle_host_keys(&data),
            Message::GlobalRequest(request) => {
                if request.want_reply {
                    self.send(&Message::RequestFailure)?;
                }
                Ok(())
            }
            Message::ChannelOpen(open) => self.handle_channel_open(open),
            Message::ChannelOpenConfirmation(m) => {
                let channel = self.channel_mut(m.recipient_channel)?;
                if channel.state != ChannelState::Opening {
                    return Err(ConnectorError::protocol("channel confirmed twice"));
                }
                channel.state = ChannelState::Open;
                channel.remote_id = m.sender_channel;
                channel.remote_window = m.initial_window_size;
                channel.remote_max_packet = m.maximum_packet_size;
                self.events
                    .push_back(Event::ChannelOpened(ChannelId(m.recipient_channel)));
                Ok(())
            }
            Message::ChannelOpenFailure(m) => {
                if self.channel_mut(m.recipient_channel)?.state != ChannelState::Opening {
                    return Err(ConnectorError::protocol("open failure for an open channel"));
                }
                self.channels.remove(&m.recipient_channel);
                self.events.push_back(Event::ChannelOpenFailed {
                    channel: ChannelId(m.recipient_channel),
                    reason: m.reason_code,
                    description: m.description,
                });
                Ok(())
            }
            Message::ChannelWindowAdjust(m) => {
                let channel = self.open_channel_mut(m.recipient_channel)?;
                channel.remote_window = channel.remote_window.saturating_add(m.bytes_to_add);
                self.flush_channel(m.recipient_channel)
            }
            Message::ChannelData(m) => {
                self.consume_window(m.recipient_channel, m.data.len())?;
                // Without data it takes no window: nothing would limit what waits for the application.
                if !m.data.is_empty() {
                    self.events.push_back(Event::ChannelData {
                        channel: ChannelId(m.recipient_channel),
                        data: m.data,
                    });
                }
                Ok(())
            }
            Message::ChannelExtendedData(m) => {
                self.consume_window(m.recipient_channel, m.data.len())?;
                if !m.data.is_empty() {
                    self.events.push_back(Event::ChannelExtendedData {
                        channel: ChannelId(m.recipient_channel),
                        data_type: m.data_type_code,
                        data: m.data,
                    });
                }
                Ok(())
            }
            Message::ChannelEof(m) => {
                let channel = self.open_channel_mut(m.recipient_channel)?;
                if !core::mem::replace(&mut channel.eof_received, true) {
                    self.events.push_back(Event::ChannelEof(ChannelId(m.recipient_channel)));
                }
                Ok(())
            }
            Message::ChannelClose(m) => {
                let channel = self.open_channel_mut(m.recipient_channel)?;
                let (remote_id, close_sent) = (channel.remote_id, channel.close_sent);
                if !close_sent {
                    self.send(&Message::ChannelClose(ChannelClose {
                        recipient_channel: remote_id,
                    }))?;
                }
                self.channels.remove(&m.recipient_channel);
                self.events
                    .push_back(Event::ChannelClosed(ChannelId(m.recipient_channel)));
                Ok(())
            }
            Message::ChannelRequest(m) => self.handle_channel_request(m),
            Message::ChannelSuccess(m) => self.handle_request_result(m.recipient_channel, true),
            Message::ChannelFailure(m) => self.handle_request_result(m.recipient_channel, false),
            Message::RequestSuccess(m) => self.handle_global_result(true, m.data),
            Message::RequestFailure => self.handle_global_result(false, Vec::new()),
            Message::Unknown(_) => self.send(&Message::Unimplemented(Unimplemented { sequence_number: seq })),
            other => Err(ConnectorError::protocol(format!(
                "unexpected message {} from the server",
                other.number()
            ))),
        }
    }

    fn handle_kex(&mut self, message: Message, payload: &[u8]) -> ConnectorResult<()> {
        let state = core::mem::replace(&mut self.kex, KexState::Idle);
        match (state, message) {
            (KexState::Idle, Message::KexInit(theirs)) => {
                // The server starts a rekey: answer with ours.
                let ours = encode_vec(&self.client_kexinit()?)?;
                self.packets.send(&ours, &mut self.output)?;
                self.kex = KexState::AwaitKexInit { ours };
                self.bytes_since_kex = 0;
                self.handle_kex(Message::KexInit(theirs), payload)
            }
            (KexState::AwaitKexInit { ours }, Message::KexInit(server)) => {
                let client = Message::decode_payload(&ours)?;
                let Message::KexInit(client) = client else {
                    unreachable!("our own KEXINIT");
                };
                let mut negotiated = negotiate(&client, &server)?;
                if !self.initial_kex_done {
                    self.strict_kex = negotiated.strict_kex && client.kex_algorithms.contains(KEX_STRICT_C);
                    // Strict key exchange: the server's KEXINIT must be its very first packet.
                    if self.strict_kex && self.peer_kexinit_seq != 0 {
                        return Err(ConnectorError::protocol(
                            "strict key exchange: KEXINIT was not the first packet",
                        ));
                    }
                }
                // Announced in the first key exchange only, for all of them.
                negotiated.strict_kex = self.strict_kex;
                if let Some(earlier) = &self.negotiated {
                    negotiated.server_ext_info = earlier.server_ext_info;
                }
                // Every implemented method has the ECDH message shape.
                let exchange = EcdhExchange::generate(negotiated.kex)?;
                self.packets
                    .send(&encode_vec(&exchange.init_message())?, &mut self.output)?;
                let skip_next = wrong_guess(&server, &client);
                self.kex = KexState::AwaitReply {
                    ours,
                    theirs: payload.to_vec(),
                    negotiated,
                    exchange,
                    skip_next,
                };
                Ok(())
            }
            (
                KexState::AwaitReply {
                    ours,
                    theirs,
                    negotiated,
                    exchange,
                    skip_next: true,
                },
                Message::KexMethod(_),
            ) => {
                self.kex = KexState::AwaitReply {
                    ours,
                    theirs,
                    negotiated,
                    exchange,
                    skip_next: false,
                };
                Ok(())
            }
            (
                KexState::AwaitReply {
                    ours,
                    theirs,
                    negotiated,
                    exchange,
                    ..
                },
                Message::KexMethod(raw),
            ) => {
                let reply: KexEcdhReply = raw.decode_as()?;
                let server_identification = self.server_identification.clone().unwrap_or_default();
                let client_identification = self.identification.to_line();
                let transcript = Transcript {
                    client_identification: client_identification.as_bytes(),
                    server_identification: server_identification.as_bytes(),
                    client_kexinit: &ours,
                    server_kexinit: &theirs,
                };
                let (host_key, output) = exchange.client_finish(&transcript, &reply, &negotiated.host_key)?;
                if self.check_host_key(&host_key)? {
                    return self.accept_kex(negotiated, host_key, &output);
                }
                let (status, line) = self.known_host_status(&host_key);
                self.events.push_back(Event::HostKeyReceived {
                    key: Box::new(host_key.clone()),
                    status: status.unwrap_or(KnownHostStatus::Unknown),
                    line,
                });
                self.kex = KexState::AwaitDecision {
                    negotiated,
                    host_key: Box::new(host_key),
                    output,
                };
                Ok(())
            }
            (KexState::AwaitNewKeys { negotiated, opener }, Message::NewKeys) => {
                self.packets
                    .set_opener(opener, negotiated.compression_server_to_client, self.strict_kex);
                self.negotiated = Some(negotiated);
                let first = !self.initial_kex_done;
                self.initial_kex_done = true;
                for payload in self.deferred.take() {
                    self.transmit(&payload)?;
                }
                self.flush_channels()?;
                self.events.push_back(Event::KeyExchangeDone);
                if first {
                    self.auth = AuthState::AwaitServiceAccept;
                    self.send(&Message::ServiceRequest(ServiceRequest {
                        service_name: SERVICE_USERAUTH.to_owned(),
                    }))?;
                }
                Ok(())
            }
            (_, message) => Err(ConnectorError::protocol(format!(
                "unexpected key exchange message {}",
                message.number()
            ))),
        }
    }

    /// Derives the keys, once the host key is accepted, and starts sending with them.
    fn accept_kex(
        &mut self,
        negotiated: NegotiatedAlgorithms,
        host_key: HostKey,
        output: &KexOutput,
    ) -> ConnectorResult<()> {
        let session_id = self
            .session_id
            .get_or_insert_with(|| output.exchange_hash.clone())
            .clone();
        let keys = SessionKeys::derive(
            output,
            &session_id,
            negotiated.client_to_server.key_sizes(),
            negotiated.server_to_client.key_sizes(),
        );
        let sealer = PacketSealer::new(negotiated.client_to_server, &keys.client_to_server)?;
        let opener = PacketOpener::new(negotiated.server_to_client, &keys.server_to_client)?;
        self.packets.send(&encode_vec(&Message::NewKeys)?, &mut self.output)?;
        self.packets
            .set_sealer(sealer, negotiated.compression_client_to_server, self.strict_kex);
        if self.host_key.is_none() {
            self.host_key = Some(host_key);
        }
        self.kex = KexState::AwaitNewKeys { negotiated, opener };
        Ok(())
    }

    /// What the known hosts say of a key, with the line behind it.
    fn known_host_status(&self, host_key: &HostKey) -> (Option<KnownHostStatus>, Option<usize>) {
        self.config
            .host_key_policy
            .lookup()
            .map_or((None, None), |(known_hosts, name)| {
                (
                    Some(known_hosts.check(&name, host_key)),
                    known_hosts.line_number(&name, host_key),
                )
            })
    }

    fn host_key_rejected(&self, host_key: &HostKey) -> ConnectorError {
        let (status, line) = self.known_host_status(host_key);
        ConnectorError::HostKeyRejected {
            key: Box::new(host_key.clone()),
            status,
            line,
        }
    }

    /// Whether the key is accepted already; `false` leaves it to the application.
    fn check_host_key(&self, host_key: &HostKey) -> ConnectorResult<bool> {
        let accepted = match (&self.host_key, &self.config.host_key_policy) {
            // A rekey must not change the server's identity.
            (Some(known), _) => known.blob() == host_key.blob(),
            (None, HostKeyPolicy::Ask { .. }) => return Ok(false),
            (None, HostKeyPolicy::AcceptAny) => true,
            (None, HostKeyPolicy::KnownHosts { .. }) => {
                self.known_host_status(host_key).0 == Some(KnownHostStatus::Trusted)
            }
            (None, HostKeyPolicy::Sha256Fingerprints(allowed)) => allowed.contains(&host_key.fingerprint_sha256()),
        };
        if accepted {
            Ok(true)
        } else {
            Err(self.host_key_rejected(host_key))
        }
    }

    /// Answers [`Event::HostKeyReceived`]: goes on with the connection.
    pub fn accept_host_key(&mut self) -> ConnectorResult<()> {
        match core::mem::replace(&mut self.kex, KexState::Idle) {
            KexState::AwaitDecision {
                negotiated,
                host_key,
                output,
            } => {
                self.accept_kex(negotiated, *host_key, &output)?;
                self.process_input()
            }
            state => {
                self.kex = state;
                Err(ConnectorError::InvalidState {
                    reason: "no host key waits for a decision",
                })
            }
        }
    }

    /// Answers [`Event::HostKeyReceived`]: tells the server, and returns the error that ends the connection. Write the
    /// output, then close the connection.
    pub fn reject_host_key(&mut self) -> ConnectorError {
        let KexState::AwaitDecision { host_key, .. } = &self.kex else {
            return ConnectorError::InvalidState {
                reason: "no host key waits for a decision",
            };
        };
        let error = self.host_key_rejected(host_key);
        let sent = encode_vec(&Message::Disconnect(Disconnect {
            reason_code: DisconnectReason::HOST_KEY_NOT_VERIFIABLE,
            description: "the host key was refused".to_owned(),
            language_tag: String::new(),
        }))
        .map_err(ConnectorError::from)
        .and_then(|payload| self.packets.send(&payload, &mut self.output));
        sent.err().unwrap_or(error)
    }

    // ---- User authentication ----

    fn auth_request(&self, method: AuthMethod) -> Message {
        Message::UserauthRequest(UserauthRequest {
            user_name: self.config.credentials.username.clone(),
            service_name: ironssh_pdu::transport::SERVICE_CONNECTION.to_owned(),
            method,
        })
    }

    fn handle_service_accept(&mut self) -> ConnectorResult<()> {
        if self.auth != AuthState::AwaitServiceAccept {
            return Err(ConnectorError::protocol("unexpected SSH_MSG_SERVICE_ACCEPT"));
        }
        // Start with `none` to learn which methods the server accepts.
        self.auth = AuthState::Pending {
            method: None,
            info_requests: 0,
        };
        self.send(&self.auth_request(AuthMethod::None))
    }

    fn handle_auth_failure(&mut self, failure: &UserauthFailure) -> ConnectorResult<()> {
        let AuthState::Pending { method, .. } = self.auth else {
            return Err(ConnectorError::protocol("unexpected SSH_MSG_USERAUTH_FAILURE"));
        };
        if self.pending_signature.is_some() || self.awaits_password {
            // The request is not sent yet: there is nothing to refuse.
            return Err(ConnectorError::protocol("unexpected SSH_MSG_USERAUTH_FAILURE"));
        }
        self.gssapi = None;
        // The server did not wait for them.
        self.awaited_answers = None;
        match method {
            // The server took it, and wants more: what it refused before may do now, as in OpenSSH.
            Some(method) if failure.partial_success && self.partial_successes < MAX_PARTIAL_SUCCESSES => {
                self.partial_successes += 1;
                self.last_success = Some(method);
                self.tried_methods.clear();
                self.abandoned_methods.clear();
                if method == AuthMethodKind::PublicKey {
                    self.used_keys.push(self.next_key);
                }
                self.next_key = 0;
                self.skip_used_keys();
            }
            // Each key is a separate attempt: move on to the next one.
            Some(AuthMethodKind::PublicKey) => self.move_to_next_key(),
            Some(method) => self.tried_methods.push(method),
            None => {}
        }
        self.can_continue = failure.authentications_that_can_continue.clone();
        self.try_next_method(&failure.authentications_that_can_continue)
    }

    fn move_to_next_key(&mut self) {
        self.next_key += 1;
        self.skip_used_keys();
    }

    /// Past the keys that the server took already: none counts twice.
    fn skip_used_keys(&mut self) {
        while self.used_keys.contains(&self.next_key) {
            self.next_key += 1;
        }
    }

    fn try_next_method(&mut self, can_continue: &NameList) -> ConnectorResult<()> {
        let credentials = &self.config.credentials;
        let attempts = |method| self.tried_methods.iter().filter(|&&tried| tried == method).count();
        let usable = |&method: &AuthMethodKind| {
            can_continue.contains(method.name())
                && match method {
                    AuthMethodKind::PublicKey => {
                        self.next_key < credentials.private_keys.len() + credentials.external_keys.len()
                    }
                    AuthMethodKind::Password | AuthMethodKind::KeyboardInteractive => {
                        let asks = match method {
                            AuthMethodKind::Password => self.config.ask_password,
                            _ => self.config.ask_prompts,
                        };
                        !self.abandoned_methods.contains(&method)
                            && if asks {
                                attempts(method) < self.config.max_password_attempts
                            } else {
                                attempts(method) == 0 && credentials.password.is_some()
                            }
                    }
                    // The application runs the GSS-API context: listing the method is enough.
                    AuthMethodKind::GssapiWithMic => !self.tried_methods.contains(&method),
                }
        };
        // The method that the server took last comes after the others: it rarely wants the same one twice.
        let next = self
            .config
            .auth_methods
            .iter()
            .copied()
            .filter(|&method| Some(method) != self.last_success)
            .find(usable)
            .or_else(|| self.last_success.filter(usable));
        let Some(next) = next else {
            return Err(ConnectorError::AuthenticationFailed {
                methods_that_can_continue: can_continue.iter().map(str::to_owned).collect(),
            });
        };
        self.auth = AuthState::Pending {
            method: Some(next),
            info_requests: 0,
        };
        if next == AuthMethodKind::Password {
            let attempt = attempts(next) + 1;
            let password = credentials.password.as_deref().filter(|_| attempt == 1).cloned();
            return if let Some(password) = password {
                self.send_password(password)
            } else {
                self.awaits_password = true;
                self.events.push_back(Event::PasswordRequest { attempt });
                Ok(())
            };
        }
        let request = match next {
            AuthMethodKind::Password => return Ok(()),
            AuthMethodKind::KeyboardInteractive => self.auth_request(AuthMethod::KeyboardInteractive {
                language_tag: String::new(),
                submethods: String::new(),
            }),
            AuthMethodKind::PublicKey => match self.publickey_request()? {
                Some(request) => request,
                // An external key: the request goes out with its signature.
                None => return Ok(()),
            },
            AuthMethodKind::GssapiWithMic => {
                self.gssapi = Some(GssapiPhase::AwaitResponse);
                self.auth_request(AuthMethod::GssapiWithMic {
                    mechanisms: vec![KRB5_MECHANISM_OID.to_vec()],
                })
            }
        };
        self.send(&request)
    }

    fn send_password(&mut self, password: String) -> ConnectorResult<()> {
        self.send(&self.auth_request(AuthMethod::Password(PasswordAuth {
            password,
            new_password: None,
        })))
    }

    /// Answers [`Event::PasswordRequest`]. `None` gives the method up, and goes on with the next one, or fails when there is
    /// none.
    pub fn provide_password(&mut self, password: Option<Zeroizing<String>>) -> ConnectorResult<()> {
        if !core::mem::take(&mut self.awaits_password) {
            return Err(ConnectorError::InvalidState {
                reason: "no password was asked for",
            });
        }
        match password {
            Some(mut password) => self.send_password(core::mem::take(&mut *password)),
            None => self.abandon_method(AuthMethodKind::Password),
        }
    }

    /// Answers [`Event::PromptRequest`], with one answer per prompt. `None` gives the method up, and goes on with the next
    /// one, or fails when there is none. Ignored when the server ended the method in the meantime.
    pub fn answer_prompts(&mut self, answers: Option<Vec<Zeroizing<String>>>) -> ConnectorResult<()> {
        let Some(count) = self.awaited_answers else {
            return Ok(());
        };
        if answers.as_ref().is_some_and(|answers| answers.len() != count) {
            return Err(ConnectorError::InvalidState {
                reason: "each prompt takes one answer",
            });
        }
        self.awaited_answers = None;
        match answers {
            Some(answers) => {
                let responses = answers
                    .into_iter()
                    .map(|mut answer| core::mem::take(&mut *answer))
                    .collect();
                self.send_payload(encode_vec(&UserauthInfoResponse { responses })?)
            }
            None => self.abandon_method(AuthMethodKind::KeyboardInteractive),
        }
    }

    /// Goes on without the method: a new request abandons it (RFC 4252 section 5).
    fn abandon_method(&mut self, method: AuthMethodKind) -> ConnectorResult<()> {
        self.abandoned_methods.push(method);
        self.try_next_method(&self.can_continue.clone())
    }

    /// A signed `publickey` request with the current key ([RFC 4252] section 7). The key is offered with its
    /// signature right away, without asking first whether the server would accept it.
    ///
    /// [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-7
    ///
    /// For an external key the signature is asked for with [`Event::SignRequest`] and `None` is returned; the
    /// request is sent by [`Self::sign_response`].
    fn publickey_request(&mut self) -> ConnectorResult<Option<Message>> {
        let private_count = self.config.credentials.private_keys.len();
        if self.next_key >= private_count {
            let public_key = self.config.credentials.external_keys[self.next_key - private_count].clone();
            let key_type = ironssh_pdu::ReadCursor::new(&public_key)
                .read_utf8()
                .map_err(|e| ConnectorError::protocol(format!("external key blob: {e}")))?
                .to_owned();
            let suffix = ironssh_crypto::host_key::CERT_SUFFIX;
            let (plain_type, certificate) = match key_type.strip_suffix(suffix) {
                // Security keys: `sk-ssh-ed25519-cert-v01@openssh.com` certifies `sk-ssh-ed25519@openssh.com`.
                Some(plain) if plain.starts_with("sk-") => (format!("{plain}@openssh.com"), true),
                Some(plain) => (plain.to_owned(), true),
                None => (key_type, false),
            };
            let algorithm = if plain_type == "ssh-rsa" {
                match &self.server_sig_algs {
                    Some(algs) if algs.contains("rsa-sha2-512") => "rsa-sha2-512".to_owned(),
                    _ => "rsa-sha2-256".to_owned(),
                }
            } else {
                plain_type
            };
            let request = UserauthRequest {
                user_name: self.config.credentials.username.clone(),
                service_name: ironssh_pdu::transport::SERVICE_CONNECTION.to_owned(),
                method: AuthMethod::PublicKey {
                    algorithm: if certificate {
                        format!("{}{suffix}", algorithm.trim_end_matches("@openssh.com"))
                    } else {
                        algorithm.clone()
                    },
                    public_key: public_key.clone(),
                    signature: None,
                },
            };
            let data = request.signed_data(self.session_id.as_deref().unwrap_or_default())?;
            self.pending_signature = Some(request);
            self.events.push_back(Event::SignRequest {
                public_key,
                algorithm,
                data,
            });
            return Ok(None);
        }
        let key = &self.config.credentials.private_keys[self.next_key];
        let algorithm = key.signature_algorithm(self.server_sig_algs.as_ref());
        let mut request = UserauthRequest {
            user_name: self.config.credentials.username.clone(),
            service_name: ironssh_pdu::transport::SERVICE_CONNECTION.to_owned(),
            // With a certificate, the request names the certificate algorithm and carries the certificate;
            // the signature itself keeps the plain algorithm.
            method: AuthMethod::PublicKey {
                algorithm: key.userauth_algorithm(algorithm),
                public_key: key.userauth_public_key().to_vec(),
                signature: None,
            },
        };
        let session_id = self.session_id.as_deref().unwrap_or_default();
        let signature = key.sign(algorithm, &request.signed_data(session_id)?)?;
        if let AuthMethod::PublicKey { signature: slot, .. } = &mut request.method {
            *slot = Some(signature);
        }
        Ok(Some(Message::UserauthRequest(request)))
    }

    /// Answers [`Event::SignRequest`] with the signature blob (`string algorithm, string signature`, as an SSH
    /// agent returns it), and sends the `publickey` request.
    pub fn sign_response(&mut self, signature: Vec<u8>) -> ConnectorResult<()> {
        let Some(mut request) = self.pending_signature.take() else {
            return Err(ConnectorError::InvalidState {
                reason: "no signature was requested",
            });
        };
        if let AuthMethod::PublicKey { signature: slot, .. } = &mut request.method {
            *slot = Some(signature);
        }
        self.send(&Message::UserauthRequest(request))
    }

    /// Answers [`Event::SignRequest`] when the key cannot sign: moves on to the next key or method.
    pub fn sign_failed(&mut self) -> ConnectorResult<()> {
        if self.pending_signature.take().is_none() {
            return Err(ConnectorError::InvalidState {
                reason: "no signature was requested",
            });
        }
        self.move_to_next_key();
        let can_continue = self.can_continue.clone();
        self.try_next_method(&can_continue)
    }

    fn handle_auth_success(&mut self) -> ConnectorResult<()> {
        if !matches!(self.auth, AuthState::Pending { .. }) || self.pending_signature.is_some() || self.awaits_password {
            return Err(ConnectorError::protocol("unexpected SSH_MSG_USERAUTH_SUCCESS"));
        }
        self.auth = AuthState::Done;
        self.awaited_answers = None;
        // Delayed compression starts with the next packet either way.
        self.packets.authenticated();
        self.events.push_back(Event::Authenticated);
        Ok(())
    }

    fn handle_auth_method(&mut self, raw: &ironssh_pdu::RawMessage) -> ConnectorResult<()> {
        if self.awaits_password || self.awaited_answers.is_some() {
            return Err(ConnectorError::protocol(
                "a user authentication message while the application is asked",
            ));
        }
        match self.auth {
            AuthState::Pending {
                method: Some(AuthMethodKind::KeyboardInteractive),
                info_requests,
            } => {
                let request: UserauthInfoRequest = raw.decode_as()?;
                if info_requests >= MAX_INFO_REQUESTS {
                    // Give the method up, not the login.
                    return self.abandon_method(AuthMethodKind::KeyboardInteractive);
                }
                self.auth = AuthState::Pending {
                    method: Some(AuthMethodKind::KeyboardInteractive),
                    info_requests: info_requests + 1,
                };
                if self.config.ask_prompts {
                    self.awaited_answers = Some(request.prompts.len());
                    self.events.push_back(Event::PromptRequest {
                        name: request.name,
                        instruction: request.instruction,
                        prompts: request.prompts,
                    });
                    return Ok(());
                }
                let credentials = &self.config.credentials;
                let responses = request
                    .prompts
                    .iter()
                    .map(|prompt| {
                        if prompt.echo {
                            credentials.username.clone()
                        } else {
                            credentials.password.as_deref().cloned().unwrap_or_default()
                        }
                    })
                    .collect();
                self.send_payload(encode_vec(&UserauthInfoResponse { responses })?)
            }
            AuthState::Pending {
                method: Some(AuthMethodKind::Password),
                ..
            } => {
                // SSH_MSG_USERAUTH_PASSWD_CHANGEREQ: changing the password is not supported, try another method
                // among those the server listed.
                self.abandon_method(AuthMethodKind::Password)
            }
            AuthState::Pending {
                method: Some(AuthMethodKind::GssapiWithMic),
                ..
            } => self.handle_gssapi_message(raw),
            _ => Err(ConnectorError::protocol(format!(
                "unexpected user authentication message {}",
                raw.number
            ))),
        }
    }

    fn handle_gssapi_message(&mut self, raw: &ironssh_pdu::RawMessage) -> ConnectorResult<()> {
        match (raw.number, self.gssapi) {
            (msg::USERAUTH_GSSAPI_RESPONSE, Some(GssapiPhase::AwaitResponse)) => {
                let response: UserauthGssapiResponse = raw.decode_as()?;
                if response.mechanism != KRB5_MECHANISM_OID {
                    return Err(ConnectorError::protocol(
                        "the server chose a GSS-API mechanism not offered",
                    ));
                }
                self.gssapi = Some(GssapiPhase::AwaitApplication);
                self.events.push_back(Event::GssapiStep { server_token: None });
            }
            (msg::USERAUTH_GSSAPI_TOKEN, Some(GssapiPhase::AwaitServerToken)) => {
                let token: UserauthGssapiToken = raw.decode_as()?;
                self.gssapi = Some(GssapiPhase::AwaitApplication);
                self.events.push_back(Event::GssapiStep {
                    server_token: Some(token.token),
                });
            }
            // Diagnostics from the server's context; the failure that follows ends the method.
            (msg::USERAUTH_GSSAPI_ERROR | msg::USERAUTH_GSSAPI_ERRTOK, Some(_)) => {}
            _ => {
                return Err(ConnectorError::protocol(format!(
                    "unexpected gssapi-with-mic message {}",
                    raw.number
                )));
            }
        }
        Ok(())
    }

    /// The data to sign with `GSS_GetMIC` when the GSS-API context completes ([RFC 4462] section 3.5).
    ///
    /// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462#section-3.5
    pub fn gssapi_mic_data(&self) -> ConnectorResult<Vec<u8>> {
        let session_id = self.session_id.as_deref().ok_or(ConnectorError::InvalidState {
            reason: "no session identifier yet",
        })?;
        Ok(gssapi_mic_data(
            session_id,
            &self.config.credentials.username,
            ironssh_pdu::transport::SERVICE_CONNECTION,
        )?)
    }

    /// Answers [`Event::GssapiStep`]: `token` is the output of the context step (sent unless empty), and `mic`
    /// the MIC of [`gssapi_mic_data`](Self::gssapi_mic_data) once the context is complete (`None` while it
    /// needs another server token).
    pub fn gssapi_step(&mut self, token: Vec<u8>, mic: Option<Vec<u8>>) -> ConnectorResult<()> {
        if self.gssapi.is_none() {
            // The server ended the method in the meantime.
            return Ok(());
        }
        if self.gssapi != Some(GssapiPhase::AwaitApplication) {
            return Err(ConnectorError::InvalidState {
                reason: "no GSS-API step was requested",
            });
        }
        if !token.is_empty() {
            self.send_payload(encode_vec(&UserauthGssapiToken { token })?)?;
        }
        match mic {
            Some(mic) => {
                self.gssapi = Some(GssapiPhase::MicSent);
                self.send_payload(encode_vec(&UserauthGssapiMic { mic })?)
            }
            None => {
                self.gssapi = Some(GssapiPhase::AwaitServerToken);
                Ok(())
            }
        }
    }

    /// Abandons `gssapi-with-mic` after the application's context failed, and moves on to the next method.
    pub fn gssapi_failed(&mut self) -> ConnectorResult<()> {
        if self.gssapi.is_none() {
            // The server ended the method in the meantime, and another one was tried.
            return Ok(());
        }
        if self.gssapi != Some(GssapiPhase::AwaitApplication) {
            return Err(ConnectorError::InvalidState {
                reason: "no GSS-API step was requested",
            });
        }
        self.gssapi = None;
        self.tried_methods.push(AuthMethodKind::GssapiWithMic);
        // A new request abandons the method (RFC 4462 section 3.3).
        let can_continue = self.can_continue.clone();
        self.try_next_method(&can_continue)
    }

    // ---- Channels ----

    /// A free channel number. Numbers go up and are not reused: a handle on a closed channel (a late write or
    /// close) must not reach a newer one.
    fn new_channel_id(&mut self) -> Option<u32> {
        let id = (0..=u32::MAX)
            .map(|offset| self.next_channel.wrapping_add(offset))
            .find(|id| !self.channels.contains_key(id))?;
        self.next_channel = id.wrapping_add(1);
        Some(id)
    }

    fn channel_mut(&mut self, id: u32) -> ConnectorResult<&mut Channel> {
        self.channels
            .get_mut(&id)
            .ok_or_else(|| ConnectorError::protocol(format!("unknown channel {id}")))
    }

    fn open_channel_mut(&mut self, id: u32) -> ConnectorResult<&mut Channel> {
        let channel = self.channel_mut(id)?;
        if channel.state != ChannelState::Open {
            return Err(ConnectorError::protocol(format!("channel {id} is not open")));
        }
        Ok(channel)
    }

    fn user_channel(&mut self, id: ChannelId) -> ConnectorResult<&mut Channel> {
        match self.channels.get_mut(&id.0) {
            Some(channel) if channel.state == ChannelState::Open && !channel.close_requested => Ok(channel),
            _ => Err(ConnectorError::InvalidState {
                reason: "the channel is not open",
            }),
        }
    }

    fn consume_window(&mut self, id: u32, len: usize) -> ConnectorResult<()> {
        let channel = self.open_channel_mut(id)?;
        let len = u32::try_from(len).map_err(|_| ConnectorError::protocol("data too long"))?;
        if len > channel.local_window || len > LOCAL_MAX_PACKET {
            return Err(ConnectorError::protocol("the server overran the channel window"));
        }
        channel.local_window -= len;
        if channel.close_requested {
            // The window is not opened again: once it is full, the server may be waiting for us.
            return self.flush_channel(id);
        }
        if self.config.auto_window_adjust {
            self.credit(id, len)?;
        }
        Ok(())
    }

    /// Grants the server window again for `len` consumed bytes, in steps of half the window.
    fn credit(&mut self, id: u32, len: u32) -> ConnectorResult<()> {
        let Some(channel) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let outstanding = LOCAL_WINDOW - channel.local_window - channel.consumed;
        channel.consumed += len.min(outstanding);
        if channel.consumed >= LOCAL_WINDOW / 2 && channel.state == ChannelState::Open && !channel.close_requested {
            let bytes_to_add = core::mem::take(&mut channel.consumed);
            channel.local_window += bytes_to_add;
            let remote_id = channel.remote_id;
            self.send(&Message::ChannelWindowAdjust(ChannelWindowAdjust {
                recipient_channel: remote_id,
                bytes_to_add,
            }))?;
        }
        Ok(())
    }

    /// Flushes every channel's pending data, after a key exchange.
    fn flush_channels(&mut self) -> ConnectorResult<()> {
        let ids: Vec<u32> = self.channels.keys().copied().collect();
        for id in ids {
            self.flush_channel(id)?;
        }
        Ok(())
    }

    /// Sends as much pending data as the remote window allows, then a requested EOF and CLOSE.
    ///
    /// During a key exchange the data stays pending, so the application's writes keep their backpressure
    /// instead of piling up in the deferred messages; [`Self::flush_channels`] sends it after `NEWKEYS`.
    fn flush_channel(&mut self, id: u32) -> ConnectorResult<()> {
        loop {
            // A data packet can start a rekey (`rekey_after_bytes`): check before each one.
            if !matches!(self.kex, KexState::Idle) {
                return Ok(());
            }
            let Some(channel) = self.channels.get_mut(&id) else {
                return Ok(());
            };
            if channel.close_sent {
                return Ok(());
            }
            let remote_id = channel.remote_id;
            if channel.pending.is_empty() && channel.eof_requested && !channel.eof_sent {
                channel.eof_sent = true;
                self.send(&Message::ChannelEof(ChannelEof {
                    recipient_channel: remote_id,
                }))?;
                continue;
            }
            // A server that filled our window, which nobody empties any more, may never read the rest.
            if channel.close_requested && (channel.pending.is_empty() || channel.local_window == 0) {
                channel.close_sent = true;
                channel.pending.clear();
                return self.send(&Message::ChannelClose(ChannelClose {
                    recipient_channel: remote_id,
                }));
            }
            if channel.pending.is_empty() {
                return Ok(());
            }
            // Never more than the peer's maximum packet (0 read as 1, or the channel would stall) nor our own,
            // whatever window and maximum the peer advertises.
            let chunk = (channel
                .remote_window
                .min(channel.remote_max_packet.max(1))
                .min(LOCAL_MAX_PACKET) as usize)
                .min(channel.pending.len());
            if chunk == 0 {
                return Ok(());
            }
            let data = take_front(&mut channel.pending, chunk);
            channel.remote_window -= chunk as u32;
            self.send(&Message::ChannelData(ChannelData {
                recipient_channel: remote_id,
                data,
            }))?;
        }
    }

    fn handle_channel_request(&mut self, request: ChannelRequest) -> ConnectorResult<()> {
        let id = request.recipient_channel;
        let open = self.open_channel_mut(id)?;
        let (remote_id, close_sent) = (open.remote_id, open.close_sent);
        let is_exit = matches!(
            request.request,
            ChannelRequestKind::ExitStatus { .. } | ChannelRequestKind::ExitSignal { .. }
        );
        // Only the first: they take no window, so nothing would limit what waits for the application.
        let is_repeated = is_exit && core::mem::replace(&mut open.exit_reported, true);
        let channel = ChannelId(id);
        match request.request {
            _ if is_repeated => {}
            ChannelRequestKind::ExitStatus { exit_status } => {
                self.events.push_back(Event::ExitStatus {
                    channel,
                    status: exit_status,
                });
            }
            ChannelRequestKind::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                ..
            } => {
                self.events.push_back(Event::ExitSignal {
                    channel,
                    signal: signal_name,
                    core_dumped,
                    message: error_message,
                });
            }
            _ => {}
        }
        // Nothing more goes out on a channel once our CLOSE did (RFC 4254 section 5.3).
        if request.want_reply && !close_sent {
            self.send(&Message::ChannelFailure(ChannelFailure {
                recipient_channel: remote_id,
            }))?;
        }
        Ok(())
    }

    fn handle_request_result(&mut self, id: u32, success: bool) -> ConnectorResult<()> {
        let channel = self.open_channel_mut(id)?;
        if channel.outstanding_requests == 0 {
            return Err(ConnectorError::protocol("channel request answer without a request"));
        }
        channel.outstanding_requests -= 1;
        self.events.push_back(Event::ChannelRequestResult {
            channel: ChannelId(id),
            success,
        });
        Ok(())
    }

    /// Opens a `session` channel. [`Event::ChannelOpened`] or [`Event::ChannelOpenFailed`] follows.
    pub fn open_session(&mut self) -> ConnectorResult<ChannelId> {
        self.open_channel(ChannelType::Session)
    }

    /// Opens a `direct-tcpip` channel ([RFC 4254] section 7.2, local port forwarding): the server connects to
    /// `host:port`, and the channel carries that connection's bytes. `originator` is the address and port of
    /// the client connection being forwarded. [`Event::ChannelOpened`] or [`Event::ChannelOpenFailed`]
    /// follows.
    ///
    /// [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-7.2
    pub fn open_direct_tcpip(
        &mut self,
        host: &str,
        port: u16,
        originator_address: &str,
        originator_port: u16,
    ) -> ConnectorResult<ChannelId> {
        self.open_channel(ChannelType::DirectTcpip {
            host_to_connect: host.to_owned(),
            port_to_connect: u32::from(port),
            originator_address: originator_address.to_owned(),
            originator_port: u32::from(originator_port),
        })
    }

    /// Opens a `direct-streamlocal@openssh.com` channel (OpenSSH `PROTOCOL` section 2.4, `ssh -L` to a
    /// socket): the server connects to its Unix socket `socket_path`, and the channel carries that
    /// connection's bytes. [`Event::ChannelOpened`] or [`Event::ChannelOpenFailed`] follows.
    pub fn open_direct_streamlocal(&mut self, socket_path: &str) -> ConnectorResult<ChannelId> {
        self.open_channel(ChannelType::DirectStreamlocal {
            socket_path: socket_path.to_owned(),
        })
    }

    /// Sends a global request ([RFC 4254] section 4); with `want_reply`, [`Event::GlobalRequestResult`]
    /// follows.
    ///
    /// [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-4
    pub fn global_request(&mut self, request: GlobalRequestKind, want_reply: bool) -> ConnectorResult<()> {
        if !self.is_authenticated() {
            return Err(ConnectorError::InvalidState {
                reason: "not authenticated",
            });
        }
        if want_reply {
            let forward = match &request {
                GlobalRequestKind::TcpipForward { port_to_bind, .. } => Some(Forward::Port(*port_to_bind)),
                GlobalRequestKind::StreamlocalForward { socket_path } => Some(Forward::Socket(socket_path.clone())),
                _ => None,
            };
            self.pending_global.push_back(PendingGlobal::Application(forward));
        } else {
            // No answer will tell: the server may open its channels from now on.
            match &request {
                GlobalRequestKind::TcpipForward { port_to_bind, .. } => self.remote_forwards.push(*port_to_bind),
                GlobalRequestKind::StreamlocalForward { socket_path } => {
                    self.remote_socket_forwards.push(socket_path.clone());
                }
                _ => {}
            }
        }
        match &request {
            GlobalRequestKind::CancelTcpipForward { port_to_bind, .. } => {
                // One of them: another address may be forwarded on the same port.
                if let Some(index) = self.remote_forwards.iter().position(|port| port == port_to_bind) {
                    self.remote_forwards.remove(index);
                } else {
                    self.cancel_pending(|forward| matches!(forward, Forward::Port(port) if port == port_to_bind));
                }
            }
            GlobalRequestKind::CancelStreamlocalForward { socket_path } => {
                self.remote_socket_forwards.retain(|path| path != socket_path);
                self.cancel_pending(|forward| matches!(forward, Forward::Socket(path) if path == socket_path));
            }
            _ => {}
        }
        self.send(&Message::GlobalRequest(GlobalRequest { want_reply, request }))
    }

    /// Forgets a forward requested and cancelled before its answer, which would otherwise allow its channels.
    fn cancel_pending(&mut self, cancelled: impl Fn(&Forward) -> bool) {
        let pending = self.pending_global.iter_mut().find_map(|pending| match pending {
            PendingGlobal::Application(forward) if forward.as_ref().is_some_and(&cancelled) => Some(forward),
            _ => None,
        });
        if let Some(forward) = pending {
            *forward = None;
        }
    }

    /// Asks the server to listen on `address:port` (port 0 lets it choose) and open a `forwarded-tcpip` channel
    /// for each connection ([RFC 4254] section 7.1, remote port forwarding). [`Event::GlobalRequestResult`]
    /// follows; for port 0 its data holds the bound port (see [`bound_port`]).
    ///
    /// [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-7.1
    pub fn tcpip_forward(&mut self, address: &str, port: u32) -> ConnectorResult<()> {
        self.global_request(
            GlobalRequestKind::TcpipForward {
                address_to_bind: address.to_owned(),
                port_to_bind: port,
            },
            true,
        )
    }

    /// Asks the server to listen on its Unix socket `socket_path` and open a
    /// `forwarded-streamlocal@openssh.com` channel for each connection (remote forwarding of a socket, as
    /// `ssh -R /path/on/server:...`). [`Event::GlobalRequestResult`] follows, then an
    /// [`Event::ForwardedStreamlocalOpened`] per connection.
    pub fn streamlocal_forward(&mut self, socket_path: &str) -> ConnectorResult<()> {
        self.global_request(
            GlobalRequestKind::StreamlocalForward {
                socket_path: socket_path.to_owned(),
            },
            true,
        )
    }

    fn handle_global_result(&mut self, success: bool, data: Vec<u8>) -> ConnectorResult<()> {
        self.global_request_seqs.pop_front();
        let forward = match self.pending_global.pop_front() {
            Some(PendingGlobal::Application(forward)) => forward,
            Some(PendingGlobal::HostKeysProve { known, to_prove }) => {
                if success {
                    self.check_host_key_proofs(known, &to_prove, &data);
                }
                return Ok(());
            }
            None => return Err(ConnectorError::protocol("global request answer without a request")),
        };
        match forward {
            Some(Forward::Port(port)) if success => {
                let port = if port == 0 {
                    bound_port(&data).unwrap_or(0)
                } else {
                    port
                };
                self.remote_forwards.push(port);
            }
            Some(Forward::Socket(path)) if success => self.remote_socket_forwards.push(path),
            _ => {}
        }
        self.events.push_back(Event::GlobalRequestResult { success, data });
        Ok(())
    }

    /// The server's `hostkeys-00@openssh.com`: keys besides the key exchange's are sent for proof. A list that
    /// does not parse is ignored, like keys of unsupported types and certificates.
    fn handle_host_keys(&mut self, data: &[u8]) -> ConnectorResult<()> {
        if !self.config.update_host_keys || self.host_keys_seen || !self.is_authenticated() {
            return Ok(());
        }
        self.host_keys_seen = true;
        let Some(current) = self.host_key.as_ref().map(|key| key.public_key_blob().to_vec()) else {
            return Ok(());
        };
        let Ok(blobs) = hostkeys::decode_strings(data) else {
            return Ok(());
        };
        let known = vec![current];
        let mut to_prove: Vec<HostKey> = Vec::new();
        for blob in blobs {
            if known.contains(&blob) || to_prove.iter().any(|key| key.blob() == blob.as_slice()) {
                continue;
            }
            match HostKey::parse(&blob) {
                Ok(key) if key.certificate().is_none() => to_prove.push(key),
                _ => {}
            }
        }
        if to_prove.is_empty() {
            self.events.push_back(Event::HostKeys { keys: known });
            return Ok(());
        }
        let blobs: Vec<&[u8]> = to_prove.iter().map(HostKey::blob).collect();
        let request = GlobalRequestKind::Other {
            name: hostkeys::HOSTKEYS_PROVE.to_owned(),
            data: hostkeys::encode_strings(&blobs)?,
        };
        self.pending_global
            .push_back(PendingGlobal::HostKeysProve { known, to_prove });
        self.send(&Message::GlobalRequest(GlobalRequest {
            want_reply: true,
            request,
        }))
    }

    /// The proofs, one signature per key in order; any that fails discards the whole list, as OpenSSH does.
    fn check_host_key_proofs(&mut self, mut known: Vec<Vec<u8>>, to_prove: &[HostKey], data: &[u8]) {
        let session_id = self.session_id.clone().unwrap_or_default();
        let Ok(signatures) = hostkeys::decode_strings(data) else {
            return;
        };
        if signatures.len() != to_prove.len() {
            return;
        }
        for (key, signature) in to_prove.iter().zip(&signatures) {
            if hostkeys::verify_proof(key, &session_id, signature).is_err() {
                return;
            }
            known.push(key.blob().to_vec());
        }
        self.events.push_back(Event::HostKeys { keys: known });
    }

    fn handle_channel_open(&mut self, open: ChannelOpen) -> ConnectorResult<()> {
        let refuse = |reason_code, description: &str| {
            Message::ChannelOpenFailure(ChannelOpenFailure {
                recipient_channel: open.sender_channel,
                reason_code,
                description: description.to_owned(),
                language_tag: String::new(),
            })
        };
        if self.channels.len() >= self.config.max_channels {
            return self.send(&refuse(
                ChannelOpenFailureReason::RESOURCE_SHORTAGE,
                "too many channels",
            ));
        }
        let event: Box<dyn FnOnce(ChannelId) -> Event> = match open.channel_type.clone() {
            ChannelType::ForwardedTcpip {
                connected_address,
                connected_port,
                originator_address,
                originator_port,
            } => {
                if !self.remote_forwards.contains(&connected_port) {
                    return self.send(&refuse(
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "no forwarding was requested for this port",
                    ));
                }
                Box::new(move |channel| Event::ForwardedChannelOpened {
                    channel,
                    connected_address,
                    connected_port,
                    originator_address,
                    originator_port,
                })
            }
            ChannelType::ForwardedStreamlocal { socket_path } => {
                if !self.remote_socket_forwards.contains(&socket_path) {
                    return self.send(&refuse(
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "no forwarding was requested for this socket",
                    ));
                }
                Box::new(move |channel| Event::ForwardedStreamlocalOpened { channel, socket_path })
            }
            ChannelType::X11 {
                originator_address,
                originator_port,
            } => {
                if !self.x11_forwarding {
                    return self.send(&refuse(
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "X11 forwarding was not requested",
                    ));
                }
                Box::new(move |channel| Event::X11ChannelOpened {
                    channel,
                    originator_address,
                    originator_port,
                })
            }
            ChannelType::Other { name, .. } if name == AUTH_AGENT_CHANNEL => {
                if !self.agent_forwarding {
                    return self.send(&refuse(
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "agent forwarding was not requested",
                    ));
                }
                Box::new(Event::AgentChannelOpened)
            }
            _ => {
                return self.send(&refuse(
                    ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                    "channels from the server are not accepted",
                ));
            }
        };
        let Some(id) = self.new_channel_id() else {
            return self.send(&refuse(
                ChannelOpenFailureReason::RESOURCE_SHORTAGE,
                "no channel number left",
            ));
        };
        self.channels.insert(
            id,
            Channel {
                state: ChannelState::Open,
                remote_id: open.sender_channel,
                remote_window: open.initial_window_size,
                remote_max_packet: open.maximum_packet_size,
                local_window: LOCAL_WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
                eof_requested: false,
                eof_sent: false,
                close_requested: false,
                close_sent: false,
                eof_received: false,
                exit_reported: false,
                outstanding_requests: 0,
            },
        );
        self.send(&Message::ChannelOpenConfirmation(ChannelOpenConfirmation {
            recipient_channel: open.sender_channel,
            sender_channel: id,
            initial_window_size: LOCAL_WINDOW,
            maximum_packet_size: LOCAL_MAX_PACKET,
            data: Vec::new(),
        }))?;
        self.events.push_back(event(ChannelId(id)));
        Ok(())
    }

    /// Opens a channel of any type. [`Event::ChannelOpened`] or [`Event::ChannelOpenFailed`] follows.
    pub fn open_channel(&mut self, channel_type: ChannelType) -> ConnectorResult<ChannelId> {
        if !self.is_authenticated() {
            return Err(ConnectorError::InvalidState {
                reason: "not authenticated",
            });
        }
        let id = self.new_channel_id().ok_or(ConnectorError::InvalidState {
            reason: "no channel number left",
        })?;
        self.channels.insert(
            id,
            Channel {
                state: ChannelState::Opening,
                remote_id: 0,
                remote_window: 0,
                remote_max_packet: 0,
                local_window: LOCAL_WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
                eof_requested: false,
                eof_sent: false,
                close_requested: false,
                close_sent: false,
                eof_received: false,
                exit_reported: false,
                outstanding_requests: 0,
            },
        );
        self.send(&Message::ChannelOpen(ChannelOpen {
            sender_channel: id,
            initial_window_size: LOCAL_WINDOW,
            maximum_packet_size: LOCAL_MAX_PACKET,
            channel_type,
        }))?;
        Ok(ChannelId(id))
    }

    /// Sends a channel request; with `want_reply`, [`Event::ChannelRequestResult`] follows.
    pub fn channel_request(
        &mut self,
        id: ChannelId,
        request: ChannelRequestKind,
        want_reply: bool,
    ) -> ConnectorResult<()> {
        let channel = self.user_channel(id)?;
        if want_reply {
            channel.outstanding_requests += 1;
        }
        let remote_id = channel.remote_id;
        if matches!(request, ChannelRequestKind::X11 { .. }) {
            self.x11_forwarding = true;
        }
        if request.name() == AUTH_AGENT_REQUEST {
            self.agent_forwarding = true;
        }
        self.send(&Message::ChannelRequest(ChannelRequest {
            recipient_channel: remote_id,
            want_reply,
            request,
        }))
    }

    /// Runs `command` on a session channel (`exec` with `want_reply`).
    pub fn exec(&mut self, id: ChannelId, command: &str) -> ConnectorResult<()> {
        self.channel_request(
            id,
            ChannelRequestKind::Exec {
                command: command.to_owned(),
            },
            true,
        )
    }

    /// Queues data for the channel; it goes out as the server's window allows.
    pub fn send_data(&mut self, id: ChannelId, data: &[u8]) -> ConnectorResult<()> {
        let channel = self.user_channel(id)?;
        if channel.eof_requested {
            return Err(ConnectorError::InvalidState {
                reason: "EOF already sent on the channel",
            });
        }
        channel.pending.extend(data);
        self.flush_channel(id.0)
    }

    /// Sends EOF once the queued data is out.
    pub fn send_eof(&mut self, id: ChannelId) -> ConnectorResult<()> {
        self.user_channel(id)?.eof_requested = true;
        self.flush_channel(id.0)
    }

    /// Closes the channel once the queued data is out; nothing more can be sent on it.
    /// [`Event::ChannelClosed`] follows when the server closes it too.
    ///
    /// The server's window is not opened again. If the server fills it before it takes the queued data, the
    /// channel is closed without the rest.
    pub fn close_channel(&mut self, id: ChannelId) -> ConnectorResult<()> {
        self.user_channel(id)?.close_requested = true;
        self.flush_channel(id.0)
    }

    /// Reports that the application consumed `len` bytes of the channel's data (standard output or extended
    /// data), so the server may send more. Only needed when [`Config::auto_window_adjust`] is off; unknown or
    /// closed channels are ignored.
    ///
    /// [`Config::auto_window_adjust`]: crate::Config::auto_window_adjust
    pub fn consume(&mut self, id: ChannelId, len: usize) -> ConnectorResult<()> {
        self.credit(id.0, u32::try_from(len).unwrap_or(u32::MAX))
    }

    /// Bytes queued on a channel, waiting for window.
    pub fn pending_data(&self, id: ChannelId) -> usize {
        self.channels.get(&id.0).map_or(0, |channel| channel.pending.len())
    }

    /// Whether a key exchange is under way: nothing else goes out until it ends.
    pub fn kex_in_progress(&self) -> bool {
        !matches!(self.kex, KexState::Idle)
    }

    /// Whether something is queued until the server does its part: opens a window, or ends a key exchange.
    pub fn awaits_server(&self) -> bool {
        self.kex_in_progress()
            || self
                .channels
                .values()
                .any(|channel| !channel.close_sent && !channel.pending.is_empty())
    }

    /// Whether the server sent EOF on the channel.
    pub fn eof_received(&self, id: ChannelId) -> bool {
        self.channels.get(&id.0).is_some_and(|channel| channel.eof_received)
    }
}

/// The port in the `SSH_MSG_REQUEST_SUCCESS` data of a `tcpip-forward` request for port 0.
pub fn bound_port(data: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?))
}
