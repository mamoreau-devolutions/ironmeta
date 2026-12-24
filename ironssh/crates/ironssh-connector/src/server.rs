//! A sans-I/O SSH server, for testing clients in-process: `curve25519-sha256` with an Ed25519 host key (strict
//! key exchange included), rekeying either way, `password`, `publickey`, `keyboard-interactive` and
//! `gssapi-with-mic` (Kerberos, with a service key) authentication against fixed credentials, session channels whose `exec` and `subsystem` requests the application answers, and
//! `direct-tcpip` channels to the targets it allows, and `tcpip-forward` with channels the application opens
//! back (`open_forwarded`), and agent forwarding with agent channels it opens back (`open_agent`).
//!
//! It is a test double, not a server to expose: one connection, no shells, forwarding or SFTP of its own
//! (an application may run SFTP over an exec'd channel's data), no limits beyond what the tests need.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use zeroize::Zeroizing;

use ironssh_crypto::kex::KexMethod;
use ironssh_crypto::{EcdhExchange, HostKey, PacketOpener, PacketSealer, SessionKeys, Transcript, UserKey};
use ironssh_pdu::ext_info::SERVER_SIG_ALGS;
use ironssh_pdu::kex::{EXT_INFO_C, KEX_STRICT_C, KEX_STRICT_S};
use ironssh_pdu::transport::{SERVICE_CONNECTION, SERVICE_USERAUTH};
use ironssh_pdu::userauth::KRB5_MECHANISM_OID;
use ironssh_pdu::{
    AuthMethod, ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelFailure, ChannelOpen,
    ChannelOpenConfirmation, ChannelOpenFailure, ChannelOpenFailureReason, ChannelRequest, ChannelRequestKind,
    ChannelSuccess, ChannelType, ChannelWindowAdjust, DecodeErrorKind, Disconnect, DisconnectReason, ExtInfo,
    Extension, GlobalRequestKind, Identification, KexEcdhInit, KexInit, Message, NameList, Prompt, RequestSuccess,
    ServiceAccept, Unimplemented, UserauthFailure, UserauthInfoRequest, UserauthInfoResponse, UserauthPkOk,
    VersionLine, encode_vec, read_version_line,
};
use ironssh_pdu::{
    GlobalRequest, RawMessage, Size, UserauthGssapiMic, UserauthGssapiResponse, UserauthGssapiToken, gssapi_mic_data,
    msg,
};

use crate::hostkeys;
use crate::login_slots::{LoginSlot, LoginSlots};
use crate::negotiate::{NegotiatedAlgorithms, negotiate};
use crate::packet::{Deferred, PacketLayer, take_front};
use crate::{
    AUTH_AGENT_CHANNEL, AUTH_AGENT_REQUEST, Algorithms, ChannelId, ConnectorError, ConnectorResult, KerberosAcceptor,
    KerberosAcceptorSettings,
};

/// The suffix of the OpenSSH certificate algorithms.
const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

/// The certificate algorithms a certificate of a key of this type is offered with, as
/// [`HOST_CERT_ALGORITHMS`](ironssh_crypto::host_key::HOST_CERT_ALGORITHMS) lists them.
fn cert_algorithms(key_type: &str) -> Vec<&'static str> {
    let signing: Vec<&str> = match key_type {
        "ssh-rsa" => vec!["rsa-sha2-512", "rsa-sha2-256"],
        other => vec![other],
    };
    ironssh_crypto::host_key::HOST_CERT_ALGORITHMS
        .iter()
        .copied()
        .filter(|name| {
            name.strip_suffix(CERT_SUFFIX)
                .is_some_and(|base| signing.contains(&base))
        })
        .collect()
}

/// The host key algorithms a key signs with: both SHA-2 ones for RSA, its own type otherwise.
fn key_algorithms(key: &UserKey) -> Vec<&'static str> {
    match key.key_type() {
        "ssh-rsa" => vec!["rsa-sha2-512", "rsa-sha2-256"],
        key_type => vec![key_type],
    }
}
/// The signature algorithms accepted from user keys, announced as `server-sig-algs`.
const USER_SIGNATURE_ALGORITHMS: [&str; 6] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
];
/// Whether this server can check a signature `algorithm` makes with the key (or certificate) `public_key`.
fn can_verify(algorithm: &str, public_key: &[u8]) -> bool {
    let base = algorithm.strip_suffix(CERT_SUFFIX);
    let plain = base.unwrap_or(algorithm);
    USER_SIGNATURE_ALGORITHMS.contains(&plain)
        && HostKey::parse(public_key).is_ok_and(|key| {
            key.key_type() == crate::known_hosts::key_type_of_algorithm(plain)
                && key.certificate().is_some() == base.is_some()
        })
}

/// The certificate extension for forwarding ports and sockets, either way.
const PERMIT_PORT_FORWARDING: &str = "permit-port-forwarding";

/// The most login requests on a connection, those that never fail included, as in OpenSSH.
const MAX_AUTH_REQUESTS: u32 = 1024;
/// The most login requests held while the application decides on one, whatever [`ServerConfig::max_auth_tries`].
const MAX_QUEUED_AUTH: usize = 16;

const LOCAL_WINDOW: u32 = 1 << 20;
const LOCAL_MAX_PACKET: u32 = 32 * 1024;
/// `SSH_EXTENDED_DATA_STDERR`.
const EXTENDED_DATA_STDERR: u32 = 1;

/// What the test server accepts. `Debug` prints the users that have a password, not the passwords.
#[derive(Clone)]
pub struct ServerConfig {
    pub software_version: String,
    /// The host key (Ed25519, ECDSA or RSA); [`Self::extra_host_keys`] are offered for key exchange too.
    pub host_key: UserKey,
    /// Accepted user names and passwords.
    pub passwords: Vec<(String, String)>,
    /// The prompts of `keyboard-interactive` (text, and whether the client echoes the answer); empty, the
    /// default, leaves the method out. Outside delegate mode a login succeeds when a hidden answer is the
    /// user's password from [`Self::passwords`].
    pub keyboard_interactive: Vec<(String, bool)>,
    /// The login methods offered, in the order listed to the client (`gssapi-with-mic`, `publickey`,
    /// `password`, `keyboard-interactive`; the first only with [`Self::kerberos`], the last only with prompts). A request for any other is refused without
    /// reaching the credentials or, in delegate mode, the application.
    pub auth_methods: Vec<String>,
    /// Accepted user names and public key blobs (plain keys).
    pub authorized_keys: Vec<(String, Vec<u8>)>,
    /// CA public key blobs whose user certificates log in as their principals (sshd's `TrustedUserCAKeys`),
    /// checked with [`check_user_certificate`](crate::check_user_certificate); certificates with critical
    /// options are refused, since this server honours none. The login may do no more than the certificate's
    /// extensions permit: terminals, and forwarding of ports and sockets, of the agent and of X11.
    pub trusted_user_ca_keys: Vec<Vec<u8>>,
    /// `gssapi-with-mic` with Kerberos: the service key tickets are checked with.
    pub kerberos: Option<KerberosAcceptorSettings>,
    /// Outside delegate mode, the user names and the Kerberos principals (`user@REALM`, compared without regard
    /// to case) that may log in as them. The realm is part of the comparison, since the KDC also gives tickets to the
    /// users of the realms it trusts: an entry without one matches nobody.
    pub kerberos_principals: Vec<(String, String)>,
    /// `host:port` targets `direct-tcpip` channels may open (others fail with `CONNECT_FAILED`); the
    /// application serves accepted ones from [`ServerEvent::DirectTcpip`].
    pub direct_tcpip_targets: Vec<(String, u32)>,
    /// The Unix socket paths `direct-streamlocal@openssh.com` channels may name (the application connects to
    /// them on [`ServerEvent::DirectStreamlocal`]); empty refuses them all.
    pub direct_streamlocal_targets: Vec<String>,
    /// Whether `tcpip-forward` is accepted (port 0 binds a made-up port from 40000 up). The application opens
    /// the forwarded channels with [`ServerConnector::open_forwarded`].
    pub allow_tcpip_forward: bool,
    /// Whether `streamlocal-forward@openssh.com` is accepted (any socket path). The application listens on
    /// the socket ([`ServerEvent::StreamlocalForward`]) and opens the forwarded channels with
    /// [`ServerConnector::open_forwarded_streamlocal`].
    pub allow_streamlocal_forward: bool,
    /// Whether `auth-agent-req@openssh.com` is accepted; the application then opens agent channels with
    /// [`ServerConnector::open_agent`].
    pub allow_agent_forwarding: bool,
    /// Whether `x11-req` is accepted; the application then opens `x11` channels with
    /// [`ServerConnector::open_x11`].
    pub allow_x11_forwarding: bool,
    /// Proxy mode: authentication, channel opens, channel requests and global requests become events
    /// ([`ServerEvent::AuthRequest`], [`ServerEvent::ChannelOpenRequest`], [`ServerEvent::ChannelRequest`],
    /// [`ServerEvent::GlobalRequest`]) for the application to answer, instead of the fixed lists and
    /// behaviours above (which are then unused).
    pub delegate: bool,
    /// Whether the client's window is reopened as data arrives (the default). When `false`, only
    /// [`ServerConnector::consume`] reopens it: a proxy credits data once it passed it on.
    pub auto_window_adjust: bool,
    /// The algorithms offered: key exchange methods (those implemented), host key algorithms (those the
    /// host keys sign with), ciphers and MACs, each in order of preference.
    pub algorithms: Algorithms,
    /// More host keys, offered for key exchange after [`Self::host_key`] (by algorithm: the first key that
    /// signs with the negotiated one is used), listed with it in `hostkeys-00@openssh.com` after
    /// authentication and signed for on `hostkeys-prove-00@openssh.com` (host key rotation).
    pub extra_host_keys: Vec<UserKey>,
    /// Whether the host keys are listed to the client after authentication (the default, as OpenSSH does).
    /// Not in delegate mode, where global requests are the application's.
    pub announce_host_keys: bool,
    /// OpenSSH host certificates (`HostCertificate`): wire blobs (the base64 field of a `-cert.pub` line),
    /// each certifying one of the host keys. Each is offered as its `*-cert-v01@openssh.com` algorithms ahead
    /// of the plain ones, as OpenSSH's sshd does, and signs with the key it certifies.
    pub host_certificates: Vec<Vec<u8>>,
    /// The most channels open at once (those the client asks for, in delegate mode those awaiting the
    /// application's answer, and those the server opened); past it, the client's `SSH_MSG_CHANNEL_OPEN` is
    /// refused with `SSH_OPEN_RESOURCE_SHORTAGE`. Default: 256.
    pub max_channels: usize,
    /// The most failed authentication requests (OpenSSH's `MaxAuthTries`; a first `none`, which asks for the
    /// methods, does not count, and a public key the server does not accept counts even when only queried).
    /// Whatever becomes of them, there are no more than 1024 requests. On reaching it the server
    /// sends `SSH_MSG_DISCONNECT` (`SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE`) and fails. Default: 6.
    pub max_auth_tries: u32,
    /// Limits the connections that are not logged in yet, those of all the connectors with this configuration
    /// or a clone of it together: past it, [`ServerConnector::new`] fails. Give several configurations a clone
    /// of the same one to count them together.
    pub login_slots: LoginSlots,
    /// The most `tcpip-forward` and `streamlocal-forward@openssh.com` forwards held at once; requests past
    /// it fail. Default: 64.
    pub max_forwards: usize,
    /// How long a client may take to log in after connecting (OpenSSH's `LoginGraceTime`); `None` allows
    /// any time. The connector keeps no time: the I/O layer (ironssh-tokio's proxy `relay`) closes the
    /// connection when it runs out, with `SSH_MSG_DISCONNECT`. Default: 120 seconds.
    pub login_grace_time: Option<core::time::Duration>,
    /// Starts a key exchange once this many payload bytes have gone either way since the last one, after the
    /// login ([RFC 4253] section 9 recommends about 1 GB); `None` leaves it to the client, up to 2^31 packets.
    /// Default: 1 GiB.
    ///
    /// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-9
    pub rekey_after_bytes: Option<u64>,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            passwords,
            software_version,
            host_key,
            keyboard_interactive,
            auth_methods,
            authorized_keys,
            trusted_user_ca_keys,
            kerberos,
            kerberos_principals,
            direct_tcpip_targets,
            direct_streamlocal_targets,
            allow_tcpip_forward,
            allow_streamlocal_forward,
            allow_agent_forwarding,
            allow_x11_forwarding,
            delegate,
            auto_window_adjust,
            algorithms,
            extra_host_keys,
            announce_host_keys,
            host_certificates,
            max_channels,
            max_auth_tries,
            login_slots,
            max_forwards,
            login_grace_time,
            rekey_after_bytes,
        } = self;
        f.debug_struct("ServerConfig")
            .field(
                "passwords_of",
                &passwords.iter().map(|(user, _)| user).collect::<Vec<_>>(),
            )
            .field("software_version", software_version)
            .field("host_key", host_key)
            .field("keyboard_interactive", keyboard_interactive)
            .field("auth_methods", auth_methods)
            .field("authorized_keys", authorized_keys)
            .field("trusted_user_ca_keys", trusted_user_ca_keys)
            .field("kerberos", kerberos)
            .field("kerberos_principals", kerberos_principals)
            .field("direct_tcpip_targets", direct_tcpip_targets)
            .field("direct_streamlocal_targets", direct_streamlocal_targets)
            .field("allow_tcpip_forward", allow_tcpip_forward)
            .field("allow_streamlocal_forward", allow_streamlocal_forward)
            .field("allow_agent_forwarding", allow_agent_forwarding)
            .field("allow_x11_forwarding", allow_x11_forwarding)
            .field("delegate", delegate)
            .field("auto_window_adjust", auto_window_adjust)
            .field("algorithms", algorithms)
            .field("extra_host_keys", extra_host_keys)
            .field("announce_host_keys", announce_host_keys)
            .field("host_certificates", host_certificates)
            .field("max_channels", max_channels)
            .field("max_auth_tries", max_auth_tries)
            .field("login_slots", login_slots)
            .field("max_forwards", max_forwards)
            .field("login_grace_time", login_grace_time)
            .field("rekey_after_bytes", rekey_after_bytes)
            .finish()
    }
}

impl ServerConfig {
    pub fn new(host_key: UserKey) -> Self {
        Self {
            software_version: "ironssh_test_server".to_owned(),
            host_key,
            passwords: Vec::new(),
            authorized_keys: Vec::new(),
            trusted_user_ca_keys: Vec::new(),
            kerberos: None,
            kerberos_principals: Vec::new(),
            direct_tcpip_targets: Vec::new(),
            direct_streamlocal_targets: Vec::new(),
            allow_tcpip_forward: false,
            allow_streamlocal_forward: false,
            allow_agent_forwarding: false,
            allow_x11_forwarding: false,
            delegate: false,
            keyboard_interactive: Vec::new(),
            auth_methods: ["gssapi-with-mic", "publickey", "password", "keyboard-interactive"]
                .map(str::to_owned)
                .to_vec(),
            auto_window_adjust: true,
            algorithms: Algorithms::default(),
            extra_host_keys: Vec::new(),
            announce_host_keys: true,
            host_certificates: Vec::new(),
            max_channels: 256,
            max_auth_tries: 6,
            login_slots: LoginSlots::default(),
            max_forwards: 64,
            login_grace_time: Some(core::time::Duration::from_secs(120)),
            rekey_after_bytes: Some(1 << 30),
        }
    }
}

/// A login attempt the application decides on, in [`ServerConfig::delegate`] mode. Its `Debug` hides
/// passwords and answers.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthAttempt {
    /// Wiped when dropped.
    Password(Zeroizing<String>),
    /// A public key whose signature already verified (the key itself is for the application to judge, and with
    /// it what a certificate permits: see [`check_user_certificate`](crate::check_user_certificate)).
    PublicKey { algorithm: String, public_key: Vec<u8> },
    /// The answers to [`ServerConfig::keyboard_interactive`]'s prompts, in order.
    KeyboardInteractive(Vec<String>),
    /// `gssapi-with-mic`: the Kerberos principal whose ticket and MIC verified (`user@REALM`). It is not the user name of
    /// the login, which the client chooses. Compare all of it, with the realm: the KDC also gives tickets to the users of
    /// the realms it trusts, where someone else may have the same name.
    GssapiWithMic { principal: String },
}

impl AuthAttempt {
    /// The method name (`password`, `publickey`, `keyboard-interactive`).
    pub fn method(&self) -> &'static str {
        match self {
            Self::Password(_) => "password",
            Self::PublicKey { .. } => "publickey",
            Self::KeyboardInteractive(_) => "keyboard-interactive",
            Self::GssapiWithMic { .. } => "gssapi-with-mic",
        }
    }
}

impl core::fmt::Debug for AuthAttempt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::PublicKey { algorithm, public_key } => f
                .debug_struct("PublicKey")
                .field("algorithm", algorithm)
                .field("public_key_len", &public_key.len())
                .finish(),
            Self::KeyboardInteractive(answers) => write!(f, "KeyboardInteractive(<{} redacted>)", answers.len()),
            Self::GssapiWithMic { principal } => f.debug_struct("GssapiWithMic").field("principal", principal).finish(),
        }
    }
}

/// Something the client did. `Debug` prints the size of the data of channels, and no X11 cookie.
#[derive(Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A key exchange finished.
    KeyExchangeDone,
    /// The client authenticated as `user` with `method`.
    Authenticated {
        user: String,
        method: String,
    },
    /// `exec` on a session channel (already accepted). Answer with [`ServerConnector::send_data`],
    /// [`ServerConnector::exit_status`] and [`ServerConnector::close`].
    Exec {
        channel: ChannelId,
        command: String,
    },
    /// `shell` on a session channel (already accepted), answered like [`ServerEvent::Exec`].
    Shell(ChannelId),
    /// `pty-req`, `env`, `window-change` or `signal` on a session channel (already accepted).
    SessionRequest {
        channel: ChannelId,
        request: ChannelRequestKind,
    },
    /// `subsystem` on a session channel (already accepted), answered like [`ServerEvent::Exec`].
    Subsystem {
        channel: ChannelId,
        name: String,
    },
    /// A `tcpip-forward` the server accepted (with the bound port), or its cancellation.
    TcpipForward {
        address: String,
        port: u32,
    },
    CancelTcpipForward {
        address: String,
        port: u32,
    },
    /// A `streamlocal-forward@openssh.com` the server accepted, or its cancellation.
    StreamlocalForward {
        socket_path: String,
    },
    CancelStreamlocalForward {
        socket_path: String,
    },
    /// Delegate mode: answer with [`ServerConnector::accept_auth`] or [`ServerConnector::reject_auth`].
    AuthRequest {
        user: String,
        attempt: AuthAttempt,
    },
    /// Delegate mode: answer with [`ServerConnector::accept_channel`] or [`ServerConnector::reject_channel`].
    ChannelOpenRequest {
        channel: ChannelId,
        channel_type: ChannelType,
    },
    /// Delegate mode: answer with [`ServerConnector::request_reply`] when `want_reply` is set, in order.
    ChannelRequest {
        channel: ChannelId,
        request: ChannelRequestKind,
        want_reply: bool,
    },
    /// Delegate mode: answer with [`ServerConnector::global_reply`] when `want_reply` is set, in order.
    GlobalRequest {
        request: GlobalRequestKind,
        want_reply: bool,
    },
    /// Extended (standard error) data from the client (rare).
    ExtendedData {
        channel: ChannelId,
        data_type_code: u32,
        data: Vec<u8>,
    },
    /// A session asked for agent forwarding (accepted).
    AgentForwardingRequested(ChannelId),
    /// A session asked for X11 forwarding (accepted), with the client's (fake) authorization.
    X11ForwardingRequested {
        channel: ChannelId,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
    },
    /// A channel from [`ServerConnector::open_forwarded`], [`ServerConnector::open_agent`] or
    /// [`ServerConnector::open_x11`] was confirmed by the client.
    ChannelConfirmed(ChannelId),
    /// ... or refused.
    ChannelRefused(ChannelId),
    /// The client's answer to a [`ServerConnector::send_channel_request`] with `want_reply`, in their order.
    ChannelRequestResult {
        channel: ChannelId,
        success: bool,
    },
    /// A `direct-tcpip` channel to one of [`ServerConfig::direct_tcpip_targets`] (already accepted).
    DirectTcpip {
        channel: ChannelId,
        host: String,
        port: u32,
    },
    /// A `direct-streamlocal@openssh.com` channel to one of [`ServerConfig::direct_streamlocal_targets`]
    /// (already accepted).
    DirectStreamlocal {
        channel: ChannelId,
        socket_path: String,
    },
    Data {
        channel: ChannelId,
        data: Vec<u8>,
    },
    Eof(ChannelId),
    /// Both sides closed the channel.
    Closed(ChannelId),
}

impl core::fmt::Debug for ServerEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        ironssh_pdu::debug_variants!(
            self, f,
            {
                Self::Data { channel, data } => f
                    .debug_struct("Data")
                    .field("channel", channel)
                    .field("data", &Size(data))
                    .finish(),
                Self::ExtendedData { channel, data_type_code, data } => f
                    .debug_struct("ExtendedData")
                    .field("channel", channel)
                    .field("data_type_code", data_type_code)
                    .field("data", &Size(data))
                    .finish(),
                Self::X11ForwardingRequested {
                    channel, single_connection, auth_protocol, auth_cookie: _, screen_number,
                } => f
                    .debug_struct("X11ForwardingRequested")
                    .field("channel", channel)
                    .field("single_connection", single_connection)
                    .field("auth_protocol", auth_protocol)
                    .field("screen_number", screen_number)
                    .finish_non_exhaustive(),
            }
            unit: [KeyExchangeDone]
            tuple: [Shell, AgentForwardingRequested, ChannelConfirmed, ChannelRefused, Eof, Closed]
            fields: [
                Authenticated { user, method },
                Exec { channel, command },
                SessionRequest { channel, request },
                Subsystem { channel, name },
                TcpipForward { address, port },
                CancelTcpipForward { address, port },
                StreamlocalForward { socket_path },
                CancelStreamlocalForward { socket_path },
                AuthRequest { user, attempt },
                ChannelOpenRequest { channel, channel_type },
                ChannelRequest { channel, request, want_reply },
                GlobalRequest { request, want_reply },
                ChannelRequestResult { channel, success },
                DirectTcpip { channel, host, port },
                DirectStreamlocal { channel, socket_path },
            ]
        )
    }
}

enum Kex {
    Idle,
    /// Our KEXINIT is out; the client's is awaited.
    AwaitKexInit {
        ours: Vec<u8>,
    },
    /// Both KEXINITs are known; the client's ECDH init is awaited.
    AwaitInit {
        ours: Vec<u8>,
        theirs: Vec<u8>,
        negotiated: NegotiatedAlgorithms,
    },
    /// Our NEWKEYS is out; the client's is awaited.
    AwaitNewKeys {
        opener: PacketOpener,
        compression: crate::compression::Compression,
    },
}

struct Channel {
    /// Whether the client confirmed the channel (always, for channels it opened).
    confirmed: bool,
    /// Whether it is a `session` channel, which programs run on.
    session: bool,
    /// Whether `exec`, `shell` or `subsystem` was accepted.
    started: bool,
    remote_id: u32,
    remote_window: u32,
    remote_max_packet: u32,
    /// Bytes the client may still send (the window granted to it).
    local_window: u32,
    /// Bytes received since the last window adjust.
    consumed: u32,
    pending: VecDeque<u8>,
    pending_stderr: VecDeque<u8>,
    eof_requested: bool,
    eof_sent: bool,
    close_requested: bool,
    close_sent: bool,
    /// Our requests that the client has yet to answer.
    outstanding_requests: u32,
}

/// The server side of one connection.
pub struct ServerConnector {
    config: ServerConfig,
    identification: Identification,
    client_identification: Option<String>,
    input: Vec<u8>,
    output: Vec<u8>,
    packets: PacketLayer,
    kex: Kex,
    strict_kex: bool,
    /// The sequence number of the client's last `SSH_MSG_KEXINIT` (strict key exchange: 0 the first time).
    peer_kexinit_seq: u32,
    /// The client's guessed key exchange packet is next and must be ignored (its guess was wrong).
    skip_guessed_packet: bool,
    /// The client offered `ext-info-c` (RFC 8308).
    client_takes_ext_info: bool,
    /// What RSA host keys prove themselves with ([`HOSTKEYS_PROVE`](hostkeys::HOSTKEYS_PROVE)).
    rsa_proof_algorithm: &'static str,
    initial_kex_done: bool,
    session_id: Option<Vec<u8>>,
    /// Non-key-exchange payloads written during a key exchange.
    deferred: Deferred,
    /// Payload bytes either way since the last key exchange started, its own messages apart.
    bytes_since_kex: u64,
    /// The number of deferred payloads up to `SSH_MSG_USERAUTH_SUCCESS`, when it was sent during a key
    /// exchange: delayed compression starts after them.
    authenticated_after_deferred: Option<usize>,
    authenticated: bool,
    channels: BTreeMap<u32, Channel>,
    /// Bound `tcpip-forward` addresses and ports.
    forwards: Vec<(String, u32)>,
    /// Unix sockets forwarded with `streamlocal-forward@openssh.com`.
    socket_forwards: Vec<String>,
    /// Delegate mode: the login being decided (user and method).
    pending_auth: Option<(String, &'static str)>,
    /// Requests the client sent without waiting for that decision, answered in turn after it.
    queued_auth: VecDeque<ironssh_pdu::UserauthRequest>,
    /// The user whose `keyboard-interactive` prompts were sent, until the answers come.
    keyboard_interactive_user: Option<String>,
    /// `gssapi-with-mic` under way: the user and the acceptor context.
    gssapi: Option<(String, Box<KerberosAcceptor>)>,
    /// Delegate mode: channel opens being decided, by the local number reserved for them.
    pending_opens: BTreeMap<u32, ChannelOpen>,
    /// Failed authentication requests so far, and whether a failure of the current one counts.
    auth_failures: u32,
    auth_requests: u32,
    /// Until the login.
    login_slot: Option<LoginSlot>,
    auth_failure_counts: bool,
    /// What the certificate of the login permits; `None` after any other login, which may do everything.
    certificate_extensions: Option<Vec<String>>,
    /// Sessions that asked for agent forwarding.
    agent_sessions: BTreeSet<u32>,
    /// Sessions that asked for X11 forwarding.
    x11_sessions: BTreeSet<u32>,
    next_forward_port: u32,
    next_channel: u32,
    events: VecDeque<ServerEvent>,
}

impl ServerConnector {
    /// Starts a connection: the identification line and the first KEXINIT are queued.
    pub fn new(config: ServerConfig) -> ConnectorResult<Self> {
        for blob in &config.host_certificates {
            let certified = HostKey::parse(blob).ok().filter(|cert| {
                cert.certificate()
                    .is_some_and(ironssh_crypto::host_key::HostCertificate::is_host)
                    && core::iter::once(&config.host_key)
                        .chain(&config.extra_host_keys)
                        .any(|key| key.public_key_blob() == cert.public_key_blob())
            });
            if certified.is_none() {
                return Err(ConnectorError::InvalidState {
                    reason: "a host certificate that is not a host certificate of one of the host keys",
                });
            }
        }
        if Self::offered_kex(&config).is_empty() || Self::offered_host_key_algorithms(&config).is_empty() {
            return Err(ConnectorError::InvalidState {
                reason: "no key exchange method or host key algorithm to offer",
            });
        }
        let login_slot = config.login_slots.take().ok_or(ConnectorError::TooManyLogins)?;
        let identification = Identification::new(config.software_version.clone());
        let mut server = Self {
            config,
            output: encode_vec(&identification)?,
            identification,
            client_identification: None,
            input: Vec::new(),
            packets: PacketLayer::new(),
            kex: Kex::Idle,
            strict_kex: false,
            peer_kexinit_seq: 0,
            skip_guessed_packet: false,
            client_takes_ext_info: false,
            rsa_proof_algorithm: "rsa-sha2-512",
            initial_kex_done: false,
            session_id: None,
            deferred: Deferred::default(),
            bytes_since_kex: 0,
            authenticated_after_deferred: None,
            authenticated: false,
            channels: BTreeMap::new(),
            forwards: Vec::new(),
            socket_forwards: Vec::new(),
            agent_sessions: BTreeSet::new(),
            x11_sessions: BTreeSet::new(),
            pending_auth: None,
            queued_auth: VecDeque::new(),
            keyboard_interactive_user: None,
            gssapi: None,
            pending_opens: BTreeMap::new(),
            auth_failures: 0,
            auth_requests: 0,
            login_slot: Some(login_slot),
            auth_failure_counts: false,
            certificate_extensions: None,
            next_forward_port: 40000,
            next_channel: 0,
            events: VecDeque::new(),
        };
        server.start_kex()?;
        Ok(server)
    }

    /// Whether the login permits what the certificate extension `name` stands for.
    fn permits(&self, name: &str) -> bool {
        self.certificate_extensions
            .as_ref()
            .is_none_or(|extensions| extensions.iter().any(|extension| extension == name))
    }

    /// The configuration the connector was created with.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Whether the client has logged in.
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Sends `SSH_MSG_DISCONNECT` with `reason_code`; close the connection once the output is written.
    pub fn disconnect(&mut self, reason_code: DisconnectReason, description: &str) -> ConnectorResult<()> {
        // At once, also during a key exchange (RFC 4253 section 7.1): nobody waits for its end.
        let payload = encode_vec(&Message::Disconnect(Disconnect {
            reason_code,
            description: description.to_owned(),
            language_tag: String::new(),
        }))?;
        self.packets.send(&payload, &mut self.output)
    }

    /// Bytes to send to the client.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The bytes that [`take_output`](Self::take_output) would return. A client may open its windows as far as it likes:
    /// hold back what fills them while much waits here or for the connection.
    pub fn output_len(&self) -> usize {
        self.output.len()
    }

    pub fn poll_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// The session identifier, once the first key exchange is done.
    pub fn session_id(&self) -> Option<&[u8]> {
        self.session_id.as_deref()
    }

    /// Bytes from the client.
    pub fn receive(&mut self, data: &[u8]) -> ConnectorResult<()> {
        self.input.extend_from_slice(data);
        if self.client_identification.is_none() && !self.read_identification()? {
            return Ok(());
        }
        let mut input = core::mem::take(&mut self.input);
        let mut rest = input.as_slice();
        let result: ConnectorResult<()> = (|| {
            while let Some((seq, payload)) = self.packets.receive(&mut rest)? {
                if !self.kex_in_progress() {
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

    /// Starts a key exchange when [`ServerConfig::rekey_after_bytes`] have gone either way since the last one,
    /// or the keys protected too many packets.
    fn rekey_if_due(&mut self) -> ConnectorResult<()> {
        let due = self
            .config
            .rekey_after_bytes
            .is_some_and(|limit| self.bytes_since_kex >= limit)
            || self.packets.keys_worn();
        // As OpenSSH does, only after the login.
        if due && self.authenticated && !self.kex_in_progress() {
            self.start_kex()?;
        }
        Ok(())
    }

    /// Sends a raw message payload as is, for fuzzing and protocol tests (held during a key exchange, like
    /// every other message). Nothing checks it: it may break the connection on purpose.
    pub fn send_payload(&mut self, payload: &[u8]) -> ConnectorResult<()> {
        if self.kex_in_progress() {
            self.deferred.push(payload.to_vec())
        } else {
            self.packets.send(payload, &mut self.output)
        }
    }

    /// Starts a key exchange from the server side.
    pub fn rekey(&mut self) -> ConnectorResult<()> {
        if !matches!(self.kex, Kex::Idle) {
            return Ok(());
        }
        self.start_kex()
    }

    /// Queues data on a channel; it goes out as the client's window allows.
    pub fn send_data(&mut self, channel: ChannelId, data: &[u8]) -> ConnectorResult<()> {
        let open = self.user_channel(channel)?;
        if open.eof_requested {
            return Err(ConnectorError::InvalidState {
                reason: "EOF already sent on the channel",
            });
        }
        open.pending.extend(data);
        self.flush_channel(channel.0)
    }

    /// Sends `exit-status`.
    pub fn exit_status(&mut self, channel: ChannelId, status: u32) -> ConnectorResult<()> {
        let remote_id = self.peer_channel(channel)?;
        self.send(&Message::ChannelRequest(ChannelRequest {
            recipient_channel: remote_id,
            want_reply: false,
            request: ChannelRequestKind::ExitStatus { exit_status: status },
        }))
    }

    /// Sends EOF once the queued data is out.
    pub fn send_eof(&mut self, channel: ChannelId) -> ConnectorResult<()> {
        self.user_channel(channel)?.eof_requested = true;
        self.flush_channel(channel.0)
    }

    /// Closes the channel once the queued data is out (EOF first).
    pub fn close(&mut self, channel: ChannelId) -> ConnectorResult<()> {
        let open = self.user_channel(channel)?;
        open.eof_requested = true;
        open.close_requested = true;
        self.flush_channel(channel.0)
    }

    /// Sends `SSH_MSG_CHANNEL_CLOSE` now, dropping what is still queued.
    fn close_now(&mut self, id: u32) -> ConnectorResult<()> {
        let open = self.channel_mut(id)?;
        if open.close_sent {
            return Ok(());
        }
        open.close_sent = true;
        open.pending.clear();
        open.pending_stderr.clear();
        let remote_id = open.remote_id;
        self.send(&Message::ChannelClose(ChannelClose {
            recipient_channel: remote_id,
        }))
    }

    /// Opens a `forwarded-tcpip` channel for a connection to a bound `tcpip-forward` port; data may be queued
    /// at once. The client answers with [`ServerEvent::ChannelConfirmed`] or [`ServerEvent::ChannelRefused`].
    pub fn open_forwarded(
        &mut self,
        address: &str,
        port: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> ConnectorResult<ChannelId> {
        // The server behind a delegate may report another form of the address than the one asked for
        // (`0.0.0.0` for every address).
        let known = |(a, p): &(String, u32)| *p == port && (a == address || self.config.delegate);
        if !self.forwards.iter().any(known) {
            return Err(ConnectorError::InvalidState {
                reason: "no tcpip-forward for that address and port",
            });
        }
        self.open_channel(ChannelType::ForwardedTcpip {
            connected_address: address.to_owned(),
            connected_port: port,
            originator_address: originator_address.to_owned(),
            originator_port,
        })
    }

    /// Opens a `forwarded-streamlocal@openssh.com` channel for a connection to a Unix socket forwarded with
    /// `streamlocal-forward@openssh.com`. The client answers with [`ServerEvent::ChannelConfirmed`] or
    /// [`ServerEvent::ChannelRefused`].
    pub fn open_forwarded_streamlocal(&mut self, socket_path: &str) -> ConnectorResult<ChannelId> {
        if !self.socket_forwards.iter().any(|path| path == socket_path) {
            return Err(ConnectorError::InvalidState {
                reason: "no streamlocal-forward for that socket",
            });
        }
        self.open_channel(ChannelType::ForwardedStreamlocal {
            socket_path: socket_path.to_owned(),
        })
    }

    /// Opens an `x11` channel for a session that asked for X11 forwarding
    /// ([`ServerEvent::X11ForwardingRequested`]), as the server does for each X client connecting to the
    /// forwarded display (`originator_address:originator_port` is that client). The client answers with
    /// [`ServerEvent::ChannelConfirmed`] or [`ServerEvent::ChannelRefused`]. In delegate mode `session` is not
    /// checked.
    pub fn open_x11(
        &mut self,
        session: ChannelId,
        originator_address: &str,
        originator_port: u32,
    ) -> ConnectorResult<ChannelId> {
        if !self.config.delegate && !self.x11_sessions.contains(&session.0) {
            return Err(ConnectorError::InvalidState {
                reason: "the session did not ask for X11 forwarding",
            });
        }
        self.open_channel(ChannelType::X11 {
            originator_address: originator_address.to_owned(),
            originator_port,
        })
    }

    /// Opens an `auth-agent@openssh.com` channel for a session that asked for agent forwarding
    /// ([`ServerEvent::AgentForwardingRequested`]), as an SSH agent client on the server would. The client
    /// answers with [`ServerEvent::ChannelConfirmed`] or [`ServerEvent::ChannelRefused`]. In delegate mode the
    /// application, which answered the request itself, decides: `session` is not checked.
    pub fn open_agent(&mut self, session: ChannelId) -> ConnectorResult<ChannelId> {
        if !self.config.delegate && !self.agent_sessions.contains(&session.0) {
            return Err(ConnectorError::InvalidState {
                reason: "the session did not ask for agent forwarding",
            });
        }
        self.open_channel(ChannelType::Other {
            name: AUTH_AGENT_CHANNEL.to_owned(),
            data: Vec::new(),
        })
    }

    fn open_channel(&mut self, channel_type: ChannelType) -> ConnectorResult<ChannelId> {
        // A proxy has as many as the server behind it opens, which its own client limits.
        if !self.config.delegate && self.channels.len() >= self.config.max_channels {
            return Err(ConnectorError::InvalidState {
                reason: "too many channels are open",
            });
        }
        let id = self.new_channel_id()?;
        self.channels.insert(
            id,
            Channel {
                confirmed: false,
                session: false,
                started: false,
                remote_id: 0,
                remote_window: 0,
                remote_max_packet: 1,
                local_window: LOCAL_WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
                pending_stderr: VecDeque::new(),
                eof_requested: false,
                eof_sent: false,
                close_requested: false,
                close_sent: false,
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

    /// A free channel number, one reserved for a pending open excluded. Numbers go up and are not reused: a
    /// late answer for a closed channel must not reach a newer one.
    fn new_channel_id(&mut self) -> ConnectorResult<u32> {
        let id = (0..=u32::MAX)
            .map(|offset| self.next_channel.wrapping_add(offset))
            .find(|id| !self.channels.contains_key(id) && !self.pending_opens.contains_key(id))
            .ok_or_else(|| ConnectorError::protocol("no channel number left"))?;
        self.next_channel = id.wrapping_add(1);
        Ok(id)
    }

    /// The channel of an application's call, which may come after the client closed it.
    fn user_channel(&mut self, channel: ChannelId) -> ConnectorResult<&mut Channel> {
        self.channels.get_mut(&channel.0).ok_or(ConnectorError::InvalidState {
            reason: "the channel is closed",
        })
    }

    /// The client's number for `channel`, to send a message on it: only once the client confirmed it (before
    /// that the number is unknown, and 0 may be another channel of the client's) and until our CLOSE went out.
    fn peer_channel(&mut self, channel: ChannelId) -> ConnectorResult<u32> {
        match self.channels.get(&channel.0) {
            Some(open) if open.confirmed && !open.close_sent => Ok(open.remote_id),
            Some(_) => Err(ConnectorError::InvalidState {
                reason: "the channel is not confirmed, or already closed",
            }),
            None => Err(ConnectorError::InvalidState {
                reason: "the channel is closed",
            }),
        }
    }

    /// The channel of a message from the client. Until the client confirmed one we opened, it has nothing to say on
    /// it but that or a refusal, and our answer would go to another channel: we do not know its number yet.
    fn confirmed_channel(&mut self, id: u32) -> ConnectorResult<&mut Channel> {
        let channel = self.channel_mut(id)?;
        if !channel.confirmed {
            return Err(ConnectorError::protocol(format!(
                "a message on channel {id} before its confirmation"
            )));
        }
        Ok(channel)
    }

    fn channel_mut(&mut self, id: u32) -> ConnectorResult<&mut Channel> {
        self.channels
            .get_mut(&id)
            .ok_or_else(|| ConnectorError::protocol(format!("unknown channel {id}")))
    }

    fn read_identification(&mut self) -> ConnectorResult<bool> {
        match read_version_line(&self.input) {
            Ok((line, consumed)) => {
                // Only a server may send other lines first (RFC 4253 section 4.2).
                let VersionLine::Identification(identification) = line else {
                    return Err(ConnectorError::protocol("the client's first line is no identification"));
                };
                let line = identification.to_line();
                if !line.starts_with("SSH-2.0-") {
                    return Err(ConnectorError::protocol("the client does not speak SSH 2.0"));
                }
                self.input.drain(..consumed);
                self.client_identification = Some(line);
                Ok(true)
            }
            // `read_version_line` bounds the length of an unfinished line.
            Err(e) if matches!(e.kind, DecodeErrorKind::NotEnoughBytes { .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The configured key exchange methods that are implemented.
    fn offered_kex(config: &ServerConfig) -> Vec<&str> {
        config
            .algorithms
            .kex
            .iter()
            .map(String::as_str)
            .filter(|name| KexMethod::from_name(name).is_some())
            .collect()
    }

    /// The certificate algorithms of the host certificates, then the host key algorithms the host keys sign
    /// with, in the configured order of preference.
    fn offered_host_key_algorithms(config: &ServerConfig) -> Vec<&str> {
        let certified: Vec<&'static str> = config
            .host_certificates
            .iter()
            .filter_map(|blob| HostKey::parse(blob).ok())
            .flat_map(|cert| cert_algorithms(cert.key_type()))
            .collect();
        let signed: Vec<&'static str> = core::iter::once(&config.host_key)
            .chain(&config.extra_host_keys)
            .flat_map(key_algorithms)
            .collect();
        let mut offered: Vec<&str> = ironssh_crypto::host_key::HOST_CERT_ALGORITHMS
            .iter()
            .copied()
            .filter(|name| certified.contains(name))
            .collect();
        offered.extend(
            config
                .algorithms
                .host_key
                .iter()
                .map(String::as_str)
                .filter(|name| signed.contains(name)),
        );
        offered
    }

    /// The host key blob to send for `algorithm` (a key, or a certificate of one), the key that signs and
    /// the signature algorithm.
    fn host_key_for(&self, algorithm: &str) -> ConnectorResult<(Vec<u8>, &UserKey, String)> {
        if let Some(base) = algorithm.strip_suffix(CERT_SUFFIX) {
            for blob in &self.config.host_certificates {
                let Ok(cert) = HostKey::parse(blob) else {
                    continue;
                };
                if !cert_algorithms(cert.key_type()).contains(&algorithm) {
                    continue;
                }
                if let Some(signer) = self
                    .host_keys()
                    .find(|key| key.public_key_blob() == cert.public_key_blob())
                {
                    return Ok((blob.clone(), signer, base.to_owned()));
                }
            }
            return Err(ConnectorError::protocol(
                "no host certificate for the negotiated algorithm",
            ));
        }
        let signer = self
            .host_keys()
            .find(|key| key_algorithms(key).contains(&algorithm))
            .ok_or_else(|| ConnectorError::protocol("no host key for the negotiated algorithm"))?;
        Ok((signer.public_key_blob().to_vec(), signer, algorithm.to_owned()))
    }

    fn kexinit(&self) -> ConnectorResult<KexInit> {
        let mut cookie = [0u8; 16];
        getrandom::fill(&mut cookie)
            .map_err(|e| ConnectorError::Crypto(ironssh_crypto::CryptoError::Random { reason: e.to_string() }))?;
        let list = |names: &[String]| names.iter().map(String::as_str).collect::<NameList>();
        let mut kex = Self::offered_kex(&self.config);
        if !self.initial_kex_done {
            kex.push(KEX_STRICT_S);
        }
        let algorithms = &self.config.algorithms;
        Ok(KexInit {
            cookie,
            kex_algorithms: kex.into_iter().collect(),
            server_host_key_algorithms: Self::offered_host_key_algorithms(&self.config).into_iter().collect(),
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
        let ours = encode_vec(&self.kexinit()?)?;
        self.packets.send(&ours, &mut self.output)?;
        self.kex = Kex::AwaitKexInit { ours };
        self.bytes_since_kex = 0;
        Ok(())
    }

    fn kex_in_progress(&self) -> bool {
        !matches!(self.kex, Kex::Idle)
    }

    /// Sends a message, or holds it until the key exchange in progress ends.
    fn send(&mut self, message: &Message) -> ConnectorResult<()> {
        let payload = encode_vec(message)?;
        if self.kex_in_progress() {
            self.deferred.push(payload)
        } else {
            self.count_bytes(payload.len());
            self.packets.send(&payload, &mut self.output)?;
            self.rekey_if_due()
        }
    }

    fn handle_packet(&mut self, seq: u32, payload: &[u8]) -> ConnectorResult<()> {
        let message = Message::decode_payload(payload)?;
        match message {
            Message::KexInit(_) => {
                self.peer_kexinit_seq = seq;
                self.handle_kex(message, payload)
            }
            Message::KexMethod(_) if core::mem::take(&mut self.skip_guessed_packet) => Ok(()),
            Message::KexMethod(_) | Message::NewKeys => self.handle_kex(message, payload),
            Message::Disconnect(m) => Err(ConnectorError::Disconnected {
                reason: m.reason_code,
                description: m.description,
            }),
            // A strict key exchange tolerates nothing but the expected messages until the first NEWKEYS.
            Message::Ignore(_) | Message::Debug(_) | Message::Unimplemented(_)
                if !self.initial_kex_done && self.strict_kex =>
            {
                Err(ConnectorError::protocol(
                    "unexpected message during a strict key exchange",
                ))
            }
            Message::Ignore(_) | Message::Debug(_) | Message::Unimplemented(_) => Ok(()),
            _ if !self.initial_kex_done => Err(ConnectorError::protocol("a message before the key exchange")),
            Message::ServiceRequest(request) => {
                let accepted = request.service_name == SERVICE_USERAUTH && !self.authenticated;
                if !accepted {
                    return Err(ConnectorError::protocol(format!(
                        "service `{}` refused",
                        request.service_name
                    )));
                }
                self.send(&Message::ServiceAccept(ServiceAccept {
                    service_name: request.service_name,
                }))
            }
            Message::UserauthRequest(request) => self.handle_userauth(request),
            Message::UserauthMethod(raw) if self.gssapi.is_some() && !self.authenticated => self.handle_gssapi(&raw),
            Message::UserauthMethod(raw) if self.keyboard_interactive_user.is_some() && !self.authenticated => {
                let response: UserauthInfoResponse = raw.decode_as()?;
                self.keyboard_interactive_answers(response.responses)
            }
            // Also a method's message that comes too late: an answer to prompts of an exchange that ended.
            Message::Unknown(_) | Message::UserauthMethod(_) => {
                self.send(&Message::Unimplemented(Unimplemented { sequence_number: seq }))
            }
            _ if !self.authenticated => Err(ConnectorError::protocol("a message before authentication")),
            Message::GlobalRequest(request) if self.config.delegate => {
                self.events.push_back(ServerEvent::GlobalRequest {
                    request: request.request,
                    want_reply: request.want_reply,
                });
                Ok(())
            }
            Message::GlobalRequest(request) => {
                let (reply, event) = match request.request {
                    GlobalRequestKind::TcpipForward {
                        address_to_bind,
                        port_to_bind,
                    } if self.config.allow_tcpip_forward
                        && self.permits(PERMIT_PORT_FORWARDING)
                        && self.forward_count() < self.config.max_forwards
                        && u16::try_from(port_to_bind).is_ok()
                        && !self
                            .forwards
                            .iter()
                            .any(|(a, p)| *a == address_to_bind && *p == port_to_bind)
                        && let Some(port) = self.allocate_port(&address_to_bind, port_to_bind) =>
                    {
                        self.forwards.push((address_to_bind.clone(), port));
                        // The bound port is returned only when the client asked for port 0.
                        let data = if port_to_bind == 0 {
                            port.to_be_bytes().to_vec()
                        } else {
                            Vec::new()
                        };
                        (
                            Message::RequestSuccess(RequestSuccess { data }),
                            Some(ServerEvent::TcpipForward {
                                address: address_to_bind,
                                port,
                            }),
                        )
                    }
                    GlobalRequestKind::CancelTcpipForward {
                        address_to_bind,
                        port_to_bind,
                    } => {
                        let before = self.forwards.len();
                        self.forwards
                            .retain(|(address, port)| *address != address_to_bind || *port != port_to_bind);
                        if self.forwards.len() < before {
                            (
                                Message::RequestSuccess(RequestSuccess { data: Vec::new() }),
                                Some(ServerEvent::CancelTcpipForward {
                                    address: address_to_bind,
                                    port: port_to_bind,
                                }),
                            )
                        } else {
                            (Message::RequestFailure, None)
                        }
                    }
                    GlobalRequestKind::StreamlocalForward { socket_path }
                        if self.config.allow_streamlocal_forward
                            && self.permits(PERMIT_PORT_FORWARDING)
                            && self.forward_count() < self.config.max_forwards
                            && !self.socket_forwards.contains(&socket_path) =>
                    {
                        self.socket_forwards.push(socket_path.clone());
                        (
                            Message::RequestSuccess(RequestSuccess { data: Vec::new() }),
                            Some(ServerEvent::StreamlocalForward { socket_path }),
                        )
                    }
                    GlobalRequestKind::CancelStreamlocalForward { socket_path } => {
                        match self.socket_forwards.iter().position(|path| *path == socket_path) {
                            Some(index) => {
                                self.socket_forwards.remove(index);
                                (
                                    Message::RequestSuccess(RequestSuccess { data: Vec::new() }),
                                    Some(ServerEvent::CancelStreamlocalForward { socket_path }),
                                )
                            }
                            None => (Message::RequestFailure, None),
                        }
                    }
                    GlobalRequestKind::Other { name, data } if name == hostkeys::HOSTKEYS_PROVE => {
                        match self.prove_host_keys(&data) {
                            Ok(data) => (Message::RequestSuccess(RequestSuccess { data }), None),
                            Err(_) => (Message::RequestFailure, None),
                        }
                    }
                    _ => (Message::RequestFailure, None),
                };
                self.events.extend(event);
                if request.want_reply {
                    self.send(&reply)?;
                }
                Ok(())
            }
            Message::ChannelOpenConfirmation(confirmation) => {
                let id = confirmation.recipient_channel;
                let channel = self.channel_mut(id)?;
                if channel.confirmed {
                    return Err(ConnectorError::protocol(format!("channel {id} confirmed twice")));
                }
                channel.confirmed = true;
                channel.remote_id = confirmation.sender_channel;
                channel.remote_window = confirmation.initial_window_size;
                channel.remote_max_packet = confirmation.maximum_packet_size.max(1);
                self.events.push_back(ServerEvent::ChannelConfirmed(ChannelId(id)));
                self.flush_channel(id)
            }
            Message::ChannelOpenFailure(failure) => {
                let id = failure.recipient_channel;
                if self.channel_mut(id)?.confirmed {
                    return Err(ConnectorError::protocol(format!(
                        "channel {id} refused after confirmation"
                    )));
                }
                self.channels.remove(&id);
                self.events.push_back(ServerEvent::ChannelRefused(ChannelId(id)));
                Ok(())
            }
            Message::ChannelOpen(open)
                if self.channels.len() + self.pending_opens.len() >= self.config.max_channels =>
            {
                self.send(&Message::ChannelOpenFailure(ChannelOpenFailure {
                    recipient_channel: open.sender_channel,
                    reason_code: ChannelOpenFailureReason::RESOURCE_SHORTAGE,
                    description: "too many channels".to_owned(),
                    language_tag: String::new(),
                }))
            }
            Message::ChannelOpen(open) if self.config.delegate => {
                // The number is reserved now, so the application can name the channel in its answer.
                let id = self.new_channel_id()?;
                self.events.push_back(ServerEvent::ChannelOpenRequest {
                    channel: ChannelId(id),
                    channel_type: open.channel_type.clone(),
                });
                self.pending_opens.insert(id, open);
                Ok(())
            }
            Message::ChannelOpen(open) => {
                let refusal = match &open.channel_type {
                    ChannelType::Session => None,
                    ChannelType::DirectTcpip { .. } | ChannelType::DirectStreamlocal { .. }
                        if !self.permits(PERMIT_PORT_FORWARDING) =>
                    {
                        Some((
                            ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                            "the certificate permits no forwarding",
                        ))
                    }
                    ChannelType::DirectTcpip {
                        host_to_connect,
                        port_to_connect,
                        ..
                    } => {
                        let allowed = self
                            .config
                            .direct_tcpip_targets
                            .iter()
                            .any(|(host, port)| host == host_to_connect && port == port_to_connect);
                        (!allowed).then_some((ChannelOpenFailureReason::CONNECT_FAILED, "target refused"))
                    }
                    ChannelType::DirectStreamlocal { socket_path } => {
                        let allowed = self.config.direct_streamlocal_targets.contains(socket_path);
                        (!allowed).then_some((ChannelOpenFailureReason::CONNECT_FAILED, "socket refused"))
                    }
                    _ => Some((
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "only session, direct-tcpip and direct-streamlocal channels",
                    )),
                };
                if let Some((reason_code, description)) = refusal {
                    return self.send(&Message::ChannelOpenFailure(ChannelOpenFailure {
                        recipient_channel: open.sender_channel,
                        reason_code,
                        description: description.to_owned(),
                        language_tag: String::new(),
                    }));
                }
                let id = self.new_channel_id()?;
                self.channels.insert(
                    id,
                    Channel {
                        confirmed: true,
                        session: open.channel_type == ChannelType::Session,
                        started: false,
                        remote_id: open.sender_channel,
                        remote_window: open.initial_window_size,
                        remote_max_packet: open.maximum_packet_size.max(1),
                        local_window: LOCAL_WINDOW,
                        consumed: 0,
                        pending: VecDeque::new(),
                        pending_stderr: VecDeque::new(),
                        eof_requested: false,
                        eof_sent: false,
                        close_requested: false,
                        close_sent: false,
                        outstanding_requests: 0,
                    },
                );
                match open.channel_type {
                    ChannelType::DirectTcpip {
                        host_to_connect,
                        port_to_connect,
                        ..
                    } => self.events.push_back(ServerEvent::DirectTcpip {
                        channel: ChannelId(id),
                        host: host_to_connect,
                        port: port_to_connect,
                    }),
                    ChannelType::DirectStreamlocal { socket_path } => {
                        self.events.push_back(ServerEvent::DirectStreamlocal {
                            channel: ChannelId(id),
                            socket_path,
                        });
                    }
                    _ => {}
                }
                self.send(&Message::ChannelOpenConfirmation(ChannelOpenConfirmation {
                    recipient_channel: open.sender_channel,
                    sender_channel: id,
                    initial_window_size: LOCAL_WINDOW,
                    maximum_packet_size: LOCAL_MAX_PACKET,
                    data: Vec::new(),
                }))
            }
            Message::ChannelRequest(request) if self.config.delegate => {
                let id = request.recipient_channel;
                self.confirmed_channel(id)?;
                self.events.push_back(ServerEvent::ChannelRequest {
                    channel: ChannelId(id),
                    request: request.request,
                    want_reply: request.want_reply,
                });
                Ok(())
            }
            Message::ChannelExtendedData(data) => {
                let id = data.recipient_channel;
                self.take_window(id, data.data.len())?;
                if self.config.auto_window_adjust {
                    self.credit(id, data.data.len())?;
                }
                self.events.push_back(ServerEvent::ExtendedData {
                    channel: ChannelId(id),
                    data_type_code: data.data_type_code,
                    data: data.data,
                });
                Ok(())
            }
            Message::ChannelRequest(request) => {
                let id = request.recipient_channel;
                let permitted = match &request.request {
                    ChannelRequestKind::Pty(_) => self.permits("permit-pty"),
                    ChannelRequestKind::X11 { .. } => self.permits("permit-X11-forwarding"),
                    ChannelRequestKind::Other { name, .. } if name == AUTH_AGENT_REQUEST => {
                        self.permits("permit-agent-forwarding")
                    }
                    _ => true,
                };
                let open = self.confirmed_channel(id)?;
                let (remote_id, close_sent) = (open.remote_id, open.close_sent);
                let starts = matches!(
                    request.request,
                    ChannelRequestKind::Exec { .. } | ChannelRequestKind::Shell | ChannelRequestKind::Subsystem { .. }
                );
                // Every request below is for a session, and only one program runs on it (RFC 4254 section 6.5).
                let refused = !permitted || !open.session || (starts && open.started);
                open.started |= starts && !refused;
                let accepted = match request.request {
                    _ if refused => false,
                    ChannelRequestKind::Exec { command } => {
                        self.events.push_back(ServerEvent::Exec {
                            channel: ChannelId(id),
                            command,
                        });
                        true
                    }
                    ChannelRequestKind::Subsystem { name } => {
                        self.events.push_back(ServerEvent::Subsystem {
                            channel: ChannelId(id),
                            name,
                        });
                        true
                    }
                    ChannelRequestKind::Other { name, .. }
                        if name == AUTH_AGENT_REQUEST && self.config.allow_agent_forwarding =>
                    {
                        self.agent_sessions.insert(id);
                        self.events
                            .push_back(ServerEvent::AgentForwardingRequested(ChannelId(id)));
                        true
                    }
                    ChannelRequestKind::X11 {
                        single_connection,
                        auth_protocol,
                        auth_cookie,
                        screen_number,
                    } if self.config.allow_x11_forwarding => {
                        self.x11_sessions.insert(id);
                        self.events.push_back(ServerEvent::X11ForwardingRequested {
                            channel: ChannelId(id),
                            single_connection,
                            auth_protocol,
                            auth_cookie,
                            screen_number,
                        });
                        true
                    }
                    ChannelRequestKind::Shell => {
                        self.events.push_back(ServerEvent::Shell(ChannelId(id)));
                        true
                    }
                    request @ (ChannelRequestKind::Pty(_)
                    | ChannelRequestKind::WindowChange { .. }
                    | ChannelRequestKind::Env { .. }
                    | ChannelRequestKind::Signal { .. }) => {
                        self.events.push_back(ServerEvent::SessionRequest {
                            channel: ChannelId(id),
                            request,
                        });
                        true
                    }
                    _ => false,
                };
                // Nothing more goes out on a channel once our CLOSE did (RFC 4254 section 5.3).
                if request.want_reply && !close_sent {
                    if accepted {
                        self.send(&Message::ChannelSuccess(ChannelSuccess {
                            recipient_channel: remote_id,
                        }))?;
                    } else {
                        self.send(&Message::ChannelFailure(ChannelFailure {
                            recipient_channel: remote_id,
                        }))?;
                    }
                }
                Ok(())
            }
            Message::ChannelData(data) => {
                let id = data.recipient_channel;
                self.take_window(id, data.data.len())?;
                // Keep the client's window open: the application takes the data from the events.
                if self.config.auto_window_adjust {
                    self.credit(id, data.data.len())?;
                }
                self.events.push_back(ServerEvent::Data {
                    channel: ChannelId(id),
                    data: data.data,
                });
                Ok(())
            }
            Message::ChannelWindowAdjust(adjust) => {
                let id = adjust.recipient_channel;
                let channel = self.confirmed_channel(id)?;
                channel.remote_window = channel.remote_window.saturating_add(adjust.bytes_to_add);
                self.flush_channel(id)
            }
            Message::ChannelEof(eof) => {
                self.confirmed_channel(eof.recipient_channel)?;
                self.events
                    .push_back(ServerEvent::Eof(ChannelId(eof.recipient_channel)));
                Ok(())
            }
            Message::ChannelClose(close) => {
                let id = close.recipient_channel;
                self.confirmed_channel(id)?;
                self.close_now(id)?;
                self.channels.remove(&id);
                self.agent_sessions.remove(&id);
                self.x11_sessions.remove(&id);
                self.events.push_back(ServerEvent::Closed(ChannelId(id)));
                Ok(())
            }
            Message::ChannelSuccess(m) => self.handle_request_result(m.recipient_channel, true),
            Message::ChannelFailure(m) => self.handle_request_result(m.recipient_channel, false),
            other => Err(ConnectorError::protocol(format!(
                "unexpected message {} from the client",
                other.number()
            ))),
        }
    }

    fn handle_request_result(&mut self, id: u32, success: bool) -> ConnectorResult<()> {
        let channel = self.confirmed_channel(id)?;
        if channel.outstanding_requests == 0 {
            return Err(ConnectorError::protocol("channel request answer without a request"));
        }
        channel.outstanding_requests -= 1;
        self.events.push_back(ServerEvent::ChannelRequestResult {
            channel: ChannelId(id),
            success,
        });
        Ok(())
    }

    fn handle_kex(&mut self, message: Message, payload: &[u8]) -> ConnectorResult<()> {
        match (core::mem::replace(&mut self.kex, Kex::Idle), message) {
            (Kex::Idle, Message::KexInit(theirs)) => {
                // The client starts a rekey: answer with ours.
                let ours = encode_vec(&self.kexinit()?)?;
                self.packets.send(&ours, &mut self.output)?;
                self.kex = Kex::AwaitKexInit { ours };
                self.bytes_since_kex = 0;
                self.handle_kex(Message::KexInit(theirs), payload)
            }
            (Kex::AwaitKexInit { ours }, Message::KexInit(client)) => {
                let Message::KexInit(server) = Message::decode_payload(&ours)? else {
                    unreachable!("our own KEXINIT");
                };
                let negotiated = negotiate(&client, &server)?;
                // A guessed first key exchange packet (RFC 4253 section 7) is used when the guess was right
                // and ignored when it was wrong.
                self.skip_guessed_packet = crate::negotiate::wrong_guess(&client, &server);
                if !self.initial_kex_done {
                    self.strict_kex = client.kex_algorithms.contains(KEX_STRICT_C);
                    self.client_takes_ext_info = client.kex_algorithms.contains(EXT_INFO_C);
                    // Strict key exchange: the client's KEXINIT must be its very first packet.
                    if self.strict_kex && self.peer_kexinit_seq != 0 {
                        return Err(ConnectorError::protocol(
                            "strict key exchange: KEXINIT was not the first packet",
                        ));
                    }
                }
                self.kex = Kex::AwaitInit {
                    ours,
                    theirs: payload.to_vec(),
                    negotiated,
                };
                Ok(())
            }
            (
                Kex::AwaitInit {
                    ours,
                    theirs,
                    negotiated,
                },
                Message::KexMethod(raw),
            ) => {
                let init: KexEcdhInit = raw.decode_as()?;
                let client_identification = self.client_identification.clone().unwrap_or_default();
                let server_identification = self.identification.to_line();
                let transcript = Transcript {
                    client_identification: client_identification.as_bytes(),
                    server_identification: server_identification.as_bytes(),
                    client_kexinit: &theirs,
                    server_kexinit: &ours,
                };
                let (host_key, signer, algorithm) = self.host_key_for(&negotiated.host_key)?;
                let (reply, output) =
                    EcdhExchange::server_reply(negotiated.kex, &transcript, &init, &host_key, |hash| {
                        signer.sign(&algorithm, hash)
                    })?;
                self.rsa_proof_algorithm = if algorithm == "rsa-sha2-256" {
                    "rsa-sha2-256"
                } else {
                    "rsa-sha2-512"
                };
                let session_id = self
                    .session_id
                    .get_or_insert_with(|| output.exchange_hash.clone())
                    .clone();
                let keys = SessionKeys::derive(
                    &output,
                    &session_id,
                    negotiated.client_to_server.key_sizes(),
                    negotiated.server_to_client.key_sizes(),
                );
                let sealer = PacketSealer::new(negotiated.server_to_client, &keys.server_to_client)?;
                let opener = PacketOpener::new(negotiated.client_to_server, &keys.client_to_server)?;
                self.packets.send(&encode_vec(&reply)?, &mut self.output)?;
                self.packets.send(&encode_vec(&Message::NewKeys)?, &mut self.output)?;
                self.packets
                    .set_sealer(sealer, negotiated.compression_server_to_client, self.strict_kex);
                // Right after the first NEWKEYS (RFC 8308 section 2.4). Without `server-sig-algs` a client
                // cannot know that an RSA key may sign with SHA-2, and OpenSSH then skips it.
                if !self.initial_kex_done && self.client_takes_ext_info {
                    let algorithms = USER_SIGNATURE_ALGORITHMS.into_iter().collect::<NameList>();
                    let ext_info = Message::ExtInfo(ExtInfo {
                        extensions: vec![Extension::with_name_list(SERVER_SIG_ALGS, &algorithms)?],
                    });
                    self.packets.send(&encode_vec(&ext_info)?, &mut self.output)?;
                }
                self.kex = Kex::AwaitNewKeys {
                    opener,
                    compression: negotiated.compression_client_to_server,
                };
                Ok(())
            }
            (Kex::AwaitNewKeys { opener, compression }, Message::NewKeys) => {
                self.packets.set_opener(opener, compression, self.strict_kex);
                self.initial_kex_done = true;
                let authenticated_after = self.authenticated_after_deferred.take();
                for (index, payload) in self.deferred.take().into_iter().enumerate() {
                    self.count_bytes(payload.len());
                    self.packets.send(&payload, &mut self.output)?;
                    if authenticated_after == Some(index + 1) {
                        self.packets.authenticated();
                    }
                }
                let ids: Vec<u32> = self.channels.keys().copied().collect();
                for id in ids {
                    self.flush_channel(id)?;
                }
                self.events.push_back(ServerEvent::KeyExchangeDone);
                Ok(())
            }
            (_, message) => Err(ConnectorError::protocol(format!(
                "unexpected message {} during the key exchange",
                message.number()
            ))),
        }
    }

    fn handle_userauth(&mut self, request: ironssh_pdu::UserauthRequest) -> ConnectorResult<()> {
        if self.authenticated {
            // Requests sent ahead of the success are to be ignored (RFC 4252 section 5.3).
            return Ok(());
        }
        if request.service_name != SERVICE_CONNECTION {
            return Err(ConnectorError::protocol("unexpected authentication request"));
        }
        if self.pending_auth.is_some() {
            // A client need not wait for an answer before its next request (RFC 4252 section 5.1).
            let limit =
                usize::try_from(self.config.max_auth_tries).map_or(MAX_QUEUED_AUTH, |max| max.min(MAX_QUEUED_AUTH));
            if self.queued_auth.len() >= limit {
                return Err(ConnectorError::protocol("too many authentication requests at once"));
            }
            self.queued_auth.push_back(request);
            return Ok(());
        }
        // Not all of them fail: a new request abandons the exchange of the last one.
        self.auth_requests += 1;
        if self.auth_requests > MAX_AUTH_REQUESTS {
            return self.end_login("too many authentication requests");
        }
        self.keyboard_interactive_user = None;
        // The first request may be `none`, to learn the methods.
        self.auth_failure_counts = self.auth_requests > 1 || !matches!(request.method, AuthMethod::None);
        self.gssapi = None;
        if !self.offered_methods().contains(&request.method.name()) {
            return self.auth_failure();
        }
        if let AuthMethod::KeyboardInteractive { .. } = &request.method {
            let info = UserauthInfoRequest {
                name: String::new(),
                instruction: String::new(),
                language_tag: String::new(),
                prompts: self
                    .config
                    .keyboard_interactive
                    .iter()
                    .map(|(prompt, echo)| Prompt {
                        prompt: prompt.clone(),
                        echo: *echo,
                    })
                    .collect(),
            };
            self.keyboard_interactive_user = Some(request.user_name);
            return self.send_payload(&encode_vec(&info)?);
        }
        if let AuthMethod::GssapiWithMic { mechanisms } = &request.method {
            let acceptor = match &self.config.kerberos {
                Some(settings) if mechanisms.iter().any(|oid| oid == KRB5_MECHANISM_OID) => {
                    KerberosAcceptor::new(settings)
                }
                _ => return self.auth_failure(),
            };
            let Ok(acceptor) = acceptor else {
                return self.auth_failure();
            };
            self.gssapi = Some((request.user_name, Box::new(acceptor)));
            return self.send_payload(&encode_vec(&UserauthGssapiResponse {
                mechanism: KRB5_MECHANISM_OID.to_vec(),
            })?);
        }
        match &request.method {
            // A success would tell the client that its password was changed.
            AuthMethod::Password(password) if password.new_password.is_some() => return self.auth_failure(),
            // Not worth a signature, which may take the user's touch.
            AuthMethod::PublicKey {
                algorithm, public_key, ..
            } if !can_verify(algorithm, public_key) => return self.auth_failure(),
            _ => {}
        }
        if self.config.delegate {
            return self.delegate_userauth(request);
        }
        let user = request.user_name.clone();
        // Whether the key may log in, with the certificate that says so, if one does.
        let authorized_key = |config: &ServerConfig, public_key: &[u8]| {
            let is_listed = config
                .authorized_keys
                .iter()
                .any(|(name, key)| *name == user && key == public_key);
            if is_listed {
                return Some(None);
            }
            let now = crate::user_cert::unix_now();
            crate::check_user_certificate(public_key, &user, &config.trusted_user_ca_keys, &[], now)
                .ok()
                .map(Some)
        };
        // A query (RFC 4252 section 7), as OpenSSH sends before signing: `SSH_MSG_USERAUTH_PK_OK` for a key
        // that would be accepted.
        if let AuthMethod::PublicKey {
            algorithm,
            public_key,
            signature: None,
        } = &request.method
        {
            if authorized_key(&self.config, public_key).is_none() {
                return self.auth_failure();
            }
            let pk_ok = UserauthPkOk {
                algorithm: algorithm.clone(),
                public_key: public_key.clone(),
            };
            return self.send_payload(&encode_vec(&pk_ok)?);
        }
        let method = match &request.method {
            AuthMethod::Password(password) => self
                .config
                .passwords
                .iter()
                .any(|(name, accepted)| *name == user && *accepted == password.password)
                .then_some("password"),
            AuthMethod::PublicKey {
                algorithm,
                public_key,
                signature: Some(signature),
            } => {
                let authorized = authorized_key(&self.config, public_key);
                let session_id = self.session_id.clone().unwrap_or_default();
                let verified = authorized.is_some()
                    && request.signed_data(&session_id).is_ok_and(|data| {
                        HostKey::parse(public_key).is_ok_and(|key| key.verify(algorithm, &data, signature).is_ok())
                    });
                if verified {
                    self.certificate_extensions = authorized
                        .flatten()
                        .and_then(|key| key.certificate().map(|certificate| certificate.extensions().to_vec()));
                }
                verified.then_some("publickey")
            }
            _ => None,
        };
        match method {
            Some(method) => {
                self.send_auth_success()?;
                if self.config.announce_host_keys {
                    let keys: Vec<&[u8]> = self.host_keys().map(UserKey::public_key_blob).collect();
                    self.send(&Message::GlobalRequest(GlobalRequest {
                        want_reply: false,
                        request: GlobalRequestKind::Other {
                            name: hostkeys::HOSTKEYS.to_owned(),
                            data: hostkeys::encode_strings(&keys)?,
                        },
                    }))?;
                }
                self.events.push_back(ServerEvent::Authenticated {
                    user,
                    method: method.to_owned(),
                });
                Ok(())
            }
            None => self.auth_failure(),
        }
    }

    fn delegate_userauth(&mut self, request: ironssh_pdu::UserauthRequest) -> ConnectorResult<()> {
        let attempt = match &request.method {
            AuthMethod::Password(password) => Some(AuthAttempt::Password(Zeroizing::new(password.password.clone()))),
            // A query: any key may be tried; the signed attempt is what the application judges.
            AuthMethod::PublicKey {
                algorithm,
                public_key,
                signature: None,
            } => {
                let pk_ok = UserauthPkOk {
                    algorithm: algorithm.clone(),
                    public_key: public_key.clone(),
                };
                return self.send_payload(&encode_vec(&pk_ok)?);
            }
            AuthMethod::PublicKey {
                algorithm,
                public_key,
                signature: Some(signature),
            } => {
                let session_id = self.session_id.clone().unwrap_or_default();
                let verified = request.signed_data(&session_id).is_ok_and(|data| {
                    HostKey::parse(public_key).is_ok_and(|key| key.verify(algorithm, &data, signature).is_ok())
                });
                verified.then(|| AuthAttempt::PublicKey {
                    algorithm: algorithm.clone(),
                    public_key: public_key.clone(),
                })
            }
            _ => None,
        };
        match attempt {
            Some(attempt) => {
                self.pending_auth = Some((request.user_name.clone(), attempt.method()));
                self.events.push_back(ServerEvent::AuthRequest {
                    user: request.user_name,
                    attempt,
                });
                Ok(())
            }
            None => self.auth_failure(),
        }
    }

    /// A `gssapi-with-mic` message: the client's context tokens, then its MIC ([RFC 4462] section 3).
    ///
    /// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462#section-3
    fn handle_gssapi(&mut self, raw: &RawMessage) -> ConnectorResult<()> {
        let Some((user, mut acceptor)) = self.gssapi.take() else {
            return Err(ConnectorError::protocol("no gssapi-with-mic exchange under way"));
        };
        match raw.number {
            msg::USERAUTH_GSSAPI_TOKEN if !acceptor.is_complete() => {
                let token: UserauthGssapiToken = raw.decode_as()?;
                let Ok(reply) = acceptor.step(&token.token) else {
                    return self.auth_failure();
                };
                self.gssapi = Some((user, acceptor));
                if reply.is_empty() {
                    Ok(())
                } else {
                    self.send_payload(&encode_vec(&UserauthGssapiToken { token: reply })?)
                }
            }
            msg::USERAUTH_GSSAPI_MIC if acceptor.is_complete() => {
                let mic: UserauthGssapiMic = raw.decode_as()?;
                let session_id = self.session_id.clone().unwrap_or_default();
                let data = gssapi_mic_data(&session_id, &user, SERVICE_CONNECTION)?;
                let principal = match (acceptor.verify_mic(&data, &mic.mic), acceptor.client_principal()) {
                    (Ok(()), Some(principal)) => principal,
                    _ => return self.auth_failure(),
                };
                let attempt = AuthAttempt::GssapiWithMic { principal };
                if self.config.delegate {
                    self.pending_auth = Some((user.clone(), attempt.method()));
                    self.events.push_back(ServerEvent::AuthRequest { user, attempt });
                    return Ok(());
                }
                let AuthAttempt::GssapiWithMic { principal } = &attempt else {
                    return self.auth_failure();
                };
                let allowed = self
                    .config
                    .kerberos_principals
                    .iter()
                    .any(|(name, allowed)| *name == user && allowed.eq_ignore_ascii_case(principal));
                if !allowed {
                    return self.auth_failure();
                }
                self.pending_auth = Some((user, attempt.method()));
                self.accept_auth()
            }
            // `SSH_MSG_USERAUTH_GSSAPI_EXCHANGE_COMPLETE` is for contexts without integrity, which this server
            // does not take; error tokens end the attempt.
            msg::USERAUTH_GSSAPI_EXCHANGE_COMPLETE | msg::USERAUTH_GSSAPI_ERRTOK => self.auth_failure(),
            other => Err(ConnectorError::protocol(format!(
                "unexpected gssapi-with-mic message {other}"
            ))),
        }
    }

    /// The answers to the `keyboard-interactive` prompts.
    fn keyboard_interactive_answers(&mut self, answers: Vec<String>) -> ConnectorResult<()> {
        let user = self.keyboard_interactive_user.take().unwrap_or_default();
        if answers.len() != self.config.keyboard_interactive.len() {
            return self.auth_failure();
        }
        let attempt = AuthAttempt::KeyboardInteractive(answers);
        if self.config.delegate {
            self.pending_auth = Some((user.clone(), attempt.method()));
            self.events.push_back(ServerEvent::AuthRequest { user, attempt });
            return Ok(());
        }
        let AuthAttempt::KeyboardInteractive(answers) = &attempt else {
            return self.auth_failure();
        };
        let accepted = self
            .config
            .keyboard_interactive
            .iter()
            .zip(answers)
            .any(|((_, echo), answer)| {
                !echo
                    && self
                        .config
                        .passwords
                        .iter()
                        .any(|(name, password)| *name == user && password == answer)
            });
        if !accepted {
            return self.auth_failure();
        }
        self.pending_auth = Some((user, attempt.method()));
        self.accept_auth()
    }

    /// [`ServerConfig::auth_methods`] this server can run.
    fn offered_methods(&self) -> Vec<&str> {
        self.config
            .auth_methods
            .iter()
            .map(String::as_str)
            .filter(|method| match *method {
                "publickey" | "password" => true,
                "gssapi-with-mic" => self.config.kerberos.is_some(),
                "keyboard-interactive" => !self.config.keyboard_interactive.is_empty(),
                _ => false,
            })
            .collect()
    }

    /// `requested`, or for 0 a free port of 40000..=65535 for `address`, taken in turn.
    fn allocate_port(&mut self, address: &str, requested: u32) -> Option<u32> {
        if requested != 0 {
            return Some(requested);
        }
        for _ in 40000..=65535u32 {
            self.next_forward_port = if self.next_forward_port >= 65535 {
                40000
            } else {
                self.next_forward_port + 1
            };
            let port = self.next_forward_port;
            if !self.forwards.iter().any(|(a, p)| a == address && *p == port) {
                return Some(port);
            }
        }
        None
    }

    /// The remote forwards of the client.
    pub fn forward_count(&self) -> usize {
        self.forwards.len() + self.socket_forwards.len()
    }

    fn end_login(&mut self, reason: &str) -> ConnectorResult<()> {
        self.disconnect(DisconnectReason::NO_MORE_AUTH_METHODS_AVAILABLE, reason)?;
        Err(ConnectorError::protocol(reason))
    }

    fn auth_failure(&mut self) -> ConnectorResult<()> {
        if core::mem::take(&mut self.auth_failure_counts) {
            self.auth_failures += 1;
            if self.auth_failures >= self.config.max_auth_tries {
                return self.end_login("too many authentication failures");
            }
        }
        let methods: NameList = self.offered_methods().into_iter().collect();
        self.send(&Message::UserauthFailure(UserauthFailure {
            authentications_that_can_continue: methods,
            partial_success: false,
        }))
    }

    /// The key exchange's host key, then the others.
    fn host_keys(&self) -> impl Iterator<Item = &UserKey> {
        core::iter::once(&self.config.host_key).chain(&self.config.extra_host_keys)
    }

    /// Signs for each requested key, which must all be ours; RSA keys sign with `rsa-sha2-512`.
    /// RSA keys sign with the algorithm of the key exchange when that is an RSA one: OpenSSH's client accepts
    /// no other then.
    fn prove_host_keys(&self, data: &[u8]) -> ConnectorResult<Vec<u8>> {
        let session_id = self.session_id.as_deref().unwrap_or_default();
        let mut signatures = Vec::new();
        for blob in hostkeys::decode_strings(data)? {
            let key = self
                .host_keys()
                .find(|key| key.public_key_blob() == blob.as_slice())
                .ok_or_else(|| ConnectorError::protocol("proof asked for a key that is not ours"))?;
            let algorithm = key.signature_algorithm(Some(&NameList::from([self.rsa_proof_algorithm])));
            signatures.push(key.sign(algorithm, &hostkeys::prove_data(session_id, &blob)?)?);
        }
        hostkeys::encode_strings(&signatures)
    }

    /// Sends `SSH_MSG_USERAUTH_SUCCESS`, after which delayed compression starts in both directions.
    fn send_auth_success(&mut self) -> ConnectorResult<()> {
        self.authenticated = true;
        self.login_slot = None;
        self.queued_auth.clear();
        let payload = encode_vec(&Message::UserauthSuccess)?;
        if self.kex_in_progress() {
            self.deferred.push(payload)?;
            self.authenticated_after_deferred = Some(self.deferred.len());
            return Ok(());
        }
        // Delayed compression starts right after the message, before the rekey it may make due.
        self.count_bytes(payload.len());
        self.packets.send(&payload, &mut self.output)?;
        self.packets.authenticated();
        self.rekey_if_due()
    }

    /// Delegate mode: accepts the login of the last [`ServerEvent::AuthRequest`].
    pub fn accept_auth(&mut self) -> ConnectorResult<()> {
        let (user, method) = self.pending_auth.take().ok_or(ConnectorError::InvalidState {
            reason: "no authentication request to answer",
        })?;
        self.send_auth_success()?;
        self.events.push_back(ServerEvent::Authenticated {
            user,
            method: method.to_owned(),
        });
        Ok(())
    }

    /// Delegate mode: refuses the login of the last [`ServerEvent::AuthRequest`]; the client may try again.
    pub fn reject_auth(&mut self) -> ConnectorResult<()> {
        self.pending_auth.take().ok_or(ConnectorError::InvalidState {
            reason: "no authentication request to answer",
        })?;
        self.auth_failure()?;
        while self.pending_auth.is_none()
            && let Some(request) = self.queued_auth.pop_front()
        {
            self.handle_userauth(request)?;
        }
        Ok(())
    }

    /// Delegate mode: confirms a channel of [`ServerEvent::ChannelOpenRequest`].
    pub fn accept_channel(&mut self, channel: ChannelId) -> ConnectorResult<()> {
        let open = self
            .pending_opens
            .remove(&channel.0)
            .ok_or(ConnectorError::InvalidState {
                reason: "no channel open request with that number",
            })?;
        self.channels.insert(
            channel.0,
            Channel {
                confirmed: true,
                session: open.channel_type == ChannelType::Session,
                started: false,
                remote_id: open.sender_channel,
                remote_window: open.initial_window_size,
                remote_max_packet: open.maximum_packet_size.max(1),
                local_window: LOCAL_WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
                pending_stderr: VecDeque::new(),
                eof_requested: false,
                eof_sent: false,
                close_requested: false,
                close_sent: false,
                outstanding_requests: 0,
            },
        );
        self.send(&Message::ChannelOpenConfirmation(ChannelOpenConfirmation {
            recipient_channel: open.sender_channel,
            sender_channel: channel.0,
            initial_window_size: LOCAL_WINDOW,
            maximum_packet_size: LOCAL_MAX_PACKET,
            data: Vec::new(),
        }))
    }

    /// Delegate mode: refuses a channel of [`ServerEvent::ChannelOpenRequest`].
    pub fn reject_channel(
        &mut self,
        channel: ChannelId,
        reason_code: ChannelOpenFailureReason,
        description: &str,
    ) -> ConnectorResult<()> {
        let open = self
            .pending_opens
            .remove(&channel.0)
            .ok_or(ConnectorError::InvalidState {
                reason: "no channel open request with that number",
            })?;
        self.send(&Message::ChannelOpenFailure(ChannelOpenFailure {
            recipient_channel: open.sender_channel,
            reason_code,
            description: description.to_owned(),
            language_tag: String::new(),
        }))
    }

    /// Delegate mode: answers a [`ServerEvent::ChannelRequest`] that wants a reply (in order, per channel).
    pub fn request_reply(&mut self, channel: ChannelId, success: bool) -> ConnectorResult<()> {
        let recipient_channel = self.peer_channel(channel)?;
        if success {
            self.send(&Message::ChannelSuccess(ChannelSuccess { recipient_channel }))
        } else {
            self.send(&Message::ChannelFailure(ChannelFailure { recipient_channel }))
        }
    }

    /// Delegate mode: answers a [`ServerEvent::GlobalRequest`] that wants a reply (in order): `Some` with the
    /// request-specific data of a success (such as the bound port of `tcpip-forward` for port 0), or `None`.
    pub fn global_reply(&mut self, success: Option<Vec<u8>>) -> ConnectorResult<()> {
        match success {
            Some(data) => self.send(&Message::RequestSuccess(RequestSuccess { data })),
            None => self.send(&Message::RequestFailure),
        }
    }

    /// Delegate mode: records a `tcpip-forward` the application set up, so that
    /// [`open_forwarded`](Self::open_forwarded) accepts its address and port.
    pub fn add_forward(&mut self, address: &str, port: u32) {
        self.forwards.push((address.to_owned(), port));
    }

    /// Delegate mode: forgets a `tcpip-forward` (after `cancel-tcpip-forward`).
    pub fn remove_forward(&mut self, address: &str, port: u32) {
        self.forwards.retain(|(a, p)| a != address || *p != port);
    }

    /// Delegate mode: records a `streamlocal-forward@openssh.com` the application set up, so that
    /// [`open_forwarded_streamlocal`](Self::open_forwarded_streamlocal) accepts its socket.
    pub fn add_socket_forward(&mut self, socket_path: &str) {
        self.socket_forwards.push(socket_path.to_owned());
    }

    /// Delegate mode: forgets a `streamlocal-forward@openssh.com`.
    pub fn remove_socket_forward(&mut self, socket_path: &str) {
        self.socket_forwards.retain(|path| path != socket_path);
    }

    /// Sends a channel request (such as `exit-signal`, or one relayed from elsewhere). With `want_reply`,
    /// [`ServerEvent::ChannelRequestResult`] follows, unless the client closes the channel first.
    pub fn send_channel_request(
        &mut self,
        channel: ChannelId,
        request: ChannelRequestKind,
        want_reply: bool,
    ) -> ConnectorResult<()> {
        let recipient_channel = self.peer_channel(channel)?;
        if want_reply && let Some(channel) = self.channels.get_mut(&channel.0) {
            channel.outstanding_requests += 1;
        }
        self.send(&Message::ChannelRequest(ChannelRequest {
            recipient_channel,
            want_reply,
            request,
        }))
    }

    /// Reopens the client's window by `len` bytes of channel data the application has taken, with
    /// [`ServerConfig::auto_window_adjust`] off. An unknown or closed channel is ignored.
    pub fn consume(&mut self, channel: ChannelId, len: usize) -> ConnectorResult<()> {
        if self.channels.contains_key(&channel.0) {
            self.credit(channel.0, len)?;
        }
        Ok(())
    }

    /// Takes `len` bytes of channel data from the window granted to the client: a client that sends more than
    /// it was granted (or a packet over the maximum) breaks the protocol, and would otherwise make the
    /// application buffer without bound.
    fn take_window(&mut self, id: u32, len: usize) -> ConnectorResult<()> {
        let channel = self.confirmed_channel(id)?;
        let len = u32::try_from(len).map_err(|_| ConnectorError::protocol("channel data too long"))?;
        if len > channel.local_window || len > LOCAL_MAX_PACKET {
            return Err(ConnectorError::protocol("the client overran the channel window"));
        }
        channel.local_window -= len;
        Ok(())
    }

    /// Counts consumed data and sends a window adjust once half the window is used.
    fn credit(&mut self, id: u32, len: usize) -> ConnectorResult<()> {
        let channel = self.channel_mut(id)?;
        // Never more than what was received and not yet credited.
        let outstanding = LOCAL_WINDOW
            .saturating_sub(channel.local_window)
            .saturating_sub(channel.consumed);
        channel.consumed += u32::try_from(len).unwrap_or(u32::MAX).min(outstanding);
        // Nothing more goes out on a channel once our CLOSE did (RFC 4254 section 5.3).
        if channel.consumed >= LOCAL_WINDOW / 2 && !channel.close_sent {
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

    /// Bytes queued on a channel (standard output and error) that the client's window has not let out yet; 0
    /// for an unknown channel. A relay holds its other side back while this grows.
    pub fn queued_len(&self, channel: ChannelId) -> usize {
        self.channels
            .get(&channel.0)
            .map_or(0, |open| open.pending.len() + open.pending_stderr.len())
    }

    /// Whether something is queued until the client does its part: opens a window, or ends a key exchange.
    pub fn awaits_client(&self) -> bool {
        self.kex_in_progress()
            || self
                .channels
                .values()
                .any(|open| !open.close_sent && !(open.pending.is_empty() && open.pending_stderr.is_empty()))
    }

    /// Queues standard error data (`SSH_EXTENDED_DATA_STDERR`), sent after the queued standard output.
    pub fn send_stderr(&mut self, channel: ChannelId, data: &[u8]) -> ConnectorResult<()> {
        let open = self.user_channel(channel)?;
        if open.eof_requested {
            return Err(ConnectorError::InvalidState {
                reason: "EOF already sent on the channel",
            });
        }
        open.pending_stderr.extend(data);
        self.flush_channel(channel.0)
    }

    /// Sends what the client's window allows of a channel's queued data, then EOF if asked.
    fn flush_channel(&mut self, id: u32) -> ConnectorResult<()> {
        loop {
            // Nothing leaves during a key exchange: the data stays queued (and so does the backpressure).
            if self.kex_in_progress() {
                return Ok(());
            }
            let Some(channel) = self.channels.get_mut(&id) else {
                return Ok(());
            };
            if channel.close_sent || !channel.confirmed {
                return Ok(());
            }
            // Standard output first, then standard error (`SSH_EXTENDED_DATA_STDERR`).
            let stderr = channel.pending.is_empty() && !channel.pending_stderr.is_empty();
            let queued = if stderr {
                channel.pending_stderr.len()
            } else {
                channel.pending.len()
            };
            let len = queued.min(
                usize::try_from(
                    channel
                        .remote_window
                        .min(channel.remote_max_packet)
                        .min(LOCAL_MAX_PACKET),
                )
                .unwrap_or(usize::MAX),
            );
            if len == 0 {
                if queued != 0 {
                    return Ok(());
                }
                let remote_id = channel.remote_id;
                let close = channel.close_requested;
                if channel.eof_requested && !channel.eof_sent {
                    channel.eof_sent = true;
                    self.send(&Message::ChannelEof(ChannelEof {
                        recipient_channel: remote_id,
                    }))?;
                }
                if close {
                    self.close_now(id)?;
                }
                return Ok(());
            }
            let queue = if stderr {
                &mut channel.pending_stderr
            } else {
                &mut channel.pending
            };
            let data = take_front(queue, len);
            channel.remote_window -= u32::try_from(len).unwrap_or(u32::MAX);
            let recipient_channel = channel.remote_id;
            if stderr {
                self.send(&Message::ChannelExtendedData(ChannelExtendedData {
                    recipient_channel,
                    data_type_code: EXTENDED_DATA_STDERR,
                    data,
                }))?;
            } else {
                self.send(&Message::ChannelData(ChannelData {
                    recipient_channel,
                    data,
                }))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ironssh_pdu::UserauthRequest;

    use super::*;
    use crate::{AuthMethodKind, ClientConnector, Config, Credentials, HostKeyPolicy};

    /// `none` did not count as a failure, so that a client went on for ever with it; only the first is free. Nor did the
    /// requests that never end, such as the prompts that nobody answers.
    #[test]
    fn endless_logins_are_bounded() {
        let keyboard_interactive = AuthMethod::KeyboardInteractive {
            language_tag: String::new(),
            submethods: String::new(),
        };
        for (method, range) in [(AuthMethod::None, 2..=7), (keyboard_interactive, 1000..=1025)] {
            let key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).unwrap();
            let mut server_config = ServerConfig::new(UserKey::from_picky(key).unwrap());
            server_config.keyboard_interactive = vec![("Password: ".to_owned(), false)];
            server_config.delegate = true;
            let mut server = ServerConnector::new(server_config).unwrap();
            let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
            config.auth_methods = vec![AuthMethodKind::Password];
            let mut client = ClientConnector::new(config).unwrap();
            // The client's own attempt stays without an answer until the key exchange is over.
            while !matches!(server.poll_event(), Some(ServerEvent::AuthRequest { .. })) {
                server.receive(&client.take_output()).unwrap();
                client.receive(&server.take_output()).unwrap();
            }
            server.reject_auth().unwrap();
            let request = encode_vec(&Message::UserauthRequest(UserauthRequest {
                user_name: "user".to_owned(),
                service_name: "ssh-connection".to_owned(),
                method,
            }))
            .unwrap();
            let mut sent = 0;
            while sent < 5000 {
                client.send_payload(request.clone()).unwrap();
                if server.receive(&client.take_output()).is_err() {
                    break;
                }
                server.take_output();
                sent += 1;
            }
            assert!(range.contains(&sent), "{sent} requests");
        }
    }

    #[test]
    fn debug_output_has_no_secrets() {
        let mut config = ServerConfig::new(UserKey::generate_ed25519().unwrap());
        config.passwords = vec![("alice".to_owned(), "hunter2".to_owned())];
        let shown = format!("{config:?}");
        assert!(shown.contains("alice") && !shown.contains("hunter2"), "{shown}");

        let data = b"hunter2".to_vec();
        for shown in [
            format!(
                "{:?}",
                ServerEvent::Data {
                    channel: ChannelId(0),
                    data: data.clone()
                }
            ),
            format!(
                "{:?}",
                ServerEvent::X11ForwardingRequested {
                    channel: ChannelId(0),
                    single_connection: false,
                    auth_protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
                    auth_cookie: "hunter2".to_owned(),
                    screen_number: 0,
                }
            ),
            format!(
                "{:?}",
                crate::Event::GssapiStep {
                    server_token: Some(data)
                }
            ),
        ] {
            assert!(!shown.contains("hunter2") && !shown.contains("104, 117"), "{shown}");
        }
    }
}
