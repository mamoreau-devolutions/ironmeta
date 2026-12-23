//! The connector against an in-memory server built from ironssh-pdu and ironssh-crypto: strict key exchange,
//! `ext-info`, `keyboard-interactive`, a rekey, and a channel whose small window forces flow control.

use ed25519_dalek::{Signer, SigningKey};
use ironssh_connector::{AuthMethodKind, ClientConnector, Config, ConnectorError, Credentials, Event, HostKeyPolicy};
use ironssh_crypto::host_key::{SSH_ED25519, encode_ed25519_public_key, encode_signature};
use ironssh_crypto::{
    CipherAlgorithm, Curve25519, DirectionAlgorithms, HostKey, KexOutput, PacketOpener, PacketSealer, SessionKeys,
    Transcript,
};
use ironssh_pdu::kex::{EXT_INFO_S, KEX_STRICT_S};
use ironssh_pdu::userauth::KRB5_MECHANISM_OID;
use ironssh_pdu::{
    AuthMethod, ChannelClose, ChannelData, ChannelEof, ChannelOpen, ChannelOpenConfirmation, ChannelOpenFailure,
    ChannelOpenFailureReason, ChannelRequest, ChannelRequestKind, ChannelSuccess, ChannelType, ChannelWindowAdjust,
    ExtInfo, Extension, GlobalRequestKind, Identification, KexEcdhInit, KexInit, Message, NameList, Prompt,
    RequestSuccess, ServiceAccept, UserauthFailure, UserauthGssapiMic, UserauthGssapiResponse, UserauthGssapiToken,
    UserauthInfoRequest, UserauthInfoResponse, VersionLine, WriteBuf, decode_packet, encode_packet, encode_vec,
    gssapi_mic_data, read_version_line,
};

const USER: &str = "alice";
const PASSWORD: &str = "correct horse";
const SERVER_CHANNEL: u32 = 77;
/// A tiny window and packet size, so the client must split and queue its data.
const SERVER_WINDOW: u32 = 10;
const SERVER_MAX_PACKET: u32 = 4;

fn algorithms() -> DirectionAlgorithms {
    DirectionAlgorithms {
        cipher: CipherAlgorithm::ChaCha20Poly1305,
        mac: None,
    }
}

struct MockServer {
    signing_key: SigningKey,
    identification: Identification,
    client_identification: Option<String>,
    input: Vec<u8>,
    output: Vec<u8>,
    sealer: PacketSealer,
    opener: PacketOpener,
    send_seq: u32,
    recv_seq: u32,
    our_kexinit: Vec<u8>,
    client_kexinit: Vec<u8>,
    session_id: Option<Vec<u8>>,
    pending_keys: Option<SessionKeys>,
    kex_count: usize,
    client_channel: Option<u32>,
    received_data: Vec<u8>,
    client_eof: bool,
    info_round: usize,
    /// `gssapi-with-mic` is running: method-specific messages are GSS-API ones.
    gssapi: bool,
    /// Whether our KEXINIT went out and the client's has not come yet.
    kexinit_sent: bool,
    /// The window the client granted us, and the bytes `flood` still has to send.
    client_window: u32,
    flood_remaining: usize,
    window_adjusts: usize,
    /// Public key blobs `publickey` accepts, and the algorithms of the signatures checked.
    authorized_keys: Vec<Vec<u8>>,
    checked_signatures: Vec<String>,
    /// The `direct-tcpip` targets the client asked for; port 1 is refused.
    forwards: Vec<(String, u32)>,
    /// Server channel numbers of the `forwarded-tcpip` opens the client refused.
    refused_opens: Vec<u32>,
    /// Asks for the password again and again in `keyboard-interactive`.
    endless_prompts: bool,
    /// Answers `password` with a request to change it, and offers no other method.
    password_expired: bool,
    /// The methods to take, in this order, each with the key for `publickey`.
    stages: Vec<(String, Vec<u8>)>,
    /// The methods the client tried.
    tried: Vec<String>,
}

impl MockServer {
    fn new() -> Self {
        let mut server = Self {
            signing_key: SigningKey::from_bytes(&[9; 32]),
            identification: Identification::new("MockSSH_1.0"),
            client_identification: None,
            input: Vec::new(),
            output: Vec::new(),
            sealer: PacketSealer::none(),
            opener: PacketOpener::none(),
            send_seq: 0,
            recv_seq: 0,
            our_kexinit: Vec::new(),
            client_kexinit: Vec::new(),
            session_id: None,
            pending_keys: None,
            kex_count: 0,
            client_channel: None,
            received_data: Vec::new(),
            client_eof: false,
            info_round: 0,
            gssapi: false,
            kexinit_sent: false,
            client_window: 0,
            flood_remaining: 0,
            window_adjusts: 0,
            authorized_keys: Vec::new(),
            checked_signatures: Vec::new(),
            forwards: Vec::new(),
            refused_opens: Vec::new(),
            endless_prompts: false,
            password_expired: false,
            stages: Vec::new(),
            tried: Vec::new(),
        };
        let line = encode_vec(&server.identification).expect("mock server");
        server.output.extend_from_slice(&line);
        server.send_kexinit();
        server
    }

    fn host_key_blob(&self) -> Vec<u8> {
        encode_ed25519_public_key(self.signing_key.verifying_key().as_bytes())
    }

    fn send(&mut self, message: &Message) {
        let payload = encode_vec(message).expect("mock server");
        self.send_payload(&payload);
    }

    fn send_payload(&mut self, payload: &[u8]) {
        let framing = self.sealer.framing();
        let padding = vec![0; framing.padding_len(payload.len())];
        let mut dst = WriteBuf::new();
        encode_packet(&mut dst, &framing, payload, &padding).expect("mock server");
        let mut packet = dst.into_inner();
        self.sealer.seal(self.send_seq, &mut packet).expect("mock server");
        self.send_seq = self.send_seq.wrapping_add(1);
        self.output.extend_from_slice(&packet);
    }

    fn send_kexinit(&mut self) {
        let kexinit = KexInit {
            cookie: [1; 16],
            kex_algorithms: NameList::from(["curve25519-sha256", EXT_INFO_S, KEX_STRICT_S]),
            server_host_key_algorithms: NameList::from([SSH_ED25519]),
            encryption_algorithms_client_to_server: NameList::from(["chacha20-poly1305@openssh.com"]),
            encryption_algorithms_server_to_client: NameList::from(["chacha20-poly1305@openssh.com"]),
            mac_algorithms_client_to_server: NameList::from(["hmac-sha2-256-etm@openssh.com"]),
            mac_algorithms_server_to_client: NameList::from(["hmac-sha2-256-etm@openssh.com"]),
            compression_algorithms_client_to_server: NameList::from(["none"]),
            compression_algorithms_server_to_client: NameList::from(["none"]),
            ..KexInit::default()
        };
        self.our_kexinit = encode_vec(&kexinit).expect("mock server");
        let payload = self.our_kexinit.clone();
        self.send_payload(&payload);
        self.kexinit_sent = true;
    }

    fn receive(&mut self, data: &[u8]) {
        self.input.extend_from_slice(data);
        if self.client_identification.is_none() {
            let Ok((VersionLine::Identification(identification), consumed)) = read_version_line(&self.input) else {
                return;
            };
            self.client_identification = Some(identification.to_line());
            self.input.drain(..consumed);
        }
        while self.input.len() >= 4 {
            let framing = self.opener.framing();
            let length = self
                .opener
                .packet_length(self.recv_seq, self.input[..4].try_into().expect("mock server"));
            let wire_len = framing.wire_len_for(length).expect("mock server");
            if self.input.len() < wire_len {
                return;
            }
            let mut wire: Vec<u8> = self.input.drain(..wire_len).collect();
            self.opener.open(self.recv_seq, &mut wire).expect("mock server");
            self.recv_seq = self.recv_seq.wrapping_add(1);
            let payload = decode_packet(&wire, &framing).expect("mock server").0.payload.to_vec();
            self.handle(&payload);
        }
    }

    fn handle(&mut self, payload: &[u8]) {
        match Message::decode_payload(payload).expect("mock server") {
            Message::KexInit(_) => {
                if !self.kexinit_sent {
                    // The client starts a rekey: answer with ours.
                    self.send_kexinit();
                }
                self.kexinit_sent = false;
                self.client_kexinit = payload.to_vec();
            }
            Message::KexMethod(raw) => {
                let init: KexEcdhInit = raw.decode_as().expect("mock server");
                let exchange = Curve25519::from_secret_bytes([5; 32]);
                let client_line = self.client_identification.clone().expect("mock server");
                let server_line = self.identification.to_line();
                let transcript = Transcript {
                    client_identification: client_line.as_bytes(),
                    server_identification: server_line.as_bytes(),
                    client_kexinit: &self.client_kexinit,
                    server_kexinit: &self.our_kexinit,
                };
                let host_key = self.host_key_blob();
                let signing_key = self.signing_key.clone();
                let (reply, output): (_, KexOutput) = exchange
                    .server_reply(&transcript, &init, &host_key, |h| {
                        encode_signature(SSH_ED25519, &signing_key.sign(h).to_bytes())
                    })
                    .expect("mock server");
                let session_id = self
                    .session_id
                    .get_or_insert_with(|| output.exchange_hash.clone())
                    .clone();
                let sizes = algorithms().key_sizes();
                self.pending_keys = Some(SessionKeys::derive(&output, &session_id, sizes, sizes));
                self.send(&Message::KexMethod(ironssh_pdu::RawMessage {
                    number: 31,
                    data: encode_vec(&reply).expect("mock server")[1..].to_vec(),
                }));
                self.send(&Message::NewKeys);
                let keys = self.pending_keys.as_ref().expect("mock server");
                self.sealer = PacketSealer::new(algorithms(), &keys.server_to_client).expect("mock server");
                self.send_seq = 0;
                if self.kex_count == 0 {
                    // RFC 8308: EXT_INFO right after the first NEWKEYS.
                    self.send(&Message::ExtInfo(ExtInfo {
                        extensions: vec![
                            Extension::with_name_list(
                                ironssh_pdu::ext_info::SERVER_SIG_ALGS,
                                &NameList::from(["ssh-ed25519"]),
                            )
                            .expect("mock server"),
                        ],
                    }));
                }
            }
            Message::NewKeys => {
                let keys = self.pending_keys.take().expect("mock server");
                self.opener = PacketOpener::new(algorithms(), &keys.client_to_server).expect("mock server");
                self.recv_seq = 0;
                self.kex_count += 1;
            }
            Message::ServiceRequest(request) => {
                assert_eq!(request.service_name, "ssh-userauth");
                self.send(&Message::ServiceAccept(ServiceAccept {
                    service_name: request.service_name,
                }));
            }
            Message::UserauthRequest(request) if !self.stages.is_empty() => {
                let (method, key) = match &request.method {
                    AuthMethod::PublicKey { public_key, .. } => ("publickey", public_key.as_slice()),
                    method => (method.name(), &[][..]),
                };
                self.tried.push(method.to_owned());
                let taken = self.stages[0] == (method.to_owned(), key.to_vec());
                if taken {
                    self.stages.remove(0);
                }
                if self.stages.is_empty() {
                    self.send(&Message::UserauthSuccess);
                } else {
                    self.send(&Message::UserauthFailure(UserauthFailure {
                        authentications_that_can_continue: NameList::from(["publickey", "password"]),
                        partial_success: taken,
                    }));
                }
            }
            Message::UserauthRequest(request) if self.password_expired => {
                self.tried.push(request.method.name().to_owned());
                if let AuthMethod::Password(_) = request.method {
                    // SSH_MSG_USERAUTH_PASSWD_CHANGEREQ: a prompt and a language tag.
                    self.send_payload(b"\x3c\0\0\0\x07expired\0\0\0\0");
                } else {
                    self.send(&Message::UserauthFailure(UserauthFailure {
                        authentications_that_can_continue: NameList::from(["password"]),
                        partial_success: false,
                    }));
                }
            }
            Message::UserauthRequest(request) => {
                assert_eq!(request.user_name, USER);
                match request.method {
                    AuthMethod::KeyboardInteractive { .. } => {
                        self.info_round = 1;
                        self.send_payload(
                            &encode_vec(&UserauthInfoRequest {
                                name: "Login".to_owned(),
                                instruction: String::new(),
                                language_tag: String::new(),
                                prompts: vec![
                                    Prompt {
                                        prompt: "User: ".to_owned(),
                                        echo: true,
                                    },
                                    Prompt {
                                        prompt: "Password: ".to_owned(),
                                        echo: false,
                                    },
                                ],
                            })
                            .expect("mock server"),
                        );
                    }
                    AuthMethod::PublicKey {
                        ref algorithm,
                        ref public_key,
                        signature: Some(ref signature),
                    } => {
                        let signed = request.signed_data(self.session_id.as_deref().expect("mock server"));
                        HostKey::parse(public_key)
                            .expect("mock server")
                            .verify(algorithm, &signed.expect("mock server"), signature)
                            .expect("a valid publickey signature");
                        self.checked_signatures.push(algorithm.clone());
                        if self.authorized_keys.contains(public_key) {
                            self.send(&Message::UserauthSuccess);
                        } else {
                            self.send(&Message::UserauthFailure(UserauthFailure {
                                authentications_that_can_continue: NameList::from(["publickey", "password"]),
                                partial_success: false,
                            }));
                        }
                    }
                    AuthMethod::GssapiWithMic { ref mechanisms } => {
                        assert_eq!(mechanisms, &[KRB5_MECHANISM_OID.to_vec()]);
                        self.gssapi = true;
                        self.send_payload(
                            &encode_vec(&UserauthGssapiResponse {
                                mechanism: KRB5_MECHANISM_OID.to_vec(),
                            })
                            .expect("mock server"),
                        );
                    }
                    AuthMethod::Password(password) if password.password == PASSWORD => {
                        self.send(&Message::UserauthSuccess);
                    }
                    _ => self.send(&Message::UserauthFailure(UserauthFailure {
                        authentications_that_can_continue: NameList::from([
                            "publickey",
                            "gssapi-with-mic",
                            "password",
                            "keyboard-interactive",
                        ]),
                        partial_success: false,
                    })),
                }
            }
            Message::UserauthMethod(raw) if self.gssapi => {
                let mut payload = vec![raw.number];
                payload.extend_from_slice(&raw.data);
                if raw.number == ironssh_pdu::msg::USERAUTH_GSSAPI_TOKEN {
                    // A fake mechanism: the client's first token gets one back; its second needs no answer.
                    let token: UserauthGssapiToken = ironssh_pdu::decode_exact(&payload).expect("mock server");
                    if token.token == b"client-1" {
                        self.send_payload(
                            &encode_vec(&UserauthGssapiToken {
                                token: b"server-1".to_vec(),
                            })
                            .expect("mock server"),
                        );
                    } else {
                        assert_eq!(token.token, b"client-2");
                    }
                } else {
                    // The fake MIC is the MIC data itself.
                    let mic: UserauthGssapiMic = ironssh_pdu::decode_exact(&payload).expect("mock server");
                    let expected =
                        gssapi_mic_data(self.session_id.as_deref().expect("mock server"), USER, "ssh-connection")
                            .expect("mock server");
                    self.gssapi = false;
                    if mic.mic == expected {
                        self.send(&Message::UserauthSuccess);
                    } else {
                        self.send(&Message::UserauthFailure(UserauthFailure {
                            authentications_that_can_continue: NameList::from(["gssapi-with-mic", "password"]),
                            partial_success: false,
                        }));
                    }
                }
            }
            Message::UserauthMethod(_) if self.endless_prompts => self.send_payload(
                &encode_vec(&UserauthInfoRequest {
                    name: String::new(),
                    instruction: String::new(),
                    language_tag: String::new(),
                    prompts: Vec::new(),
                })
                .expect("mock server"),
            ),
            Message::UserauthMethod(raw) => {
                let mut payload = vec![raw.number];
                payload.extend_from_slice(&raw.data);
                let response: UserauthInfoResponse = ironssh_pdu::decode_exact(&payload).expect("mock server");
                if self.info_round == 1 {
                    assert_eq!(response.responses, [USER, PASSWORD]);
                    // A second round with no prompts, as some servers send.
                    self.info_round = 2;
                    self.send_payload(
                        &encode_vec(&UserauthInfoRequest {
                            name: String::new(),
                            instruction: String::new(),
                            language_tag: String::new(),
                            prompts: Vec::new(),
                        })
                        .expect("mock server"),
                    );
                } else {
                    assert!(response.responses.is_empty());
                    self.send(&Message::UserauthSuccess);
                }
            }
            Message::GlobalRequest(request) => {
                let GlobalRequestKind::TcpipForward { port_to_bind, .. } = request.request else {
                    panic!("unexpected global request {request:?}");
                };
                // Port 0 binds 4022; port 1 is refused.
                if port_to_bind == 1 {
                    self.send(&Message::RequestFailure);
                } else {
                    let data = if port_to_bind == 0 {
                        4022u32.to_be_bytes().to_vec()
                    } else {
                        Vec::new()
                    };
                    self.send(&Message::RequestSuccess(RequestSuccess { data }));
                }
            }
            Message::ChannelOpenConfirmation(confirmation) => {
                self.client_channel = Some(confirmation.sender_channel);
            }
            Message::ChannelOpenFailure(failure) => {
                self.refused_opens.push(failure.recipient_channel);
            }
            Message::ChannelOpen(ChannelOpen {
                sender_channel,
                channel_type:
                    ChannelType::DirectTcpip {
                        host_to_connect,
                        port_to_connect,
                        ..
                    },
                ..
            }) => {
                self.forwards.push((host_to_connect, port_to_connect));
                if port_to_connect == 1 {
                    self.send(&Message::ChannelOpenFailure(ChannelOpenFailure {
                        recipient_channel: sender_channel,
                        reason_code: ChannelOpenFailureReason::CONNECT_FAILED,
                        description: "Connection refused".to_owned(),
                        language_tag: String::new(),
                    }));
                } else {
                    self.send(&Message::ChannelOpenConfirmation(ChannelOpenConfirmation {
                        recipient_channel: sender_channel,
                        sender_channel: SERVER_CHANNEL,
                        initial_window_size: SERVER_WINDOW,
                        maximum_packet_size: SERVER_MAX_PACKET,
                        data: Vec::new(),
                    }));
                }
            }
            Message::ChannelOpen(open) => {
                assert_eq!(open.channel_type, ChannelType::Session);
                self.client_channel = Some(open.sender_channel);
                self.client_window = open.initial_window_size;
                self.send(&Message::ChannelOpenConfirmation(ChannelOpenConfirmation {
                    recipient_channel: open.sender_channel,
                    sender_channel: SERVER_CHANNEL,
                    initial_window_size: SERVER_WINDOW,
                    maximum_packet_size: SERVER_MAX_PACKET,
                    data: Vec::new(),
                }));
            }
            Message::ChannelRequest(request) => {
                assert_eq!(request.recipient_channel, SERVER_CHANNEL);
                let client = self.client_channel.expect("mock server");
                if let ChannelRequestKind::Exec { command } = &request.request
                    && let Some(len) = command.strip_prefix("flood ")
                {
                    self.send(&Message::ChannelSuccess(ChannelSuccess {
                        recipient_channel: client,
                    }));
                    self.flood_remaining = len.parse().expect("mock server");
                    self.flood();
                    return;
                }
                // Agent forwarding is accepted silently (no reply asked for in the tests).
                if matches!(&request.request, ChannelRequestKind::Other { name, .. } if name == "auth-agent-req@openssh.com")
                {
                    return;
                }
                assert_eq!(
                    request.request,
                    ChannelRequestKind::Exec {
                        command: "cat".to_owned()
                    }
                );
                self.send(&Message::ChannelSuccess(ChannelSuccess {
                    recipient_channel: client,
                }));
                // Keep-alive request that the client must refuse.
                self.send(&Message::ChannelRequest(ChannelRequest {
                    recipient_channel: client,
                    want_reply: true,
                    request: ChannelRequestKind::Other {
                        name: "keepalive@openssh.com".to_owned(),
                        data: Vec::new(),
                    },
                }));
            }
            Message::ChannelData(data) => {
                assert!(data.data.len() <= SERVER_MAX_PACKET as usize);
                self.received_data.extend_from_slice(&data.data);
                // Grant window back as the data is consumed.
                self.send(&Message::ChannelWindowAdjust(ChannelWindowAdjust {
                    recipient_channel: self.client_channel.expect("mock server"),
                    bytes_to_add: u32::try_from(data.data.len()).expect("mock server"),
                }));
            }
            Message::ChannelEof(_) => {
                self.client_eof = true;
                let client = self.client_channel.expect("mock server");
                let echoed = self.received_data.clone();
                self.send(&Message::ChannelData(ChannelData {
                    recipient_channel: client,
                    data: echoed,
                }));
                self.send(&Message::ChannelRequest(ChannelRequest {
                    recipient_channel: client,
                    want_reply: false,
                    request: ChannelRequestKind::ExitStatus { exit_status: 0 },
                }));
                self.send(&Message::ChannelEof(ChannelEof {
                    recipient_channel: client,
                }));
                self.send(&Message::ChannelClose(ChannelClose {
                    recipient_channel: client,
                }));
            }
            Message::ChannelWindowAdjust(adjust) => {
                self.window_adjusts += 1;
                self.client_window += adjust.bytes_to_add;
                self.flood();
            }
            Message::ChannelFailure(_) | Message::ChannelClose(_) | Message::Disconnect(_) => {}
            other => panic!("mock server: unexpected {other:?}"),
        }
    }
}

impl MockServer {
    /// Sends `flood_remaining` bytes in 32 KiB packets, as far as the client's window allows.
    fn flood(&mut self) {
        let client = self.client_channel.expect("mock server");
        while self.flood_remaining > 0 && self.client_window > 0 {
            let len = self.flood_remaining.min(32 * 1024).min(self.client_window as usize);
            self.send(&Message::ChannelData(ChannelData {
                recipient_channel: client,
                data: vec![b'x'; len],
            }));
            self.flood_remaining -= len;
            self.client_window -= u32::try_from(len).expect("mock server");
        }
    }
}

/// Exchanges bytes until both sides are quiet, then returns the client's events.
fn pump(client: &mut ClientConnector, server: &mut MockServer) -> Result<Vec<Event>, ConnectorError> {
    loop {
        let to_server = client.take_output();
        let to_client = core::mem::take(&mut server.output);
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        server.receive(&to_server);
        client.receive(&to_client)?;
    }
    Ok(core::iter::from_fn(|| client.poll_event()).collect())
}

fn config(methods: Vec<AuthMethodKind>, password: &str) -> Config {
    let mut config = Config::new(
        Credentials {
            username: USER.to_owned(),
            password: Some(password.to_owned().into()),
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::Sha256Fingerprints(vec![
            HostKey::parse(&MockServer::new().host_key_blob())
                .expect("mock server")
                .fingerprint_sha256(),
        ]),
    );
    config.auth_methods = methods;
    config
}

#[test]
fn keyboard_interactive_exec_and_flow_control() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::KeyboardInteractive], PASSWORD)).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::KeyExchangeDone, Event::Authenticated]);
    assert!(client.negotiated().unwrap().strict_kex);
    assert_eq!(client.server_sig_algs(), Some(&NameList::from(["ssh-ed25519"])));

    let channel = client.open_session().unwrap();
    assert_eq!(pump(&mut client, &mut server).unwrap(), [Event::ChannelOpened(channel)]);
    client.exec(channel, "cat").unwrap();
    let message = b"twenty-six bytes of input!";
    client.send_data(channel, message).unwrap();
    // Only the first window's worth leaves before the server grants more.
    assert_eq!(client.pending_data(channel), message.len() - SERVER_WINDOW as usize);
    client.send_eof(channel).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(server.received_data, message);
    assert!(server.client_eof);
    assert_eq!(
        events,
        [
            Event::ChannelRequestResult { channel, success: true },
            Event::ChannelData {
                channel,
                data: message.to_vec()
            },
            Event::ExitStatus { channel, status: 0 },
            Event::ChannelEof(channel),
            Event::ChannelClosed(channel),
        ]
    );
}

#[test]
fn rekey_keeps_the_session() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], PASSWORD)).unwrap();
    pump(&mut client, &mut server).unwrap();
    assert!(client.is_authenticated());
    let session_id = client.session_id().unwrap().to_vec();

    // Server-initiated rekey, with a channel opened while it runs: the open waits for the new keys.
    server.send_kexinit();
    client.receive(&core::mem::take(&mut server.output)).unwrap();
    let channel = client.open_session().unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::KeyExchangeDone, Event::ChannelOpened(channel)]);
    assert_eq!(server.kex_count, 2);
    assert_eq!(client.session_id(), Some(session_id.as_slice()));

    // Client-initiated rekey.
    client.rekey().unwrap();
    assert_eq!(pump(&mut client, &mut server).unwrap(), [Event::KeyExchangeDone]);
    assert_eq!(server.kex_count, 3);
}

#[test]
fn wrong_password_fails_over_every_method() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], "wrong")).unwrap();
    assert_eq!(
        pump(&mut client, &mut server),
        Err(ConnectorError::AuthenticationFailed {
            methods_that_can_continue: vec![
                "publickey".to_owned(),
                "gssapi-with-mic".to_owned(),
                "password".to_owned(),
                "keyboard-interactive".to_owned()
            ],
        })
    );
}

#[test]
fn unknown_host_key_is_rejected() {
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::Password], PASSWORD);
    config.host_key_policy = HostKeyPolicy::Sha256Fingerprints(vec![vec![0; 32]]);
    let mut client = ClientConnector::new(config).unwrap();
    assert!(matches!(
        pump(&mut client, &mut server),
        Err(ConnectorError::HostKeyRejected { .. })
    ));
}

#[test]
fn credentials_debug_hides_the_password() {
    let config = config(vec![AuthMethodKind::Password], PASSWORD);
    assert!(!format!("{config:?}").contains(PASSWORD));
}

fn received(events: &[Event]) -> usize {
    events
        .iter()
        .map(|e| match e {
            Event::ChannelData { data, .. } => data.len(),
            _ => 0,
        })
        .sum()
}

#[test]
fn window_follows_consumption() {
    const WINDOW: usize = 2 * 1024 * 1024;
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::Password], PASSWORD);
    config.auto_window_adjust = false;
    let mut client = ClientConnector::new(config).unwrap();
    pump(&mut client, &mut server).unwrap();
    let channel = client.open_session().unwrap();
    pump(&mut client, &mut server).unwrap();
    client.exec(channel, &format!("flood {}", 3 * WINDOW)).unwrap();

    // The server stops once the window is used up, and gets none back until the data is consumed.
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(received(&events), WINDOW);
    assert_eq!(server.window_adjusts, 0);

    // Less than half a window consumed: still nothing.
    client.consume(channel, WINDOW / 4).unwrap();
    assert!(pump(&mut client, &mut server).unwrap().is_empty());
    let mut total = WINDOW;
    for _ in 0..16 {
        client.consume(channel, WINDOW).unwrap();
        let events = pump(&mut client, &mut server).unwrap();
        total += received(&events);
        if total == 3 * WINDOW {
            break;
        }
    }
    assert_eq!(total, 3 * WINDOW);
    assert!(server.window_adjusts >= 2);
}

#[test]
fn publickey_tries_each_key() {
    use ironssh_connector::UserKey;
    use picky::ssh::SshPrivateKey;

    let rsa = UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).unwrap()).unwrap();
    let ed25519 = UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
    let mut server = MockServer::new();
    server.authorized_keys.push(ed25519.public_key_blob().to_vec());
    let mut config = config(vec![AuthMethodKind::PublicKey], PASSWORD);
    config.credentials.password = None;
    config.credentials.private_keys = vec![rsa, ed25519];
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::KeyExchangeDone, Event::Authenticated]);
    // The server sent no `server-sig-algs` with RSA, so the RSA key signs with rsa-sha2-256.
    assert_eq!(server.checked_signatures, ["rsa-sha2-256", "ssh-ed25519"]);
}

#[test]
fn gssapi_with_mic_runs_the_application_context() {
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::GssapiWithMic], PASSWORD);
    config.credentials.password = None;
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(
        events,
        [Event::KeyExchangeDone, Event::GssapiStep { server_token: None }]
    );
    client.gssapi_step(b"client-1".to_vec(), None).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(
        events,
        [Event::GssapiStep {
            server_token: Some(b"server-1".to_vec())
        }]
    );
    // A step that was not asked for is refused.
    let mic = client.gssapi_mic_data().unwrap();
    client.gssapi_step(b"client-2".to_vec(), Some(mic)).unwrap();
    assert!(client.gssapi_step(Vec::new(), None).is_err());
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::Authenticated]);
}

#[test]
fn failed_gssapi_context_falls_back_to_password() {
    let mut server = MockServer::new();
    let config = config(vec![AuthMethodKind::GssapiWithMic, AuthMethodKind::Password], PASSWORD);
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(
        events,
        [Event::KeyExchangeDone, Event::GssapiStep { server_token: None }]
    );
    server.gssapi = false;
    client.gssapi_failed().unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::Authenticated]);
}

/// The server may end the method while the application still works on its step: the login goes on with the next
/// method, and the answer that comes too late is dropped.
#[test]
fn a_gssapi_step_after_the_end_of_the_method() {
    let config = config(vec![AuthMethodKind::GssapiWithMic, AuthMethodKind::Password], PASSWORD);
    for fails in [false, true] {
        let mut server = MockServer::new();
        let mut client = ClientConnector::new(config.clone()).unwrap();
        pump(&mut client, &mut server).unwrap();
        server.gssapi = false;
        server.send(&Message::UserauthFailure(UserauthFailure {
            authentications_that_can_continue: NameList::from(["password"]),
            partial_success: false,
        }));
        client.receive(&std::mem::take(&mut server.output)).unwrap();
        if fails {
            client.gssapi_failed().unwrap();
        } else {
            client.gssapi_step(b"late".to_vec(), None).unwrap();
        }
        let events = pump(&mut client, &mut server).unwrap();
        assert_eq!(events, [Event::Authenticated]);
    }
}

/// A server that wants several methods: after a partial success, what it refused before is tried again, as OpenSSH
/// does, but no key that it took.
#[test]
fn partial_successes_start_over() {
    use ironssh_connector::UserKey;
    use picky::ssh::SshPrivateKey;

    let key = || UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
    let (first, second) = (key(), key());
    let publickey = |key: &UserKey| ("publickey".to_owned(), key.public_key_blob().to_vec());
    let password = || ("password".to_owned(), Vec::new());
    for (stages, tried) in [
        // The keys count only once the password does.
        (
            vec![password(), publickey(&first)],
            vec!["none", "publickey", "publickey", "password", "publickey"],
        ),
        (
            vec![publickey(&second), publickey(&first)],
            vec!["none", "publickey", "publickey", "password", "publickey"],
        ),
        (
            vec![publickey(&first), password()],
            vec!["none", "publickey", "password"],
        ),
        (
            vec![password(), password()],
            vec![
                "none",
                "publickey",
                "publickey",
                "password",
                "publickey",
                "publickey",
                "password",
            ],
        ),
    ] {
        let mut server = MockServer::new();
        server.stages = stages;
        let mut config = config(vec![AuthMethodKind::PublicKey, AuthMethodKind::Password], PASSWORD);
        config.credentials.private_keys = vec![first.clone(), second.clone()];
        let mut client = ClientConnector::new(config).unwrap();
        let events = pump(&mut client, &mut server).unwrap();
        assert_eq!(events.last(), Some(&Event::Authenticated));
        assert_eq!(server.tried, tried);
    }

    // One that is never satisfied does not keep the client for ever.
    let mut server = MockServer::new();
    server.stages = vec![password(); 100];
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], PASSWORD)).unwrap();
    assert!(pump(&mut client, &mut server).is_err());
}

/// A request that waits for its signature is not sent: the server cannot answer it.
#[test]
fn an_answer_before_the_signature() {
    use ironssh_connector::UserKey;
    use picky::ssh::SshPrivateKey;

    let key = UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
    let mut config = config(vec![AuthMethodKind::PublicKey], PASSWORD);
    config.credentials.external_keys = vec![key.public_key_blob().to_vec()];
    for message in [
        Message::UserauthSuccess,
        Message::UserauthFailure(UserauthFailure {
            authentications_that_can_continue: NameList::from(["publickey"]),
            partial_success: false,
        }),
    ] {
        let mut server = MockServer::new();
        let mut client = ClientConnector::new(config.clone()).unwrap();
        pump(&mut client, &mut server).unwrap();
        server.send(&message);
        assert!(client.receive(&std::mem::take(&mut server.output)).is_err());
    }
}

#[test]
fn wrong_mic_fails_over_to_password() {
    let mut server = MockServer::new();
    let config = config(vec![AuthMethodKind::GssapiWithMic, AuthMethodKind::Password], PASSWORD);
    let mut client = ClientConnector::new(config).unwrap();
    pump(&mut client, &mut server).unwrap();
    client.gssapi_step(b"client-1".to_vec(), None).unwrap();
    pump(&mut client, &mut server).unwrap();
    client.gssapi_step(b"client-2".to_vec(), Some(b"bad".to_vec())).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::Authenticated]);
}

#[test]
fn direct_tcpip_channels() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], PASSWORD)).unwrap();
    pump(&mut client, &mut server).unwrap();
    let forwarded = client
        .open_direct_tcpip("db.internal", 5432, "127.0.0.1", 50000)
        .unwrap();
    let refused = client.open_direct_tcpip("db.internal", 1, "127.0.0.1", 50001).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(
        server.forwards,
        [("db.internal".to_owned(), 5432), ("db.internal".to_owned(), 1)]
    );
    assert_eq!(
        events,
        [
            Event::ChannelOpened(forwarded),
            Event::ChannelOpenFailed {
                channel: refused,
                reason: ChannelOpenFailureReason::CONNECT_FAILED,
                description: "Connection refused".to_owned(),
            },
        ]
    );
    // Numbers are not reused: a late call on the refused channel must not reach a newer one.
    assert_ne!(client.open_session().unwrap(), refused);
}

#[test]
fn remote_forwarding_accepts_only_requested_ports() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], PASSWORD)).unwrap();
    pump(&mut client, &mut server).unwrap();
    client.tcpip_forward("127.0.0.1", 0).unwrap();
    client.tcpip_forward("127.0.0.1", 1).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(
        events,
        [
            Event::GlobalRequestResult {
                success: true,
                data: 4022u32.to_be_bytes().to_vec()
            },
            Event::GlobalRequestResult {
                success: false,
                data: Vec::new()
            },
        ]
    );
    assert_eq!(ironssh_connector::bound_port(&4022u32.to_be_bytes()), Some(4022));
    // A connection to the bound port, then one to the refused port.
    for (server_channel, port) in [(5, 4022), (6, 1)] {
        server.send(&Message::ChannelOpen(ChannelOpen {
            sender_channel: server_channel,
            initial_window_size: 1024,
            maximum_packet_size: 1024,
            channel_type: ChannelType::ForwardedTcpip {
                connected_address: "127.0.0.1".to_owned(),
                connected_port: port,
                originator_address: "127.0.0.1".to_owned(),
                originator_port: 60000,
            },
        }));
    }
    let events = pump(&mut client, &mut server).unwrap();
    let Event::ForwardedChannelOpened {
        channel,
        connected_port: 4022,
        ..
    } = events[0]
    else {
        panic!("{events:?}");
    };
    assert_eq!(events.len(), 1);
    assert_eq!(server.client_channel, Some(channel.0));
    assert_eq!(server.refused_opens, [6]);
}

#[test]
fn rekeys_after_the_byte_limit() {
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::Password], PASSWORD);
    config.rekey_after_bytes = Some(100);
    let mut client = ClientConnector::new(config).unwrap();
    // The authentication messages alone pass the limit: rekeys may already run during login.
    let events = pump(&mut client, &mut server).unwrap();
    assert!(events.contains(&Event::Authenticated), "{events:?}");
    let kex_before = server.kex_count;
    let channel = client.open_session().unwrap();
    pump(&mut client, &mut server).unwrap();
    client.exec(channel, "cat").unwrap();
    // More than the limit, through the server's small window: a rekey runs in the middle, once.
    let message = vec![b'x'; 150];
    client.send_data(channel, &message).unwrap();
    client.send_eof(channel).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(server.received_data, message);
    assert!(events.contains(&Event::KeyExchangeDone), "{events:?}");
    assert!(server.kex_count > kex_before);
    assert!(client.bytes_since_kex() < 100 + 32);
}

/// Channel data written during a key exchange stays pending (keeping the application's backpressure) and is
/// sent once the exchange ends, before the EOF that followed it.
#[test]
fn data_written_during_a_rekey_waits_for_newkeys() {
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::Password], PASSWORD);
    config.rekey_after_bytes = None;
    let mut client = ClientConnector::new(config).unwrap();
    pump(&mut client, &mut server).unwrap();
    let channel = client.open_session().unwrap();
    pump(&mut client, &mut server).unwrap();
    client.exec(channel, "cat").unwrap();
    pump(&mut client, &mut server).unwrap();
    let kex_before = server.kex_count;
    client.rekey().unwrap();
    client.send_data(channel, b"hello").unwrap();
    client.send_eof(channel).unwrap();
    // Within the window, but held back by the key exchange.
    assert_eq!(client.pending_data(channel), 5);
    let events = pump(&mut client, &mut server).unwrap();
    assert!(events.contains(&Event::KeyExchangeDone), "{events:?}");
    assert_eq!(server.kex_count, kex_before + 1);
    assert_eq!(client.pending_data(channel), 0);
    assert_eq!(server.received_data, b"hello");
}

#[test]
fn external_keys_sign_through_the_application() {
    use ironssh_connector::UserKey;
    use picky::ssh::SshPrivateKey;

    // The private halves stay with the "agent": the connector only has the public blobs.
    let skipped = UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
    let rsa = UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).unwrap()).unwrap();
    let ed25519 = UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
    let agent = [&skipped, &rsa, &ed25519];
    let mut server = MockServer::new();
    server.authorized_keys.push(ed25519.public_key_blob().to_vec());
    let mut config = config(vec![AuthMethodKind::PublicKey], PASSWORD);
    config.credentials.password = None;
    config.credentials.external_keys = agent.iter().map(|key| key.public_key_blob().to_vec()).collect();
    let mut client = ClientConnector::new(config).unwrap();
    assert!(client.sign_response(Vec::new()).is_err(), "nothing was asked for yet");

    let mut events = pump(&mut client, &mut server).unwrap();
    let mut signed = Vec::new();
    while let Some(Event::SignRequest {
        public_key,
        algorithm,
        data,
    }) = events.last().cloned()
    {
        let key = agent
            .iter()
            .find(|key| key.public_key_blob() == public_key.as_slice())
            .expect("one of the keys");
        signed.push(algorithm.clone());
        if std::ptr::eq(*key, &skipped) {
            // The agent refuses this one: the connector moves on without sending a request.
            client.sign_failed().unwrap();
        } else {
            client.sign_response(key.sign(&algorithm, &data).unwrap()).unwrap();
        }
        events = pump(&mut client, &mut server).unwrap();
    }
    assert_eq!(events, [Event::Authenticated]);
    assert_eq!(signed, ["ssh-ed25519", "rsa-sha2-256", "ssh-ed25519"]);
    assert_eq!(server.checked_signatures, ["rsa-sha2-256", "ssh-ed25519"]);
}

#[test]
fn agent_channels_need_an_agent_forwarding_request() {
    let mut server = MockServer::new();
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::Password], PASSWORD)).unwrap();
    pump(&mut client, &mut server).unwrap();
    let agent_open = |sender_channel| {
        Message::ChannelOpen(ChannelOpen {
            sender_channel,
            initial_window_size: 1024,
            maximum_packet_size: 1024,
            channel_type: ChannelType::Other {
                name: ironssh_connector::AUTH_AGENT_CHANNEL.to_owned(),
                data: Vec::new(),
            },
        })
    };
    // Not asked for: refused.
    server.send(&agent_open(7));
    assert_eq!(pump(&mut client, &mut server).unwrap(), []);
    assert_eq!(server.refused_opens, [7]);

    let session = client.open_session().unwrap();
    pump(&mut client, &mut server).unwrap();
    client
        .channel_request(
            session,
            ChannelRequestKind::Other {
                name: ironssh_connector::AUTH_AGENT_REQUEST.to_owned(),
                data: Vec::new(),
            },
            false,
        )
        .unwrap();
    server.send(&agent_open(8));
    let events = pump(&mut client, &mut server).unwrap();
    let [Event::AgentChannelOpened(channel)] = events[..] else {
        panic!("{events:?}");
    };
    assert_ne!(channel, session);
    assert_eq!(server.client_channel, Some(channel.0));
    assert_eq!(server.refused_opens, [7]);
}

/// Round 3 bug: a server that kept prompting in `keyboard-interactive` ended the login; only the method is
/// given up, and the next one is tried.
#[test]
fn endless_prompts_fall_back_to_password() {
    let mut server = MockServer::new();
    server.endless_prompts = true;
    let config = config(
        vec![AuthMethodKind::KeyboardInteractive, AuthMethodKind::Password],
        PASSWORD,
    );
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    assert!(events.contains(&Event::Authenticated), "{events:?}");
}

/// Round 3 bug: after a request to change the password, the client went on with methods the server had not
/// listed.
#[test]
fn an_expired_password_leaves_only_the_listed_methods() {
    let mut server = MockServer::new();
    server.password_expired = true;
    let config = config(vec![AuthMethodKind::Password, AuthMethodKind::GssapiWithMic], PASSWORD);
    let mut client = ClientConnector::new(config).unwrap();
    let error = pump(&mut client, &mut server).unwrap_err();
    assert!(matches!(error, ConnectorError::AuthenticationFailed { .. }), "{error}");
    assert_eq!(server.tried, ["none", "password"]);
}

/// Round 6 bug: a banner, a debug message or an open failure with text that is not UTF-8 (a Latin-1
/// `/etc/issue.net`) ended the connection.
#[test]
fn text_that_is_not_utf8_does_not_end_the_connection() {
    let raw = |number: u8, parts: &[&[u8]]| {
        Message::Unknown(ironssh_pdu::RawMessage {
            number,
            data: parts.concat(),
        })
    };
    let mut server = MockServer::new();
    // The login waits for the application: a banner after it is not shown.
    let mut client = ClientConnector::new(config(vec![AuthMethodKind::GssapiWithMic], PASSWORD)).unwrap();
    pump(&mut client, &mut server).unwrap();
    server.send(&raw(4, &[&[1], b"\0\0\0\x04caf\xe9", b"\0\0\0\0"]));
    server.send(&raw(53, &[b"\0\0\0\x04caf\xe9", b"\0\0\0\0"]));
    let events = pump(&mut client, &mut server).unwrap();
    assert_eq!(events, [Event::Banner("caf\u{fffd}".to_owned())]);
    server.send(&raw(1, &[&[0, 0, 0, 11], b"\0\0\0\x04caf\xe9", b"\0\0\0\0"]));
    let error = pump(&mut client, &mut server).unwrap_err();
    assert!(
        matches!(&error, ConnectorError::Disconnected { description, .. } if description == "caf\u{fffd}"),
        "{error:?}"
    );
}

/// Round 6 bug: the certificate of a security key was taken for one of `sk-ssh-ed25519`, a type that does not
/// exist, so the agent's signature with `sk-ssh-ed25519@openssh.com` was refused.
#[test]
fn a_security_key_certificate() {
    let mut blob = WriteBuf::new();
    blob.write_utf8("sk-ssh-ed25519-cert-v01@openssh.com").unwrap();
    blob.write_string(b"the rest does not matter here").unwrap();
    let mut server = MockServer::new();
    let mut config = config(vec![AuthMethodKind::PublicKey], PASSWORD);
    config.credentials.password = None;
    config.credentials.external_keys = vec![blob.into_inner()];
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server).unwrap();
    let Some(Event::SignRequest { algorithm, data, .. }) = events.last() else {
        panic!("{events:?}");
    };
    assert_eq!(algorithm, "sk-ssh-ed25519@openssh.com");
    let mut request = ironssh_pdu::ReadCursor::new(data);
    request.read_string().unwrap(); // The session identifier.
    request.read_u8().unwrap();
    for _ in 0..3 {
        request.read_string().unwrap(); // User, service and method.
    }
    assert!(request.read_bool().unwrap());
    assert_eq!(request.read_utf8().unwrap(), "sk-ssh-ed25519-cert-v01@openssh.com");
}
