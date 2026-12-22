//! Random sessions between the client and server connectors, directly and through the proxy: opens, data, EOFs,
//! closes, requests and rekeys from both sides, with bytes in flight cut anywhere. Whatever the order, nobody
//! breaks the protocol, and what was sent arrives, in order and once.
//!
//! `IRONSSH_SIMULATIONS` sets the number of sessions and `IRONSSH_SIMULATION_SEED` the first seed.

#![allow(clippy::unwrap_used, clippy::print_stdout, reason = "tests")]

mod common;

use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;

use ironssh_connector::{
    AuthMethodKind, ChannelId, ClientConnector, Config, Credentials, Event, HostKeyPolicy, ServerConfig,
    ServerConnector, ServerEvent, UserKey,
};
use ironssh_pdu::{ChannelRequestKind, ChannelType, GlobalRequestKind};
use ironssh_tokio::proxy::{Upstream, relay};
use picky::ssh::SshPrivateKey;
use tokio::io::{AsyncRead as _, AsyncWrite as _, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;

const MAX_CHANNELS: u32 = 24;

/// xorshift64*: the seed of a failing run is in its message.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }

    /// Mostly small, sometimes large.
    fn len(&mut self, max: usize) -> usize {
        let max = match self.below(4) {
            0 => 16,
            1 => 1000.min(max),
            _ => max,
        };
        self.below(max + 1)
    }
}

/// One direction of a channel, from the side that sends.
#[derive(Debug, Default)]
struct Stream {
    sent: usize,
    received: usize,
    /// Received and not consumed yet.
    unconsumed: usize,
    eof_sent: bool,
    eof_received: bool,
    close_sent: bool,
    close_received: bool,
}

#[derive(Debug)]
struct Channel {
    client: Option<ChannelId>,
    server: Option<ChannelId>,
    /// The open was refused.
    refused: bool,
    /// The server opened it: a forwarded connection, which has no command to exit.
    forwarded: bool,
    /// A `session` channel: the only ones that take the client's requests.
    session: bool,
    /// A program was started on it: no other can be.
    started: bool,
    up: Stream,
    down: Stream,
    stderr: Stream,
    /// The answers the client's requests must get, in order.
    requests: VecDeque<bool>,
    exit_sent: Option<u32>,
    exit_received: Option<u32>,
}

impl Channel {
    fn new(client: Option<ChannelId>, server: Option<ChannelId>) -> Self {
        Self {
            client,
            server,
            refused: false,
            forwarded: client.is_none(),
            session: false,
            started: false,
            up: Stream::default(),
            down: Stream::default(),
            stderr: Stream::default(),
            requests: VecDeque::new(),
            exit_sent: None,
            exit_received: None,
        }
    }
}

fn byte(channel: usize, down: bool, offset: usize) -> u8 {
    (offset.wrapping_mul(7) ^ (offset >> 8) ^ (channel * 31) ^ usize::from(down)) as u8
}

fn data(channel: usize, down: bool, offset: usize, len: usize) -> Vec<u8> {
    (offset..offset + len).map(|i| byte(channel, down, i)).collect()
}

/// A proxy between the connectors.
struct Proxy {
    client: DuplexStream,
    server: DuplexStream,
    task: JoinHandle<()>,
}

/// Writes the first `max` bytes of `pipe`, as far as the stream takes them now.
fn write(stream: &mut DuplexStream, pipe: &mut Vec<u8>, max: usize) {
    let len = max.min(pipe.len());
    if len == 0 {
        return;
    }
    let mut context = Context::from_waker(Waker::noop());
    if let Poll::Ready(result) = Pin::new(stream).poll_write(&mut context, &pipe[..len]) {
        pipe.drain(..result.expect("the proxy goes on"));
    }
}

/// What the stream holds now, up to `max` bytes.
fn read(stream: &mut DuplexStream, max: usize) -> Vec<u8> {
    let mut bytes = vec![0; max.min(100_000)];
    let mut buf = ReadBuf::new(&mut bytes);
    let mut context = Context::from_waker(Waker::noop());
    if max == 0 {
        return Vec::new();
    }
    if let Poll::Ready(result) = Pin::new(stream).poll_read(&mut context, &mut buf) {
        result.unwrap();
        assert!(!buf.filled().is_empty(), "the proxy ended the session");
    }
    let len = buf.filled().len();
    bytes.truncate(len);
    bytes
}

struct Session {
    proxy: Option<Proxy>,
    client: ClientConnector,
    server: ServerConnector,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    channels: Vec<Channel>,
    authenticated: bool,
    /// The answers the client's global requests must get, in order.
    globals: VecDeque<bool>,
    /// Whether the client asked for the remote forward (and did not cancel it since).
    forwarded: bool,
    /// Whether it cancelled the forward at some point.
    cancelled: bool,
    manual_client: bool,
    manual_server: bool,
}

fn receive(stream: &mut Stream, channel: usize, down: bool, bytes: &[u8]) {
    assert!(!stream.eof_received, "data after EOF on {channel}");
    for (i, &b) in bytes.iter().enumerate() {
        assert_eq!(
            b,
            byte(channel, down, stream.received + i),
            "channel {channel} down {down}"
        );
    }
    stream.received += bytes.len();
    stream.unconsumed += bytes.len();
}

impl Session {
    fn new(rng: &mut Rng, proxied: bool) -> Self {
        let host_key = UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).unwrap()).unwrap();
        let mut server_config = ServerConfig::new(host_key);
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        server_config.direct_tcpip_targets = (0..MAX_CHANNELS).map(|port| ("h".to_owned(), port)).collect();
        let credentials = if proxied {
            Credentials::password("alice", "proxy-pass")
        } else {
            Credentials::password("user", "secret")
        };
        let mut config = Config::new(credentials, HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        let manual_client = rng.below(2) == 0;
        let manual_server = rng.below(2) == 0;
        config.auto_window_adjust = !manual_client;
        server_config.allow_tcpip_forward = true;
        server_config.auto_window_adjust = !manual_server;
        let limits = [Some(1 << 30), None, Some(200_000), Some(1_000_000)];
        config.rekey_after_bytes = limits[rng.below(4)];
        server_config.rekey_after_bytes = limits[rng.below(4)];
        if rng.below(3) == 0 {
            config.algorithms.compression = vec!["zlib@openssh.com".to_owned(), "none".to_owned()];
        }
        let proxy = proxied.then(|| {
            let size = [100, 5_000, 300_000][rng.below(3)];
            let (client, proxy_down) = tokio::io::duplex(size);
            let (proxy_up, server) = tokio::io::duplex(size);
            let upstream = std::sync::Mutex::new(Some(proxy_up));
            let mut injected = common::injected_config();
            injected.rekey_after_bytes = limits[rng.below(4)];
            let mut proxy_config = common::proxy_config();
            proxy_config.rekey_after_bytes = limits[rng.below(4)];
            let filter = common::TestFilter {
                log: Default::default(),
                alice_key: None,
                upstream: Box::new(move || {
                    let stream = upstream.lock().unwrap().take()?;
                    Some(Upstream::new(Box::new(stream), injected.clone()))
                }),
                recorders: std::collections::HashMap::new(),
            };
            let task = tokio::spawn(async move {
                relay(proxy_down, proxy_config, filter)
                    .await
                    .expect("the session goes on");
            });
            Proxy { client, server, task }
        });
        Self {
            proxy,
            client: ClientConnector::new(config).unwrap(),
            server: ServerConnector::new(server_config).unwrap(),
            to_server: Vec::new(),
            to_client: Vec::new(),
            channels: Vec::new(),
            authenticated: false,
            globals: VecDeque::new(),
            forwarded: false,
            cancelled: false,
            manual_client,
            manual_server,
        }
    }

    fn by_client(&mut self, id: ChannelId) -> (usize, &mut Channel) {
        self.channels
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.client == Some(id))
            .unwrap()
    }

    fn by_server(&mut self, id: ChannelId) -> (usize, &mut Channel) {
        self.channels
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.server == Some(id))
            .unwrap()
    }

    /// Delivers up to `up` and `down` bytes, and says whether any were on their way.
    async fn deliver(&mut self, up: usize, down: usize) -> bool {
        self.to_server.extend(self.client.take_output());
        self.to_client.extend(self.server.take_output());
        let mut moved = !self.to_server.is_empty() || !self.to_client.is_empty();
        let (up, down) = match &mut self.proxy {
            None => (
                self.to_server.drain(..up.min(self.to_server.len())).collect(),
                self.to_client.drain(..down.min(self.to_client.len())).collect(),
            ),
            Some(proxy) => {
                write(&mut proxy.client, &mut self.to_server, up);
                write(&mut proxy.server, &mut self.to_client, down);
                // The proxy's turn.
                tokio::task::yield_now().await;
                (read(&mut proxy.server, up), read(&mut proxy.client, down))
            }
        };
        moved |= !up.is_empty() || !down.is_empty();
        self.server.receive(&up).expect("the client keeps to the protocol");
        self.client.receive(&down).expect("the server keeps to the protocol");
        while let Some(event) = self.server.poll_event() {
            self.server_event(event);
        }
        while let Some(event) = self.client.poll_event() {
            self.client_event(event);
        }
        moved
    }

    fn server_event(&mut self, event: ServerEvent) {
        match event {
            ServerEvent::DirectTcpip { channel, port, .. } => {
                self.channels[port as usize].server = Some(channel);
            }
            ServerEvent::SessionRequest {
                channel,
                request: ChannelRequestKind::Env { name, value },
            } if name == "INDEX" => {
                self.channels[value.parse::<usize>().unwrap()].server = Some(channel);
            }
            ServerEvent::Data { channel, data } => {
                let (i, channel) = self.by_server(channel);
                assert!(!channel.up.close_received, "data after the close");
                receive(&mut channel.up, i, false, &data);
            }
            ServerEvent::Eof(channel) => self.by_server(channel).1.up.eof_received = true,
            ServerEvent::Closed(channel) => {
                let (_, channel) = self.by_server(channel);
                assert!(
                    !core::mem::replace(&mut channel.up.close_received, true),
                    "closed twice"
                );
            }
            ServerEvent::ChannelRefused(channel) => self.by_server(channel).1.refused = true,
            _ => {}
        }
    }

    fn client_event(&mut self, event: Event) {
        match event {
            Event::Authenticated => self.authenticated = true,
            // A session says which one it is before anything else.
            Event::ChannelOpened(id) => {
                let (index, channel) = self.by_client(id);
                if channel.session {
                    channel.requests.push_back(true);
                    let request = ChannelRequestKind::Env {
                        name: "INDEX".to_owned(),
                        value: index.to_string(),
                    };
                    self.client.channel_request(id, request, true).unwrap();
                }
            }
            Event::ChannelOpenFailed { channel, .. } => self.by_client(channel).1.refused = true,
            Event::ForwardedChannelOpened {
                channel,
                originator_port,
                ..
            } => self.channels[originator_port as usize].client = Some(channel),
            Event::ExitStatus { channel, status } => {
                let (_, channel) = self.by_client(channel);
                assert_eq!(channel.exit_received.replace(status), None);
            }
            Event::ChannelExtendedData { channel, data, .. } => {
                let (i, channel) = self.by_client(channel);
                receive(&mut channel.stderr, i, true, &data);
                channel.down.unconsumed += data.len();
            }
            Event::ChannelData { channel, data } => {
                let (i, channel) = self.by_client(channel);
                assert!(!channel.down.close_received, "data after the close");
                receive(&mut channel.down, i, true, &data);
            }
            Event::ChannelEof(channel) => self.by_client(channel).1.down.eof_received = true,
            Event::ChannelClosed(channel) => {
                let (_, channel) = self.by_client(channel);
                assert!(
                    !core::mem::replace(&mut channel.down.close_received, true),
                    "closed twice"
                );
            }
            Event::ChannelRequestResult { channel, success } => {
                assert_eq!(self.by_client(channel).1.requests.pop_front(), Some(success));
            }
            Event::GlobalRequestResult { success, .. } => assert_eq!(self.globals.pop_front(), Some(success)),
            _ => {}
        }
    }

    fn consume(&mut self, index: usize, all: bool, rng: &mut Rng) {
        let channel = &mut self.channels[index];
        if let Some(client) = channel.client
            && self.manual_client
        {
            let len = if all {
                channel.down.unconsumed
            } else {
                rng.below(channel.down.unconsumed + 1)
            };
            channel.down.unconsumed -= len;
            self.client.consume(client, len).unwrap();
        }
        if let Some(server) = channel.server
            && self.manual_server
            && !channel.up.close_received
        {
            let len = if all {
                channel.up.unconsumed
            } else {
                rng.below(channel.up.unconsumed + 1)
            };
            channel.up.unconsumed -= len;
            self.server.consume(server, len).unwrap();
        }
    }

    async fn step(&mut self, rng: &mut Rng) {
        match rng.below(20) {
            0 if self.channels.len() < MAX_CHANNELS as usize && rng.below(2) == 0 => {
                let client = self.client.open_channel(ChannelType::Session).unwrap();
                self.channels.push(Channel {
                    session: true,
                    ..Channel::new(Some(client), None)
                });
            }
            0 if self.channels.len() < MAX_CHANNELS as usize => {
                let port = self.channels.len() as u32;
                let host = if rng.below(6) == 0 { "blocked" } else { "h" };
                let client = self
                    .client
                    .open_channel(ChannelType::DirectTcpip {
                        host_to_connect: host.to_owned(),
                        port_to_connect: port,
                        originator_address: "127.0.0.1".to_owned(),
                        originator_port: 1,
                    })
                    .unwrap();
                self.channels.push(Channel::new(Some(client), None));
            }
            1 if self.channels.len() < MAX_CHANNELS as usize => {
                // Refused by the server when the forward is not there (any more).
                let port = self.channels.len() as u32;
                if let Ok(server) = self.server.open_forwarded("127.0.0.1", 7000, "198.51.100.7", port) {
                    self.channels.push(Channel::new(None, Some(server)));
                }
            }
            2 => {
                if rng.below(8) == 0 {
                    self.client.rekey().unwrap();
                }
                if rng.below(8) == 0 {
                    self.server.rekey().unwrap();
                }
            }
            3 => self.global_request(rng),
            4..=9 => {
                let (up, down) = (rng.len(400_000), rng.len(400_000));
                self.deliver(up, down).await;
            }
            _ if !self.channels.is_empty() => {
                let index = rng.below(self.channels.len());
                self.use_channel(index, rng);
            }
            _ => {}
        }
    }

    fn global_request(&mut self, rng: &mut Rng) {
        let (address_to_bind, port_to_bind) = ("127.0.0.1".to_owned(), 7000);
        let want_reply = rng.below(3) != 0;
        let (request, answer) = match rng.below(4) {
            // The test filter refuses this port.
            0 if self.proxy.is_some() => (
                GlobalRequestKind::TcpipForward {
                    address_to_bind,
                    port_to_bind: 7777,
                },
                false,
            ),
            1 if self.forwarded => (
                GlobalRequestKind::CancelTcpipForward {
                    address_to_bind,
                    port_to_bind,
                },
                true,
            ),
            2 if !self.forwarded => (
                GlobalRequestKind::TcpipForward {
                    address_to_bind,
                    port_to_bind,
                },
                true,
            ),
            _ => {
                self.globals.push_back(false);
                return self.client.keepalive().unwrap();
            }
        };
        self.cancelled |= answer && self.forwarded;
        self.forwarded ^= answer;
        if want_reply {
            self.globals.push_back(answer);
        }
        self.client.global_request(request, want_reply).unwrap();
    }

    fn use_channel(&mut self, index: usize, rng: &mut Rng) {
        let action = rng.below(24);
        if action < 4 {
            return self.consume(index, false, rng);
        }
        let from_client = rng.below(2) == 0;
        let proxied = self.proxy.is_some();
        let channel = &mut self.channels[index];
        if channel.refused {
            return;
        }
        if from_client {
            let Some(client) = channel.client else {
                return;
            };
            if channel.up.close_sent || channel.down.close_received {
                return;
            }
            match action {
                4..=17 if !channel.up.eof_sent => {
                    let len = rng.len(600_000);
                    // Refused while the client does not know the channel is open.
                    if self
                        .client
                        .send_data(client, &data(index, false, channel.up.sent, len))
                        .is_ok()
                    {
                        channel.up.sent += len;
                    }
                }
                18..=20 => {
                    let (request, answer) = match rng.below(3) {
                        0 => (
                            ChannelRequestKind::WindowChange {
                                width_chars: 80,
                                height_rows: 25,
                                width_pixels: 0,
                                height_pixels: 0,
                            },
                            true,
                        ),
                        1 => (
                            ChannelRequestKind::Other {
                                name: "unknown@example.com".to_owned(),
                                data: Vec::new(),
                            },
                            false,
                        ),
                        // The test filter refuses it; the test server takes one per session.
                        _ => (
                            ChannelRequestKind::Exec {
                                command: "forbidden".to_owned(),
                            },
                            !proxied && !channel.started,
                        ),
                    };
                    let answer = answer && channel.session;
                    let starts = answer && matches!(request, ChannelRequestKind::Exec { .. });
                    let want_reply = rng.below(3) != 0;
                    if self.client.channel_request(client, request, want_reply).is_ok() {
                        channel.started |= starts;
                        if want_reply {
                            channel.requests.push_back(answer);
                        }
                    }
                }
                21 => channel.up.eof_sent |= self.client.send_eof(client).is_ok(),
                22 => channel.up.close_sent |= self.client.close_channel(client).is_ok(),
                _ => {}
            }
        } else {
            let Some(server) = channel.server else {
                return;
            };
            if channel.down.close_sent || channel.up.close_received {
                return;
            }
            match action {
                // Below the client's window in all: a closing client gives up once it is full.
                4..=6 if !channel.down.eof_sent && channel.stderr.sent < 200_000 => {
                    let len = rng.len(200_000);
                    self.server
                        .send_stderr(server, &data(index, true, channel.stderr.sent, len))
                        .unwrap();
                    channel.stderr.sent += len;
                }
                20 if channel.exit_sent.is_none() && !channel.forwarded => {
                    let status = rng.below(256) as u32;
                    // Refused on a channel the client has not confirmed.
                    if self.server.exit_status(server, status).is_ok() {
                        channel.exit_sent = Some(status);
                    }
                }
                4..=17 if !channel.down.eof_sent && channel.down.sent < 1_000_000 => {
                    let len = rng.len(400_000);
                    self.server
                        .send_data(server, &data(index, true, channel.down.sent, len))
                        .unwrap();
                    channel.down.sent += len;
                }
                21 => {
                    self.server.send_eof(server).unwrap();
                    channel.down.eof_sent = true;
                }
                22 => {
                    self.server.close(server).unwrap();
                    channel.down.close_sent = true;
                }
                _ => {}
            }
        }
    }

    /// Delivers and consumes until nothing moves.
    async fn settle(&mut self, rng: &mut Rng) {
        // The proxy may need a few turns to pass something on.
        let patience = if self.proxy.is_some() { 100 } else { 1 };
        let mut idle = 0;
        while idle < patience {
            for index in 0..self.channels.len() {
                self.consume(index, true, rng);
            }
            idle = if self.deliver(usize::MAX, usize::MAX).await {
                0
            } else {
                idle + 1
            };
        }
    }

    fn check(&self) {
        assert!(!self.proxy.as_ref().is_some_and(|proxy| proxy.task.is_finished()));
        assert!(self.globals.is_empty(), "{:?}", self.globals);
        for (i, channel) in self.channels.iter().enumerate() {
            if channel.refused {
                continue;
            }
            if channel.client.is_none() {
                // Refused by the client, which had cancelled the forward, once the proxy had taken it.
                assert!(
                    self.cancelled && self.proxy.is_some() && channel.up.close_received,
                    "{i}: {channel:?}"
                );
                continue;
            }
            assert!(channel.server.is_some(), "{i}: {channel:?}");
            let (up, down) = (&channel.up, &channel.down);
            let closed = up.close_sent || down.close_sent;
            assert_eq!(closed, up.close_received, "{i}: {channel:?}");
            assert_eq!(closed, down.close_received, "{i}: {channel:?}");
            // Only the other side's close may cut a stream short.
            if !down.close_sent {
                assert_eq!(up.sent, up.received, "{i}: {channel:?}");
                assert_eq!(up.eof_sent, up.eof_received, "{i}: {channel:?}");
                // Behind the client's own close, the proxy has no answer to give.
                assert!(
                    channel.requests.is_empty() || (up.close_sent && self.proxy.is_some()),
                    "{i}: {channel:?}"
                );
            }
            if !up.close_sent {
                assert_eq!(down.sent, down.received, "{i}: {channel:?}");
                assert_eq!(channel.stderr.sent, channel.stderr.received, "{i}: {channel:?}");
                assert_eq!(channel.exit_sent, channel.exit_received, "{i}: {channel:?}");
                // The server's close sends EOF first.
                assert_eq!(down.eof_sent || down.close_sent, down.eof_received, "{i}: {channel:?}");
            }
        }
    }
}

async fn run(seed: u64, proxied: bool) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut session = Session::new(&mut rng, proxied);
    while !session.authenticated {
        let (up, down) = (rng.len(3000), rng.len(3000));
        session.deliver(up, down).await;
    }
    for _ in 0..600 {
        session.step(&mut rng).await;
    }
    session.settle(&mut rng).await;
    session.check();
}

fn run_all(proxied: bool) {
    let number = |name: &str| std::env::var(name).ok().and_then(|n| n.parse().ok());
    let first = number("IRONSSH_SIMULATION_SEED").unwrap_or(0);
    for seed in first..first + number("IRONSSH_SIMULATIONS").unwrap_or(8) {
        let result = std::panic::catch_unwind(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(run(seed, proxied));
        });
        if let Err(error) = result {
            println!("seed {seed}");
            std::panic::resume_unwind(error);
        }
    }
}

#[test]
fn random_sessions() {
    run_all(false);
}

#[test]
fn random_sessions_through_the_proxy() {
    run_all(true);
}
