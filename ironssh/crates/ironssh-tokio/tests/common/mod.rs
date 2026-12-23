//! The in-process test server (`ServerConnector`) served over an in-memory pipe, with a few commands:
//! `echo X` prints X, `cat` echoes its input until EOF, `flood N` sends N bytes, `exit N` exits with N;
//! anything else exits with 127. `direct-tcpip` to `echo:7` echoes like `cat`;
//! other targets are refused. Each `tcpip-forward` gets one connection back that says where it went.
//! `ssh-add -l` lists the forwarded agent's keys by comment. `xclient` connects to the forwarded X display
//! with the session's cookie, sends `hello X` and prints what the X server answers. `shell` runs a line-based test shell (`echo`,
//! `env NAME`, `pty`, `exit N`) that a signal ends with status 130. `connect_with_subsystems` also serves `subsystem` requests.

#![allow(dead_code, reason = "each test file uses part of it")]

use std::collections::{HashMap, HashSet};

use ironssh_connector::{AuthAttempt, ChannelId, ServerConfig, ServerConnector, ServerEvent};
use ironssh_pdu::{ChannelRequestKind, ChannelType, GlobalRequestKind};
use ironssh_tokio::proxy::{
    AsciicastRecorder, ChannelExit, DataStream, Direction, PolicyFilter, ProxyFilter, ProxyPolicy, Upstream, relay,
};
use ironssh_tokio::{AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, UserKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, WriteHalf};
use tokio::sync::mpsc;

/// The CA whose user certificates for `alice` the test proxy accepts.
pub(crate) fn proxy_user_ca() -> &'static picky::ssh::SshPrivateKey {
    static CA: std::sync::OnceLock<picky::ssh::SshPrivateKey> = std::sync::OnceLock::new();
    CA.get_or_init(|| picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key"))
}

/// An OpenSSH user certificate of `key` for `principals`, signed by `ca`, valid from the epoch to the end
/// of time, as the line `ssh-keygen -s` writes.
pub(crate) fn user_certificate(key: &UserKey, ca: &picky::ssh::SshPrivateKey, principals: &[&str]) -> String {
    use picky::ssh::certificate::{SshCertKeyType, SshCertType, SshCertificateBuilder};

    let public_key: picky::ssh::SshPublicKey = key.authorized_key_line().expect("line").parse().expect("key");
    let builder = SshCertificateBuilder::init();
    builder.cert_key_type(SshCertKeyType::SshEd25519V01);
    builder.key(public_key);
    builder.cert_type(SshCertType::Client);
    builder.key_id("test".to_owned());
    builder.principals(principals.iter().map(|p| (*p).to_owned()).collect());
    builder.valid_after(0u64);
    builder.valid_before(u64::MAX);
    builder.signature_key(ca.clone());
    builder.build().expect("certificate").to_string().expect("line")
}

/// Runs a test of real sockets again when the system drops one of its connections, which some do now and then, and only
/// then. What a test says of the data that goes through belongs in one without sockets.
pub(crate) async fn over_sockets(test: impl AsyncFn() -> std::io::Result<()>) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};

    for attempt in 1.. {
        match test().await {
            Ok(()) => return,
            Err(e) if attempt < 5 && matches!(e.kind(), ConnectionAborted | ConnectionReset) => {}
            Err(e) => panic!("{e}"),
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(crate) fn ed25519() -> UserKey {
    UserKey::from_picky(picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key")).expect("key")
}

/// A server accepting `user` / `secret` and the given public keys for `user`.
pub(crate) fn server_config(authorized_keys: &[&UserKey]) -> ServerConfig {
    let mut config = ServerConfig::new(ed25519());
    config.passwords.push(("user".to_owned(), "secret".to_owned()));
    config.direct_tcpip_targets.push(("echo".to_owned(), 7));
    config.direct_streamlocal_targets.push("/run/echo.sock".to_owned());
    config.allow_tcpip_forward = true;
    config.allow_streamlocal_forward = true;
    config.allow_agent_forwarding = true;
    config.allow_x11_forwarding = true;
    for key in authorized_keys {
        config
            .authorized_keys
            .push(("user".to_owned(), key.public_key_blob().to_vec()));
    }
    config
}

/// Connects a client to a new test server; the server runs until the client goes away.
pub(crate) async fn connect(server: ServerConfig, client: Config) -> ironssh_tokio::TokioResult<Client> {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve(server_end, server));
    Client::connect_stream(client_end, client).await
}

/// The other end of a pipe for a test server, for `connect_stream_with_agent` and the like.
pub(crate) fn spawn_server(server: ServerConfig) -> DuplexStream {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve(server_end, server));
    client_end
}

/// Serves a subsystem: gets the server end of a pipe whose other end is the channel.
pub(crate) type SubsystemHandler = Box<dyn Fn(&str, DuplexStream) -> bool + Send>;

/// Connects a client to a test server that hands `subsystem` channels to `subsystems`.
pub(crate) async fn connect_with_subsystems(
    server: ServerConfig,
    client: Config,
    subsystems: SubsystemHandler,
) -> ironssh_tokio::TokioResult<Client> {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve_with(server_end, server, Some(subsystems)));
    Client::connect_stream(client_end, client).await
}

/// The other end of a pipe for a test server that hands `subsystem` channels to `subsystems`.
pub(crate) fn spawn_server_with(server: ServerConfig, subsystems: Option<SubsystemHandler>) -> DuplexStream {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve_with(server_end, server, subsystems));
    client_end
}

/// What the test proxy saw.
#[derive(Debug, Default)]
pub(crate) struct ProxyLog {
    pub(crate) logins: Vec<(String, &'static str)>,
    pub(crate) opened: Vec<String>,
    pub(crate) requests: Vec<String>,
    pub(crate) refused: Vec<String>,
    pub(crate) to_server: usize,
    pub(crate) to_client: usize,
    pub(crate) closed: usize,
    /// SFTP requests let through and refused (`Open /path`, ...), and responses seen.
    pub(crate) sftp: Vec<String>,
    pub(crate) sftp_refused: Vec<String>,
    pub(crate) sftp_responses: usize,
    /// Why upstream logins failed.
    pub(crate) upstream_failures: Vec<String>,
    /// The upstream logins that succeeded, and whether each delegated.
    pub(crate) upstream_logins: Vec<bool>,
    /// Exits the server reported (`Status(0)`, ...).
    pub(crate) exits: Vec<String>,
    /// An asciicast recording of each session channel, when it closed.
    pub(crate) recordings: Vec<String>,
}

/// The test proxy's policy: `alice` / `proxy-pass` (or `alice` with `alice_key`, or with a user certificate
/// from [`proxy_user_ca`]) logs in, and the proxy logs
/// in upstream as `user` / `secret` (credential injection). It refuses `exec forbidden`, the `nope`
/// subsystem, SFTP removals under `/protected`, `direct-tcpip` to `blocked`, and `tcpip-forward` on port 7777, and records everything.
pub(crate) struct TestFilter {
    pub(crate) log: std::sync::Arc<std::sync::Mutex<ProxyLog>>,
    pub(crate) alice_key: Option<Vec<u8>>,
    /// Makes the upstream connection: the test server, or a real one.
    pub(crate) upstream: Box<dyn Fn() -> Option<Upstream> + Send>,
    /// Session channels being recorded.
    pub(crate) recorders: HashMap<ChannelId, AsciicastRecorder<Vec<u8>>>,
}

impl TestFilter {
    fn log(&self) -> std::sync::MutexGuard<'_, ProxyLog> {
        self.log.lock().expect("log")
    }
}

impl ProxyFilter for TestFilter {
    async fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> Option<Upstream> {
        let accepted = user == "alice"
            && match attempt {
                AuthAttempt::Password(password) => password.as_str() == "proxy-pass",
                AuthAttempt::PublicKey { public_key, .. } => {
                    Some(public_key) == self.alice_key.as_ref()
                        || ironssh_connector::check_user_certificate(
                            public_key,
                            user,
                            &[UserKey::from_picky(proxy_user_ca().clone())
                                .expect("key")
                                .public_key_blob()
                                .to_vec()],
                            &[],
                            now(),
                        )
                        .is_ok()
                }
                AuthAttempt::KeyboardInteractive(answers) => answers == &["proxy-pass"],
                _ => false,
            };
        if !accepted {
            return None;
        }
        self.log().logins.push((user.to_owned(), attempt.method()));
        (self.upstream)()
    }

    fn channel_open(&mut self, channel_type: &ChannelType) -> bool {
        let allowed =
            !matches!(channel_type, ChannelType::DirectTcpip { host_to_connect, .. } if host_to_connect == "blocked");
        if !allowed {
            self.log().refused.push(format!("{channel_type:?}"));
        }
        allowed
    }

    fn channel_opened(&mut self, channel: ChannelId, channel_type: &ChannelType) {
        if *channel_type == ChannelType::Session {
            self.recorders.insert(channel, AsciicastRecorder::new(Vec::new()));
        }
        self.log().opened.push(format!("{channel_type:?}"));
    }

    fn channel_request(&mut self, channel: ChannelId, request: &ChannelRequestKind) -> bool {
        let allowed = match request {
            ChannelRequestKind::Exec { command } => command != "forbidden",
            ChannelRequestKind::Subsystem { name } => name != "nope",
            _ => true,
        };
        let entry = format!("{request:?}");
        if allowed && let Some(recorder) = self.recorders.get_mut(&channel) {
            recorder.request(request).expect("record");
        }
        if allowed {
            self.log().requests.push(entry);
        } else {
            self.log().refused.push(entry);
        }
        allowed
    }

    fn global_request(&mut self, request: &GlobalRequestKind) -> bool {
        let allowed = !matches!(request, GlobalRequestKind::TcpipForward { port_to_bind: 7777, .. });
        if !allowed {
            self.log().refused.push(format!("{request:?}"));
        }
        allowed
    }

    fn data(&mut self, channel: ChannelId, direction: Direction, stream: DataStream, data: &[u8]) {
        if let Some(recorder) = self.recorders.get_mut(&channel) {
            recorder.data(direction, stream, data).expect("record");
        }
        let mut log = self.log();
        match direction {
            Direction::ToServer => log.to_server += data.len(),
            Direction::ToClient => log.to_client += data.len(),
        }
    }

    /// Removing anything under `/protected` is refused.
    fn sftp_request(&mut self, _channel: ChannelId, _id: u32, request: &ironssh_sftp::Request) -> bool {
        let (entry, allowed) = match request {
            ironssh_sftp::Request::Remove { path } => (format!("Remove {path}"), !path.starts_with("/protected")),
            ironssh_sftp::Request::Open { path, .. } => (format!("Open {path}"), true),
            other => (format!("{other:?}").chars().take(40).collect(), true),
        };
        let mut log = self.log();
        if allowed {
            log.sftp.push(entry);
        } else {
            log.sftp_refused.push(entry);
        }
        allowed
    }

    fn sftp_response(&mut self, _channel: ChannelId, _id: u32, _response: &ironssh_sftp::Response) {
        self.log().sftp_responses += 1;
    }

    fn upstream_login_failed(&mut self, reason: &str) {
        self.log().upstream_failures.push(reason.to_owned());
    }

    fn upstream_logged_in(&mut self, is_delegated: bool) {
        self.log().upstream_logins.push(is_delegated);
    }

    fn channel_exit(&mut self, _channel: ChannelId, exit: &ChannelExit) {
        self.log().exits.push(format!("{exit:?}"));
    }

    fn policy_refused(&mut self, what: &str) {
        self.log().refused.push(format!("policy: {what}"));
    }

    fn channel_closed(&mut self, channel: ChannelId) {
        let recording = self
            .recorders
            .remove(&channel)
            .map(|recorder| recorder.finish().expect("record"));
        let mut log = self.log();
        log.closed += 1;
        if let Some(recording) = recording {
            log.recordings.push(String::from_utf8(recording).expect("UTF-8"));
        }
    }
}

/// The upstream login the test proxy injects for the test server.
pub(crate) fn injected_config() -> Config {
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

/// Connects `client` to a proxy (running [`relay`] with [`TestFilter`]) in front of a test server.
pub(crate) async fn connect_through_proxy(
    client: Config,
    subsystems: Option<SubsystemHandler>,
    alice_key: Option<Vec<u8>>,
) -> (
    ironssh_tokio::TokioResult<Client>,
    std::sync::Arc<std::sync::Mutex<ProxyLog>>,
) {
    let subsystems = std::sync::Arc::new(std::sync::Mutex::new(subsystems));
    let upstream = move || {
        let handler = subsystems.lock().expect("handler").take();
        Some(Upstream::new(
            Box::new(spawn_server_with(server_config(&[]), handler)),
            injected_config(),
        ))
    };
    connect_through_proxy_to(client, Box::new(upstream), alice_key).await
}

/// The test proxy's own server side: its host key, and `keyboard-interactive` with one hidden prompt.
pub(crate) fn proxy_config() -> ServerConfig {
    let mut proxy = ServerConfig::new(ed25519());
    proxy.keyboard_interactive = vec![("Proxy password: ".to_owned(), false)];
    proxy
}

/// [`connect_through_proxy`] with any upstream.
pub(crate) async fn connect_through_proxy_to(
    client: Config,
    upstream: Box<dyn Fn() -> Option<Upstream> + Send>,
    alice_key: Option<Vec<u8>>,
) -> (
    ironssh_tokio::TokioResult<Client>,
    std::sync::Arc<std::sync::Mutex<ProxyLog>>,
) {
    connect_through_proxy_with(client, upstream, alice_key, proxy_config()).await
}

/// [`connect_through_proxy_to`] with the proxy's own server configuration.
pub(crate) async fn connect_through_proxy_with(
    client: Config,
    upstream: Box<dyn Fn() -> Option<Upstream> + Send>,
    alice_key: Option<Vec<u8>>,
    proxy: ServerConfig,
) -> (
    ironssh_tokio::TokioResult<Client>,
    std::sync::Arc<std::sync::Mutex<ProxyLog>>,
) {
    let log = std::sync::Arc::new(std::sync::Mutex::new(ProxyLog::default()));
    let filter = TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key,
        upstream,
        recorders: HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    // The proxy's own host key; the client's policy accepts any.
    tokio::spawn(relay(proxy_end, proxy, filter));
    (Client::connect_stream(client_end, client).await, log)
}

/// [`connect_through_proxy`] with `policy` applied in front of the test filter ([`PolicyFilter`]).
pub(crate) async fn connect_through_proxy_with_policy(
    client: Config,
    subsystems: Option<SubsystemHandler>,
    policy: ProxyPolicy,
) -> (
    ironssh_tokio::TokioResult<Client>,
    std::sync::Arc<std::sync::Mutex<ProxyLog>>,
) {
    let subsystems = std::sync::Mutex::new(subsystems);
    let log = std::sync::Arc::new(std::sync::Mutex::new(ProxyLog::default()));
    let filter = TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key: None,
        upstream: Box::new(move || {
            let handler = subsystems.lock().expect("handler").take();
            Some(Upstream::new(
                Box::new(spawn_server_with(server_config(&[]), handler)),
                injected_config(),
            ))
        }),
        recorders: HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, proxy_config(), PolicyFilter::new(policy, filter)));
    (Client::connect_stream(client_end, client).await, log)
}

pub(crate) async fn serve(stream: DuplexStream, config: ServerConfig) {
    serve_with(stream, config, None).await;
}

/// Data a subsystem wrote (empty: its end closed).
type FromSubsystem = (ChannelId, Vec<u8>);

async fn serve_with(mut stream: DuplexStream, config: ServerConfig, subsystems: Option<SubsystemHandler>) {
    let Ok(mut server) = ServerConnector::new(config) else {
        return;
    };
    let mut state = Harness::default();
    let mut bridges: HashMap<ChannelId, WriteHalf<DuplexStream>> = HashMap::new();
    let (from_subsystems, mut subsystem_output) = mpsc::unbounded_channel::<FromSubsystem>();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(event) = server.poll_event() {
            let result = match event {
                ServerEvent::Subsystem { channel, name } => {
                    let (ours, theirs) = tokio::io::duplex(256 * 1024);
                    if subsystems.as_ref().is_some_and(|handler| handler(&name, theirs)) {
                        let (mut reader, writer) = tokio::io::split(ours);
                        bridges.insert(channel, writer);
                        let sender = from_subsystems.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                let n = reader.read(&mut buf).await.unwrap_or(0);
                                let data = buf.get(..n).unwrap_or_default().to_vec();
                                if sender.send((channel, data)).is_err() || n == 0 {
                                    return;
                                }
                            }
                        });
                        Ok(())
                    } else {
                        server.exit_status(channel, 127).and_then(|()| server.close(channel))
                    }
                }
                ServerEvent::Data { channel, data } if bridges.contains_key(&channel) => {
                    if let Some(writer) = bridges.get_mut(&channel) {
                        // A subsystem that went away loses the data, as a dead process would.
                        let _ = writer.write_all(&data).await;
                    }
                    Ok(())
                }
                ServerEvent::Eof(channel) | ServerEvent::Closed(channel) if bridges.contains_key(&channel) => {
                    if let Some(mut writer) = bridges.remove(&channel) {
                        let _ = writer.shutdown().await;
                    }
                    Ok(())
                }
                event => handle(&mut server, &mut state, event),
            };
            if result.is_err() {
                return;
            }
        }
        let output = server.take_output();
        if !output.is_empty() && stream.write_all(&output).await.is_err() {
            return;
        }
        tokio::select! {
            read = stream.read(&mut buf) => {
                let n = match read {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                if server.receive(&buf[..n]).is_err() {
                    return;
                }
            }
            Some((channel, data)) = subsystem_output.recv() => {
                // The channel may be gone already (the client closed it first).
                let _ = if data.is_empty() {
                    server.exit_status(channel, 0).and_then(|()| server.close(channel))
                } else {
                    server.send_data(channel, &data)
                };
            }
        }
    }
}

/// What the harness keeps between events.
#[derive(Default)]
struct Harness {
    /// Channels that echo their input (`cat`, `direct-tcpip` to `echo:7`).
    cats: HashSet<ChannelId>,
    /// Interactive shells: their environment, terminal, and the input line being read.
    shells: HashMap<ChannelId, Shell>,
    /// What sessions set before their shell starts.
    session_setup: HashMap<ChannelId, Shell>,
    /// Agent channels opened for `ssh-add -l`: the exec channel to answer and the agent's reply so far.
    agents: HashMap<ChannelId, (ChannelId, Vec<u8>)>,
    /// The X11 cookie (protocol, hex data) of each session that asked for X11 forwarding.
    x11_cookies: HashMap<ChannelId, (String, String)>,
    /// X11 channels opened for `xclient`, with their session.
    x11_channels: HashMap<ChannelId, ChannelId>,
}

/// A test shell's state.
#[derive(Default, Clone)]
struct Shell {
    env: HashMap<String, String>,
    /// `TERM`, columns and rows.
    pty: Option<(String, u32, u32)>,
    line: Vec<u8>,
}

/// Runs one line of the test shell: `echo X`, `env NAME`, `pty`, `exit N`; prints a `$ ` prompt after each.
fn shell_line(
    server: &mut ServerConnector,
    channel: ChannelId,
    shell: &Shell,
    line: &str,
) -> Result<bool, ironssh_connector::ConnectorError> {
    let (name, argument) = line.split_once(' ').unwrap_or((line, ""));
    let output = match name {
        "echo" => format!("{argument}\n"),
        "env" => format!("{}\n", shell.env.get(argument).map_or("", String::as_str)),
        "pty" => match &shell.pty {
            Some((term, columns, rows)) => format!("{term} {columns}x{rows}\n"),
            None => "no pty\n".to_owned(),
        },
        "exit" => {
            server.exit_status(channel, argument.parse().unwrap_or(0))?;
            server.close(channel)?;
            return Ok(false);
        }
        "" => String::new(),
        other => format!("{other}: not found\n"),
    };
    server.send_data(channel, format!("{output}$ ").as_bytes())?;
    Ok(true)
}

/// SSH_AGENTC_REQUEST_IDENTITIES, framed.
const REQUEST_IDENTITIES: [u8; 5] = [0, 0, 0, 1, 11];

/// The comments of an SSH_AGENT_IDENTITIES_ANSWER, once `reply` holds all of it.
fn identity_comments(reply: &[u8]) -> Option<Vec<String>> {
    fn take<'a>(src: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = src.split_at_checked(n)?;
        *src = tail;
        Some(head)
    }
    fn u32_of(src: &mut &[u8]) -> Option<u32> {
        Some(u32::from_be_bytes(take(src, 4)?.try_into().ok()?))
    }
    let mut src = reply;
    let len = usize::try_from(u32_of(&mut src)?).ok()?;
    let mut body = take(&mut src, len)?;
    if take(&mut body, 1)? != [12] {
        return Some(vec!["unexpected agent reply".to_owned()]);
    }
    let count = u32_of(&mut body)?;
    let mut comments = Vec::new();
    for _ in 0..count {
        let blob_len = usize::try_from(u32_of(&mut body)?).ok()?;
        take(&mut body, blob_len)?;
        let comment_len = usize::try_from(u32_of(&mut body)?).ok()?;
        comments.push(String::from_utf8_lossy(take(&mut body, comment_len)?).into_owned());
    }
    Some(comments)
}

fn handle(
    server: &mut ServerConnector,
    state: &mut Harness,
    event: ServerEvent,
) -> Result<(), ironssh_connector::ConnectorError> {
    let finish = |server: &mut ServerConnector, channel, status| {
        server.exit_status(channel, status)?;
        server.close(channel)
    };
    match event {
        ServerEvent::Exec { channel, command } => {
            let (name, argument) = command.split_once(' ').unwrap_or((&command, ""));
            match name {
                "echo" => {
                    server.send_data(channel, format!("{argument}\n").as_bytes())?;
                    finish(server, channel, 0)
                }
                "flood" => {
                    server.send_data(channel, &vec![b'f'; argument.parse().unwrap_or(0)])?;
                    // The exit status may pass the queued data; EOF and the close wait for it.
                    finish(server, channel, 0)
                }
                "cat" => {
                    state.cats.insert(channel);
                    Ok(())
                }
                // Lists the forwarded agent's keys by comment, as `ssh-add -l` would (more tersely).
                "ssh-add" => match server.open_agent(channel) {
                    Ok(agent) => {
                        server.send_data(agent, &REQUEST_IDENTITIES)?;
                        state.agents.insert(agent, (channel, Vec::new()));
                        Ok(())
                    }
                    Err(_) => {
                        server.send_data(channel, b"no agent\n")?;
                        finish(server, channel, 2)
                    }
                },
                // An X client on the forwarded display: the connection setup with the session's (fake) cookie.
                "xclient" => match state.x11_cookies.get(&channel).cloned() {
                    Some((protocol, cookie)) => {
                        let data = (0..cookie.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(cookie.get(i..i + 2)?, 16).ok())
                            .collect();
                        let setup = ironssh_connector::x11_setup_with(&ironssh_connector::X11Cookie { protocol, data });
                        let x11 = server.open_x11(channel, "127.0.0.1", 6100)?;
                        server.send_data(x11, &setup)?;
                        server.send_data(x11, b"hello X")?;
                        server.send_eof(x11)?;
                        state.x11_channels.insert(x11, channel);
                        Ok(())
                    }
                    None => {
                        server.send_data(channel, b"no display\n")?;
                        finish(server, channel, 2)
                    }
                },
                "exit" => finish(server, channel, argument.parse().unwrap_or(1)),
                _ => finish(server, channel, 127),
            }
        }
        ServerEvent::SessionRequest { channel, request } => {
            let shell = state.shells.get_mut(&channel);
            let setup = match shell {
                Some(shell) => shell,
                None => state.session_setup.entry(channel).or_default(),
            };
            match request {
                ChannelRequestKind::Env { name, value } => {
                    setup.env.insert(name, value);
                }
                ChannelRequestKind::Pty(pty) => setup.pty = Some((pty.term, pty.width_chars, pty.height_rows)),
                ChannelRequestKind::WindowChange {
                    width_chars,
                    height_rows,
                    ..
                } => {
                    if let Some(pty) = &mut setup.pty {
                        pty.1 = width_chars;
                        pty.2 = height_rows;
                    }
                }
                // A signal ends the shell as if killed by it (128 + 2 for INT).
                ChannelRequestKind::Signal { signal_name } if state.shells.remove(&channel).is_some() => {
                    server.send_data(channel, format!("signal {signal_name}\n").as_bytes())?;
                    server.exit_status(channel, 130)?;
                    server.close(channel)?;
                }
                _ => {}
            }
            Ok(())
        }
        ServerEvent::Shell(channel) => {
            let shell = state.session_setup.remove(&channel).unwrap_or_default();
            server.send_data(channel, b"$ ")?;
            state.shells.insert(channel, shell);
            Ok(())
        }
        ServerEvent::Data { channel, data } if state.shells.contains_key(&channel) => {
            let Some(mut shell) = state.shells.remove(&channel) else {
                return Ok(());
            };
            shell.line.extend(data);
            while let Some(end) = shell.line.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = shell.line.drain(..=end).collect();
                let line = String::from_utf8_lossy(&line).trim_end().to_owned();
                if !shell_line(server, channel, &shell, &line)? {
                    return Ok(());
                }
            }
            state.shells.insert(channel, shell);
            Ok(())
        }
        // Each `tcpip-forward` gets one connection back, from 198.51.100.7:5555, that says where it went.
        ServerEvent::TcpipForward { address, port } => {
            let channel = server.open_forwarded(&address, port, "198.51.100.7", 5555)?;
            server.send_data(channel, format!("forwarded to {address}:{port}\n").as_bytes())?;
            server.close(channel)
        }
        // Likewise each `streamlocal-forward@openssh.com`.
        ServerEvent::StreamlocalForward { socket_path } => {
            let channel = server.open_forwarded_streamlocal(&socket_path)?;
            server.send_data(channel, format!("forwarded to {socket_path}\n").as_bytes())?;
            server.close(channel)
        }
        // `direct-tcpip` to `echo:7` echoes like `cat`.
        ServerEvent::DirectTcpip { channel, .. } | ServerEvent::DirectStreamlocal { channel, .. } => {
            state.cats.insert(channel);
            Ok(())
        }
        ServerEvent::X11ForwardingRequested {
            channel,
            auth_protocol,
            auth_cookie,
            ..
        } => {
            state.x11_cookies.insert(channel, (auth_protocol, auth_cookie));
            Ok(())
        }
        // The X server's answers go to the session's output; its end of the connection ends the session.
        ServerEvent::Data { channel, data } if state.x11_channels.contains_key(&channel) => {
            server.send_data(state.x11_channels[&channel], &data)
        }
        ServerEvent::Eof(channel) if state.x11_channels.contains_key(&channel) => {
            let session = state.x11_channels[&channel];
            server.close(channel)?;
            finish(server, session, 0)
        }
        ServerEvent::Data { channel, data } if state.cats.contains(&channel) => server.send_data(channel, &data),
        ServerEvent::Eof(channel) if state.cats.remove(&channel) => finish(server, channel, 0),
        ServerEvent::Data { channel, data } if state.agents.contains_key(&channel) => {
            let Some((session, reply)) = state.agents.get_mut(&channel) else {
                return Ok(());
            };
            reply.extend(data);
            let session = *session;
            if let Some(comments) = identity_comments(reply) {
                state.agents.remove(&channel);
                server.close(channel)?;
                let mut listing = comments.join("\n");
                listing.push('\n');
                server.send_data(session, listing.as_bytes())?;
                finish(server, session, 0)?;
            }
            Ok(())
        }
        // An agent channel refused, or accepted and closed before the agent answered.
        ServerEvent::ChannelRefused(channel) | ServerEvent::Closed(channel)
            if state.x11_channels.contains_key(&channel) =>
        {
            let session = state.x11_channels.remove(&channel).unwrap_or(channel);
            server.send_data(session, b"display unavailable\n")?;
            finish(server, session, 2)
        }
        ServerEvent::ChannelRefused(channel) | ServerEvent::Closed(channel) => match state.agents.remove(&channel) {
            Some((session, _)) => {
                server.send_data(session, b"agent unavailable\n")?;
                finish(server, session, 2)
            }
            None => Ok(()),
        },
        _ => Ok(()),
    }
}
