//! Reaching servers through the proxies of others: SOCKS, HTTP `CONNECT`, Telnet, or a program of this machine.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{ExitStatus, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ironssh_connector::Zeroizing;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::task::AbortHandle;

use crate::{TokioError, TokioResult};

/// The largest header of an HTTP answer.
const MAX_HEADER: usize = 16 * 1024;
/// How much of what a proxy says instead of the server is kept.
const MAX_TEXT: usize = 1024;

/// What an [`OutboundProxy`] speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OutboundProxyKind {
    /// SOCKS 4: IPv4 addresses only, so names are always resolved here.
    Socks4,
    /// SOCKS 4a, which takes names too.
    Socks4a,
    /// SOCKS 5 ([RFC 1928]), with a user name and password ([RFC 1929]) if there are any.
    ///
    /// [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
    /// [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929
    Socks5,
    /// The `CONNECT` method of HTTP ([RFC 9110]), with a `Basic` login if there is one.
    ///
    /// [RFC 9110]: https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6
    Http,
    /// A host that connects on a line of text: see [`OutboundProxy::telnet_command`].
    Telnet,
}

/// A proxy of the network to reach a server through: give what [`connect`](Self::connect) returns to
/// [`Client::connect_stream`](crate::Client::connect_stream). A refusal is a [`TokioError::Proxy`] with the answer of
/// the proxy, whose text is made printable.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboundProxy {
    pub kind: OutboundProxyKind,
    /// The name or address of the proxy.
    pub host: String,
    /// Often 1080 for SOCKS, 3128 or 8080 for HTTP, 23 for Telnet.
    pub port: u16,
    /// The user on the proxy; `None` logs in without one. SOCKS 4 sends only this.
    pub username: Option<String>,
    /// None of these protocols hides it from the network.
    pub password: Option<Zeroizing<String>>,
    /// Whether to resolve the name of the server here, instead of leaving it to the proxy, which may know other names.
    /// Always so for [`OutboundProxyKind::Socks4`].
    pub resolves_locally: bool,
    /// What [`OutboundProxyKind::Telnet`] sends, as in PuTTY: with `%host`, `%port`, `%user`, `%pass`, `%proxyhost`,
    /// `%proxyport` and `%%`, and the escapes `\r`, `\n`, `\t`, `\\`, `\%` and `\xHH`. What the proxy answers before the
    /// server speaks is only shown if the server never does.
    pub telnet_command: String,
}

/// `Debug` shows neither the password nor the command, which may hold one.
impl fmt::Debug for OutboundProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundProxy")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("resolves_locally", &self.resolves_locally)
            .finish_non_exhaustive()
    }
}

/// The server, as the proxy is told.
enum Target {
    Address(IpAddr),
    Name(String),
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

impl OutboundProxy {
    pub fn new(kind: OutboundProxyKind, host: impl Into<String>, port: u16) -> Self {
        Self {
            kind,
            host: host.into(),
            port,
            username: None,
            password: None,
            resolves_locally: false,
            telnet_command: r"connect %host %port\n".to_owned(),
        }
    }

    /// With an account on the proxy.
    #[must_use]
    pub fn with_login(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(Zeroizing::new(password.into()));
        self
    }

    /// Connects to the proxy, and through it to `host:port`.
    pub async fn connect(&self, host: &str, port: u16) -> TokioResult<ProxiedStream<TcpStream>> {
        let stream = match TcpStream::connect((self.host.as_str(), self.port)).await {
            Ok(stream) => stream,
            Err(e) => return Err(self.error(format!("cannot be reached: {e}"))),
        };
        stream.set_nodelay(true)?;
        self.connect_over(stream, host, port).await
    }

    /// The same over a connection to the proxy, such as one through another proxy.
    pub async fn connect_over<S>(&self, mut stream: S, host: &str, port: u16) -> TokioResult<ProxiedStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let target = self.target(host, port).await?;
        let mut watch = None;
        let done = match self.kind {
            OutboundProxyKind::Socks4 | OutboundProxyKind::Socks4a => self.socks4(&mut stream, &target, port).await,
            OutboundProxyKind::Socks5 => self.socks5(&mut stream, &target, port).await,
            OutboundProxyKind::Http => self.http(&mut stream, &target, port).await,
            OutboundProxyKind::Telnet => {
                watch = Some(Watch::new(Who::Proxy(format!("{}:{}", self.host, self.port))));
                let command = self.telnet_line(&target, port)?;
                send(&mut stream, &command).await;
                Ok(())
            }
        };
        match done {
            Ok(()) => Ok(ProxiedStream { inner: stream, watch }),
            Err(TokioError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                Err(self.error("ended the connection without an answer"))
            }
            Err(TokioError::Io(e)) => Err(self.error(format!("failed: {e}"))),
            Err(e) => Err(e),
        }
    }

    fn error(&self, what: impl fmt::Display) -> TokioError {
        TokioError::Proxy {
            reason: format!("the proxy {}:{} {what}", self.host, self.port),
        }
    }

    fn refusal(&self, target: &Target, port: u16, answer: impl fmt::Display) -> TokioError {
        self.error(format!("refused to connect to {target}:{port}: {answer}"))
    }

    async fn target(&self, host: &str, port: u16) -> TokioResult<Target> {
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if bare.is_empty() || bare.chars().any(|c| c.is_control() || c.is_whitespace()) || !bare.is_ascii() {
            return Err(invalid(
                "the name of the server must be ASCII, without spaces and control characters",
            ));
        }
        let only_v4 = self.kind == OutboundProxyKind::Socks4;
        if let Ok(address) = bare.parse::<IpAddr>() {
            return if only_v4 && address.is_ipv6() {
                Err(invalid("SOCKS 4 has no IPv6 addresses"))
            } else {
                Ok(Target::Address(address))
            };
        }
        if !self.resolves_locally && !only_v4 {
            return Ok(Target::Name(bare.to_owned()));
        }
        let prefers_v4 = matches!(self.kind, OutboundProxyKind::Socks4 | OutboundProxyKind::Socks4a);
        tokio::net::lookup_host((bare, port))
            .await?
            .map(|address| address.ip())
            .find(|address| address.is_ipv4() || !prefers_v4)
            .map(Target::Address)
            .ok_or_else(|| invalid("the server has no address that the proxy could take"))
    }

    async fn socks4<S>(&self, stream: &mut S, target: &Target, port: u16) -> TokioResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut request = vec![4, 1];
        request.extend_from_slice(&port.to_be_bytes());
        // 0.0.0.x announces a name.
        let (address, name) = match target {
            Target::Address(IpAddr::V4(address)) => (*address, None),
            other => (Ipv4Addr::new(0, 0, 0, 1), Some(other.to_string())),
        };
        request.extend_from_slice(&address.octets());
        request.extend_from_slice(socks_field(
            self.username.as_deref().unwrap_or_default(),
            "the user name",
        )?);
        request.push(0);
        if let Some(name) = name {
            request.extend_from_slice(socks_field(&name, "the name of the server")?);
            request.push(0);
        }
        send(stream, &request).await;
        let [version, code, ..] = read_array::<8, _>(stream).await?;
        if version != 0 {
            return Err(self.error("does not speak SOCKS 4"));
        }
        let reason = match code {
            0x5a => return Ok(()),
            0x5b => "request rejected or failed (91)",
            0x5c => "it cannot reach the identd of this machine (92)",
            0x5d => "identd names another user (93)",
            _ => return Err(self.refusal(target, port, format_args!("code {code}"))),
        };
        Err(self.refusal(target, port, reason))
    }

    async fn socks5<S>(&self, stream: &mut S, target: &Target, port: u16) -> TokioResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        const NOT_SOCKS: &str = "does not speak SOCKS 5";
        send(
            stream,
            if self.username.is_some() {
                &[5, 2, 0, 2]
            } else {
                &[5, 1, 0]
            },
        )
        .await;
        let [version, method] = read_array(stream).await?;
        if version != 5 {
            return Err(self.error(NOT_SOCKS));
        }
        match (method, &self.username) {
            (0, _) => {}
            (2, Some(username)) => {
                let password = self.password.as_ref().map_or("", |p| p.as_str());
                let mut login = Zeroizing::new(vec![1]);
                push_counted(&mut login, username, "the user name")?;
                push_counted(&mut login, password, "the password")?;
                send(stream, &login).await;
                let [_, status] = read_array(stream).await?;
                if status != 0 {
                    return Err(self.error(format!("refused the user name and password (status {status})")));
                }
            }
            (_, None) => return Err(self.error("wants a login")),
            (_, Some(_)) => return Err(self.error("takes no login with a user name and password")),
        }

        let mut request = vec![5, 1, 0];
        match target {
            Target::Address(IpAddr::V4(address)) => {
                request.push(1);
                request.extend_from_slice(&address.octets());
            }
            Target::Address(IpAddr::V6(address)) => {
                request.push(4);
                request.extend_from_slice(&address.octets());
            }
            Target::Name(name) => {
                request.push(3);
                push_counted(&mut request, name, "the name of the server")?;
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        send(stream, &request).await;
        let [version, code, _, address_type] = read_array(stream).await?;
        if version != 5 {
            return Err(self.error(NOT_SOCKS));
        }
        let reason = match code {
            0 => "",
            1 => "general failure (1)",
            2 => "not allowed by its rules (2)",
            3 => "network unreachable (3)",
            4 => "host unreachable (4)",
            5 => "connection refused (5)",
            6 => "time to live expired (6)",
            7 => "command not supported (7)",
            8 => "kind of address not supported (8)",
            _ => return Err(self.refusal(target, port, format_args!("code {code}"))),
        };
        if code != 0 {
            return Err(self.refusal(target, port, reason));
        }
        // Its own address, which says nothing here.
        let len = match address_type {
            1 => 4,
            3 => usize::from(stream.read_u8().await?),
            4 => 16,
            _ => return Err(self.error("answered with an unknown kind of address")),
        };
        stream.read_exact(&mut vec![0; len + 2]).await?;
        Ok(())
    }

    async fn http<S>(&self, stream: &mut S, target: &Target, port: u16) -> TokioResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        const NOT_HTTP: &str = "does not speak HTTP";
        let authority = match target {
            Target::Address(IpAddr::V6(address)) => format!("[{address}]:{port}"),
            other => format!("{other}:{port}"),
        };
        let mut request = Zeroizing::new(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"));
        if let Some(username) = &self.username {
            if username.contains(':') {
                return Err(invalid("the user name of an HTTP proxy cannot have a colon"));
            }
            let password = self.password.as_ref().map_or("", |p| p.as_str());
            let account = Zeroizing::new(format!("{username}:{password}"));
            request.push_str("Proxy-Authorization: Basic ");
            request.push_str(&Zeroizing::new(BASE64.encode(account.as_bytes())));
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        send(stream, request.as_bytes()).await;

        // A byte at a time: what follows the header is the server's.
        let mut header = Vec::new();
        while !header.ends_with(b"\n\n") && !header.ends_with(b"\n\r\n") {
            if header.len() == MAX_HEADER || (header.len() == 5 && header != b"HTTP/") {
                return Err(self.error(NOT_HTTP));
            }
            header.push(stream.read_u8().await?);
        }
        let header = String::from_utf8_lossy(&header);
        let mut lines = header.lines();
        let status = lines
            .next()
            .and_then(|line| line.split_once(' '))
            .map_or("", |(_, status)| status.trim());
        let code = status.split(' ').next().unwrap_or_default();
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(self.error(NOT_HTTP));
        }
        if code.starts_with('2') {
            return Ok(());
        }
        let mut answer = status.to_owned();
        if code == "407" {
            let schemes: Vec<_> = lines
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("Proxy-Authenticate"))
                .filter_map(|(_, value)| value.split_whitespace().next())
                .collect();
            answer.push_str(&format!(" (it takes: {})", schemes.join(", ")));
        }
        Err(self.refusal(target, port, printable(&answer)))
    }

    /// [`Self::telnet_command`] with its values.
    fn telnet_line(&self, target: &Target, port: u16) -> TokioResult<Zeroizing<Vec<u8>>> {
        let username = self.username.as_deref().unwrap_or_default();
        let password = self.password.as_ref().map_or("", |p| p.as_str());
        // A line end would begin another command.
        if username.chars().chain(password.chars()).any(char::is_control) {
            return Err(invalid("the account of the proxy has control characters"));
        }
        let (target, port, proxy_port) = (target.to_string(), port.to_string(), self.port.to_string());
        let values = [
            ("%proxyhost", self.host.as_str()),
            ("%proxyport", &proxy_port),
            ("%host", &target),
            ("%port", &port),
            ("%user", username),
            ("%pass", password),
            ("%%", "%"),
            (r"\r", "\r"),
            (r"\n", "\n"),
            (r"\t", "\t"),
        ];
        let mut line = Zeroizing::new(Vec::new());
        let mut rest = self.telnet_command.as_str();
        while let Some(first) = rest.chars().next() {
            let found = values.iter().find(|(key, _)| {
                rest.get(..key.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(key))
            });
            if let Some((key, value)) = found {
                line.extend_from_slice(value.as_bytes());
                rest = rest.get(key.len()..).unwrap_or_default();
                continue;
            }
            if first == '\\' {
                let code = rest
                    .get(1..4)
                    .and_then(|code| code.strip_prefix(['x', 'X']))
                    .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok());
                if let Some(code) = code {
                    line.push(code);
                    rest = rest.get(4..).unwrap_or_default();
                    continue;
                }
                rest = rest.get(1..).unwrap_or_default();
            }
            // The character itself, also after a backslash.
            let mut chars = rest.chars();
            if let Some(c) = chars.next() {
                line.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            rest = chars.as_str();
        }
        Ok(line)
    }
}

/// A program of this machine whose standard input and output are the connection to a server, as OpenSSH's
/// `ProxyCommand`. In the arguments, `%host` or `%h` is the server, `%port` or `%p` its port, and `%%` a percent sign.
///
/// If the program ends before the server says anything, the error has its exit status and what it wrote. It is killed when
/// the stream is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCommand {
    program: String,
    arguments: Vec<String>,
    is_shell: bool,
}

impl ProxyCommand {
    /// A program run without a shell: its arguments reach it as they are.
    pub fn new(program: impl Into<String>, arguments: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            program: program.into(),
            arguments: arguments.into_iter().map(Into::into).collect(),
            is_shell: false,
        }
    }

    /// A line of the system's shell, `/bin/sh` or `cmd.exe`. The names of servers can then only have letters, digits and
    /// `.:_-`, as others could be commands.
    pub fn shell(command: impl Into<String>) -> Self {
        Self {
            program: command.into(),
            arguments: Vec::new(),
            is_shell: true,
        }
    }

    /// Starts the program for `host:port`. Must be called on a Tokio runtime.
    pub fn connect(&self, host: &str, port: u16) -> TokioResult<ProxiedStream<CommandStream>> {
        let is_plain = |c: char| c.is_ascii_alphanumeric() || ".:_-".contains(c);
        if host.is_empty()
            || host.starts_with('-')
            || host.chars().any(char::is_control)
            || (self.is_shell && !host.chars().all(is_plain))
        {
            return Err(invalid(
                "the name of the server is empty or has characters that could be a command",
            ));
        }
        let mut command = if self.is_shell {
            shell(&expand(&self.program, host, port))
        } else {
            let mut command = Command::new(&self.program);
            command.args(self.arguments.iter().map(|argument| expand(argument, host, port)));
            command
        };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| TokioError::Proxy {
                reason: format!("cannot run the proxy command: {e}"),
            })?;
        let (Some(stdin), Some(stdout), Some(stderr)) = (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(TokioError::closed());
        };
        let program = tokio::spawn(watch_program(child, stderr));
        Ok(ProxiedStream {
            inner: CommandStream {
                stdin,
                stdout,
                program: program.abort_handle(),
            },
            watch: Some(Watch::new(Who::Program(program))),
        })
    }
}

#[cfg(windows)]
fn shell(line: &str) -> Command {
    let mut command = Command::new("cmd.exe");
    // As it is: cmd does not read its arguments as other programs do.
    command.raw_arg(format!("/d /s /c \"{line}\""));
    command
}

#[cfg(not(windows))]
fn shell(line: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(line);
    command
}

fn expand(text: &str, host: &str, port: u16) -> String {
    let port = port.to_string();
    let values = [
        ("%host", host),
        ("%port", &port),
        ("%h", host),
        ("%p", &port),
        ("%%", "%"),
    ];
    let (mut result, mut rest) = (String::new(), text);
    while let Some(at) = rest.find('%') {
        let (before, from) = rest.split_at(at);
        result.push_str(before);
        let (value, left) = values
            .iter()
            .find_map(|(key, value)| from.strip_prefix(key).map(|left| (*value, left)))
            .unwrap_or_else(|| ("%", from.strip_prefix('%').unwrap_or_default()));
        result.push_str(value);
        rest = left;
    }
    result.push_str(rest);
    result
}

/// The standard input and output of a [`ProxyCommand`]. Dropping it kills the program.
#[derive(Debug)]
pub struct CommandStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
    /// Of the task that owns the program.
    program: AbortHandle,
}

impl Drop for CommandStream {
    fn drop(&mut self) {
        self.program.abort();
    }
}

impl AsyncRead for CommandStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for CommandStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// How a program ended, and what it wrote to its standard error.
type Ending = (io::Result<ExitStatus>, Vec<u8>);

/// Reads all of the standard error, so that the program never waits, and keeps the beginning.
async fn watch_program(mut child: Child, mut stderr: ChildStderr) -> Ending {
    let (mut text, mut buffer) = (Vec::new(), [0; 1024]);
    while let Ok(count @ 1..) = stderr.read(&mut buffer).await {
        let room = MAX_TEXT.saturating_sub(text.len());
        text.extend(buffer.iter().take(count.min(room)));
    }
    (child.wait().await, text)
}

/// A connection that a proxy made. A [`OutboundProxyKind::Telnet`] or a [`ProxyCommand`] may say something of its own before
/// the server, or instead: if it ends before the server says anything, reading fails with that text.
pub struct ProxiedStream<S> {
    inner: S,
    /// Until the server speaks.
    watch: Option<Watch>,
}

impl<S: fmt::Debug> fmt::Debug for ProxiedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxiedStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

/// The start of a stream, up to the line that begins with `SSH-`.
struct Watch {
    /// The beginning of what came.
    text: Vec<u8>,
    /// How much of `SSH-` the line has so far; `None` for another line.
    matched: Option<usize>,
    /// Who to name in the error.
    who: Who,
}

type Asked = Pin<Box<dyn Future<Output = String> + Send + Sync>>;

enum Who {
    Proxy(String),
    Program(tokio::task::JoinHandle<Ending>),
    /// The error is on its way.
    Asked(Asked),
}

impl Watch {
    fn new(who: Who) -> Self {
        Self {
            text: Vec::new(),
            matched: Some(0),
            who,
        }
    }

    /// Whether the server spoke.
    fn see(&mut self, data: &[u8]) -> bool {
        const START: &[u8] = b"SSH-";
        for &byte in data {
            self.matched = match self.matched {
                Some(count) if START.get(count) == Some(&byte) => Some(count + 1),
                _ if byte == b'\n' => Some(0),
                _ => None,
            };
            if self.matched == Some(START.len()) {
                return true;
            }
            if self.text.len() < MAX_TEXT {
                self.text.push(byte);
            }
        }
        false
    }

    /// The error for a stream that ended before the server spoke.
    fn poll_error(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let text = printable(String::from_utf8_lossy(&self.text).trim());
        let mut future: Asked = match core::mem::replace(&mut self.who, Who::Proxy(String::new())) {
            Who::Proxy(name) => Box::pin(core::future::ready(with_text(
                format!("the proxy {name} ended the connection"),
                &text,
            ))),
            Who::Program(ending) => Box::pin(explain_program(ending, text)),
            Who::Asked(future) => future,
        };
        let answer = future.as_mut().poll(cx);
        self.who = Who::Asked(future);
        answer.map(|reason| io::Error::other(TokioError::Proxy { reason }))
    }
}

fn with_text(message: String, text: &str) -> String {
    if text.is_empty() {
        message
    } else {
        format!("{message}: {text}")
    }
}

async fn explain_program(ending: tokio::task::JoinHandle<Ending>, text: String) -> String {
    // It closed its output; it may still run, or have left others that hold its standard error.
    match tokio::time::timeout(core::time::Duration::from_secs(2), ending).await {
        Ok(Ok((Ok(status), errors))) => {
            let errors = printable(String::from_utf8_lossy(&errors).trim());
            with_text(
                format!("the proxy command ended with {status}"),
                format!("{text} {errors}").trim(),
            )
        }
        _ => with_text("the proxy command closed its output".to_owned(), &text),
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ProxiedStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let has_room = buf.remaining() > 0;
        if !matches!(&this.watch, Some(Watch { who: Who::Asked(_), .. })) {
            match (ready!(Pin::new(&mut this.inner).poll_read(cx, buf)), &mut this.watch) {
                (Ok(()), _) => {}
                // A reset ends it as well. The error of another proxy on the way says more.
                (Err(e), Some(watch)) if !e.get_ref().is_some_and(|e| e.is::<TokioError>()) => {
                    return watch.poll_error(cx).map(Err);
                }
                (Err(e), _) => return Poll::Ready(Err(e)),
            }
        }
        if let Some(watch) = &mut this.watch {
            let data = buf.filled().get(before..).unwrap_or_default();
            if data.is_empty() && has_room {
                return watch.poll_error(cx).map(Err);
            }
            if watch.see(data) {
                this.watch = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProxiedStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn invalid(reason: &str) -> TokioError {
    TokioError::Proxy {
        reason: reason.to_owned(),
    }
}

/// The text of a peer in one line: without what would steer a terminal or begin another line of a log.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            '\u{ad}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => '?',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// A field of SOCKS: at most 255 bytes, none zero.
fn socks_field<'a>(text: &'a str, what: &str) -> TokioResult<&'a [u8]> {
    if text.len() > 255 || text.contains('\0') {
        return Err(invalid(&format!(
            "SOCKS cannot carry {what}: it has more than 255 bytes, or a zero"
        )));
    }
    Ok(text.as_bytes())
}

fn push_counted(request: &mut Vec<u8>, text: &str, what: &str) -> TokioResult<()> {
    let field = socks_field(text, what)?;
    request.push(u8::try_from(field.len()).map_err(|_| invalid(what))?);
    request.extend_from_slice(field);
    Ok(())
}

/// A failure is left to what is read next: the proxy may have said why it hung up.
async fn send<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) {
    if stream.write_all(data).await.is_ok() {
        let _ = stream.flush().await;
    }
}

async fn read_array<const N: usize, S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<[u8; N]> {
    let mut buffer = [0; N];
    stream.read_exact(&mut buffer).await?;
    Ok(buffer)
}
