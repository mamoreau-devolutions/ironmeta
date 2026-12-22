//! A declarative [`ProxyPolicy`] (channel types, requests, commands, forwarding targets, SFTP operations) and
//! [`PolicyFilter`], which applies one in front of any [`ProxyFilter`].

use ironssh_connector::{AuthAttempt, ChannelId};
use ironssh_pdu::{ChannelRequestKind, ChannelType, GlobalRequestKind};
use ironssh_sftp::extensions::ExtendedRequest;
use ironssh_sftp::{OpenFlags, Request, Response};

use super::{ChannelExit, DataStream, Direction, ProxyFilter, Upstream};

/// Channel requests that only steer a running session; a policy never refuses them.
const STEERING_REQUESTS: &[&str] = &[
    "window-change",
    "signal",
    "xon-xoff",
    "break",
    "keepalive@openssh.com",
    "exit-status",
    "exit-signal",
    "eow@openssh.com",
];

/// Global requests with no effect on the server; a policy never refuses them.
const HARMLESS_GLOBAL_REQUESTS: &[&str] = &["keepalive@openssh.com", "no-more-sessions@openssh.com"];

/// Which values of one kind a policy lets through: all, none, or those matching one of the patterns, where
/// `*` matches any run of characters and `?` any one character, over the whole value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allow {
    All,
    Nothing,
    Only(Vec<String>),
}

impl Allow {
    /// Values matching one of `patterns`.
    pub fn only<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Only(patterns.into_iter().map(Into::into).collect())
    }

    /// Whether `value` is let through. [`Only`](Self::Only) never lets a NUL through: a server written in C may
    /// take what comes before it for the whole value.
    pub fn allows(&self, value: &str) -> bool {
        match self {
            Self::All => true,
            Self::Nothing => false,
            Self::Only(patterns) => {
                !value.contains('\0') && patterns.iter().any(|pattern| wildcard_match(pattern, value))
            }
        }
    }

    /// Whether the socket path `path` is let through: patterns do not vouch for one with `..`, which leads
    /// `/run/app/../docker.sock` out of `/run/app/*`.
    fn allows_socket(&self, path: &str) -> bool {
        self.allows(path) && (*self == Self::All || !has_parent(path))
    }
}

/// `*` and `?` wildcards over the whole text.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    // The position after the last `*`, and the text position it was tried at.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p + 1, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((after, tried)) => {
                    p = after;
                    t = tried + 1;
                    star = Some((after, tried + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// What a client may do through the proxy, beyond its login. Start from [`allow_all`](Self::allow_all) and
/// remove, or from [`deny_all`](Self::deny_all) and add.
///
/// Commands are matched as the client sends them, and servers run them through the user's shell: a pattern
/// such as `ls *` also lets `ls; rm -rf ~` through. Allow exact commands, or end patterns with arguments a
/// shell cannot split (and prefer forced commands on the server for anything stronger).
#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    sessions: bool,
    shell: bool,
    pty: bool,
    exec: Allow,
    subsystems: Allow,
    env: Allow,
    x11: bool,
    agent_forwarding: bool,
    local_forwarding: Allow,
    remote_forwarding: Allow,
    streamlocal: Allow,
    other: bool,
    sftp: SftpPolicy,
}

impl ProxyPolicy {
    /// Everything is let through.
    pub fn allow_all() -> Self {
        Self {
            sessions: true,
            shell: true,
            pty: true,
            exec: Allow::All,
            subsystems: Allow::All,
            env: Allow::All,
            x11: true,
            agent_forwarding: true,
            local_forwarding: Allow::All,
            remote_forwarding: Allow::All,
            streamlocal: Allow::All,
            other: true,
            sftp: SftpPolicy::allow_all(),
        }
    }

    /// Nothing is let through but what keeps a session alive (window changes, signals, keepalives): add
    /// what the client may do with the `with_*` methods.
    pub fn deny_all() -> Self {
        Self {
            sessions: false,
            shell: false,
            pty: false,
            exec: Allow::Nothing,
            subsystems: Allow::Nothing,
            env: Allow::Nothing,
            x11: false,
            agent_forwarding: false,
            local_forwarding: Allow::Nothing,
            remote_forwarding: Allow::Nothing,
            streamlocal: Allow::Nothing,
            other: false,
            sftp: SftpPolicy::allow_all(),
        }
    }

    /// `session` channels, without which no shell, command or subsystem runs.
    #[must_use]
    pub fn with_sessions(mut self, allowed: bool) -> Self {
        self.sessions = allowed;
        self
    }

    /// Interactive shells (`shell`).
    #[must_use]
    pub fn with_shell(mut self, allowed: bool) -> Self {
        self.shell = allowed;
        self
    }

    /// Pseudo-terminals (`pty-req`).
    #[must_use]
    pub fn with_pty(mut self, allowed: bool) -> Self {
        self.pty = allowed;
        self
    }

    /// Commands (`exec`), matched against the whole command line.
    #[must_use]
    pub fn with_exec(mut self, commands: Allow) -> Self {
        self.exec = commands;
        self
    }

    /// Subsystems by name (`sftp`, ...).
    #[must_use]
    pub fn with_subsystems(mut self, names: Allow) -> Self {
        self.subsystems = names;
        self
    }

    /// Environment variables (`env`), by name.
    #[must_use]
    pub fn with_env(mut self, names: Allow) -> Self {
        self.env = names;
        self
    }

    /// X11 forwarding: the `x11-req` request and the `x11` channels the server opens.
    #[must_use]
    pub fn with_x11(mut self, allowed: bool) -> Self {
        self.x11 = allowed;
        self
    }

    /// Agent forwarding: `auth-agent-req@openssh.com` and the agent channels the server opens.
    #[must_use]
    pub fn with_agent_forwarding(mut self, allowed: bool) -> Self {
        self.agent_forwarding = allowed;
        self
    }

    /// Local port forwarding (`direct-tcpip`), matched against `host:port` of the destination, as the client
    /// names it (`db.internal:5432`, `*.internal:443`, `*:443`). It is text, resolved by the server: `10.0.0.*:*`
    /// also lets the name `10.0.0.example.com` through, wherever that leads.
    #[must_use]
    pub fn with_local_forwarding(mut self, destinations: Allow) -> Self {
        self.local_forwarding = destinations;
        self
    }

    /// Remote port forwarding (`tcpip-forward`), matched against `address:port` the server is asked to bind
    /// (`localhost:8080`, `*:0` for a port of the server's choice); the `forwarded-tcpip` channels that follow
    /// are let through with it.
    #[must_use]
    pub fn with_remote_forwarding(mut self, binds: Allow) -> Self {
        self.remote_forwarding = binds;
        self
    }

    /// Unix socket forwarding: `direct-streamlocal@openssh.com` channels to sockets on the server, and
    /// `streamlocal-forward@openssh.com` (with the `forwarded-streamlocal@openssh.com` channels that follow),
    /// matched against the socket path.
    #[must_use]
    pub fn with_streamlocal_forwarding(mut self, socket_paths: Allow) -> Self {
        self.streamlocal = socket_paths;
        self
    }

    /// Channel types, channel requests and global requests this policy does not name (`streamlocal`
    /// forwarding, vendor extensions, ...).
    #[must_use]
    pub fn with_other_requests(mut self, allowed: bool) -> Self {
        self.other = allowed;
        self
    }

    /// The SFTP operations on channels where the `sftp` subsystem is let through.
    #[must_use]
    pub fn with_sftp(mut self, sftp: SftpPolicy) -> Self {
        self.sftp = sftp;
        self
    }

    /// The SFTP part of the policy.
    pub fn sftp(&self) -> &SftpPolicy {
        &self.sftp
    }

    /// Whether a channel either side opens is let through.
    pub fn allows_channel_open(&self, channel_type: &ChannelType) -> bool {
        match channel_type {
            ChannelType::Session => self.sessions,
            ChannelType::X11 { .. } => self.x11,
            ChannelType::DirectTcpip {
                host_to_connect,
                port_to_connect,
                ..
            } => self
                .local_forwarding
                .allows(&format!("{host_to_connect}:{port_to_connect}")),
            ChannelType::ForwardedTcpip { .. } => self.remote_forwarding != Allow::Nothing,
            ChannelType::DirectStreamlocal { socket_path } => self.streamlocal.allows_socket(socket_path),
            ChannelType::ForwardedStreamlocal { .. } => self.streamlocal != Allow::Nothing,
            ChannelType::Other { name, .. } if name == super::AGENT_CHANNEL => self.agent_forwarding,
            _ => self.other,
        }
    }

    /// Whether a request from the client on a channel is let through.
    pub fn allows_channel_request(&self, request: &ChannelRequestKind) -> bool {
        match request {
            ChannelRequestKind::Pty(_) => self.pty,
            ChannelRequestKind::X11 { .. } => self.x11,
            ChannelRequestKind::Env { name, .. } => self.env.allows(name),
            ChannelRequestKind::Shell => self.shell,
            // A pattern for one line says nothing about the next ones.
            ChannelRequestKind::Exec { command } => {
                self.exec == Allow::All || (!command.contains(['\n', '\r', '\0']) && self.exec.allows(command))
            }
            ChannelRequestKind::Subsystem { name } => self.subsystems.allows(name),
            ChannelRequestKind::Other { name, .. } if name == super::AGENT_REQUEST => self.agent_forwarding,
            ChannelRequestKind::Other { name, .. } => self.other || STEERING_REQUESTS.contains(&name.as_str()),
            ChannelRequestKind::WindowChange { .. }
            | ChannelRequestKind::XonXoff { .. }
            | ChannelRequestKind::Signal { .. }
            | ChannelRequestKind::ExitStatus { .. }
            | ChannelRequestKind::ExitSignal { .. } => true,
        }
    }

    /// Whether a global request from the client is let through.
    pub fn allows_global_request(&self, request: &GlobalRequestKind) -> bool {
        match request {
            GlobalRequestKind::TcpipForward {
                address_to_bind,
                port_to_bind,
            } => self
                .remote_forwarding
                .allows(&format!("{address_to_bind}:{port_to_bind}")),
            GlobalRequestKind::CancelTcpipForward { .. } => true,
            GlobalRequestKind::StreamlocalForward { socket_path } => self.streamlocal.allows_socket(socket_path),
            GlobalRequestKind::CancelStreamlocalForward { .. } => true,
            GlobalRequestKind::Other { name, .. } => self.other || HARMLESS_GLOBAL_REQUESTS.contains(&name.as_str()),
            _ => self.other,
        }
    }
}

impl Default for ProxyPolicy {
    fn default() -> Self {
        Self::allow_all()
    }
}

/// Which SFTP operations a client may run: all, or only those that do not change anything
/// ([`read_only`](Self::read_only)), and only on paths under some directories ([`with_roots`](Self::with_roots)).
///
/// Paths are compared as text; symbolic links on the server are not followed, so a link under a root that points
/// out of it is not caught here. Under roots, paths and link targets with a `..` are refused: after a symbolic
/// link, or once a link or directory is moved, it leads elsewhere than its text says. (Clients usually have the
/// server resolve them first, with `REALPATH`.) Requests naming a path relative to the
/// session's starting directory are refused under roots unless [`with_home`](Self::with_home) says what that
/// directory is. Extensions this crate does not know are refused under either restriction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpPolicy {
    read_only: bool,
    roots: Option<Vec<String>>,
    home: Option<String>,
    case_insensitive: bool,
}

impl SftpPolicy {
    /// Every operation, on every path.
    pub fn allow_all() -> Self {
        Self {
            read_only: false,
            roots: None,
            home: None,
            case_insensitive: false,
        }
    }

    /// Only operations that change nothing: opening for reading, reading, listing, attributes and links.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Only paths at or under one of these absolute directories (`/srv/share`, `/C:/Data` on Windows).
    #[must_use]
    pub fn with_roots<I, S>(mut self, roots: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.roots = Some(
            roots
                .into_iter()
                .filter_map(|root| normalize(root.as_ref(), None))
                .collect(),
        );
        self
    }

    /// The directory relative paths start from (the user's home on most servers).
    #[must_use]
    pub fn with_home(mut self, home: &str) -> Self {
        self.home = normalize(home, None);
        self
    }

    /// Compares paths without regard to ASCII case, as Windows servers do.
    #[must_use]
    pub fn with_case_insensitive_paths(mut self) -> Self {
        self.case_insensitive = true;
        self
    }

    /// Whether the request is let through.
    pub fn allows(&self, request: &Request) -> bool {
        let path = |path: &str| self.allows_path(path);
        match request {
            // Looking up where things are reveals no content.
            Request::Realpath { .. } => true,
            // Handles were checked when they were opened.
            Request::Close { .. } | Request::Read { .. } | Request::Fstat { .. } | Request::Readdir { .. } => true,
            Request::Write { .. } | Request::Fsetstat { .. } => !self.read_only,
            Request::Open { path: p, flags, .. } => {
                let writes = [
                    OpenFlags::WRITE,
                    OpenFlags::APPEND,
                    OpenFlags::CREATE,
                    OpenFlags::TRUNCATE,
                ]
                .into_iter()
                .any(|flag| flags.contains(flag));
                !(self.read_only && writes) && path(p)
            }
            Request::Lstat { path: p }
            | Request::Stat { path: p }
            | Request::Opendir { path: p }
            | Request::Readlink { path: p } => path(p),
            Request::Setstat { path: p, .. }
            | Request::Remove { path: p }
            | Request::Mkdir { path: p, .. }
            | Request::Rmdir { path: p } => !self.read_only && path(p),
            Request::Rename { from, to } => !self.read_only && path(from) && path(to),
            Request::Symlink { link, target } => !self.read_only && path(link) && self.allows_link_target(link, target),
            Request::Extended { name, data } => self.allows_extended(name, data),
        }
    }

    fn allows_extended(&self, name: &str, data: &[u8]) -> bool {
        let restricted = self.read_only || self.roots.is_some();
        let Ok(Some(request)) = ExtendedRequest::from_request(name, data) else {
            return !restricted;
        };
        let path = |path: &str| self.allows_path(path);
        match request {
            ExtendedRequest::Limits | ExtendedRequest::ExpandPath { .. } | ExtendedRequest::HomeDirectory { .. } => {
                true
            }
            ExtendedRequest::Fstatvfs { .. } | ExtendedRequest::Fsync { .. } => true,
            ExtendedRequest::Statvfs { path: p } => path(&p),
            ExtendedRequest::CopyData { .. } => !self.read_only,
            ExtendedRequest::Lsetstat { path: p, .. } => !self.read_only && path(&p),
            ExtendedRequest::PosixRename { from, to } => !self.read_only && path(&from) && path(&to),
            ExtendedRequest::Hardlink { existing, new } => !self.read_only && path(&existing) && path(&new),
        }
    }

    /// A symbolic link's target is resolved from the link's directory.
    fn allows_link_target(&self, link: &str, target: &str) -> bool {
        if self.roots.is_none() {
            return true;
        }
        if has_parent(target) || target.contains('\0') {
            return false;
        }
        let links = readings(link, self.home.as_deref());
        !links.is_empty()
            && links.iter().all(|link| {
                let parent = link
                    .rsplit_once('/')
                    .map_or("/", |(parent, _)| if parent.is_empty() { "/" } else { parent });
                self.all_under_roots(&readings(target, Some(parent)))
            })
    }

    fn all_under_roots(&self, paths: &[String]) -> bool {
        !paths.is_empty() && paths.iter().all(|path| self.under_roots(path))
    }

    fn allows_path(&self, path: &str) -> bool {
        if self.roots.is_none() {
            return true;
        }
        if has_parent(path) || path.contains('\0') {
            return false;
        }
        self.all_under_roots(&readings(path, self.home.as_deref()))
    }

    fn under_roots(&self, path: &str) -> bool {
        let Some(roots) = &self.roots else {
            return true;
        };
        let fold = |s: &str| {
            if self.case_insensitive {
                s.to_ascii_lowercase()
            } else {
                s.to_owned()
            }
        };
        let path = fold(path);
        roots.iter().map(|root| fold(root)).any(|root| {
            root == "/" || path == root || path.strip_prefix(&root).is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

impl Default for SftpPolicy {
    fn default() -> Self {
        Self::allow_all()
    }
}

/// Whether a component of `path` is `..`, on Unix or Windows.
fn has_parent(path: &str) -> bool {
    path.split(['/', '\\']).any(|part| part == "..")
}

/// Every path a server may take `path` for, normalized; none when it is relative without a `base`. A backslash
/// separates names on Windows and is part of one elsewhere (`/etc/x\..\..\srv\f` is a file of `/etc` on Unix),
/// so a path with backslashes has both readings unless it leads to a Windows drive.
fn readings(path: &str, base: Option<&str>) -> Vec<String> {
    let Some(windows) = normalize(path, base) else {
        return Vec::new();
    };
    let on_drive = matches!(windows.as_bytes(), [b'/', letter, b':', ..] if letter.is_ascii_alphabetic());
    let unix = (path.contains('\\') && !on_drive)
        .then(|| absolute(path, base))
        .flatten()
        .map(|full| collapse(&full));
    core::iter::once(windows).chain(unix).collect()
}

/// `path` as an absolute path without `.`, `..`, repeated or trailing separators; a relative path is resolved
/// from `base` (`None` when there is none). Backslashes count as separators, and a Windows drive (`C:/x`)
/// gets the leading slash Windows servers write (`/C:/x`).
fn normalize(path: &str, base: Option<&str>) -> Option<String> {
    absolute(&path.replace('\\', "/"), base).map(|full| collapse(&full))
}

/// `path` from `base` when it is relative.
fn absolute(path: &str, base: Option<&str>) -> Option<String> {
    let drive = {
        let bytes = path.as_bytes();
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
    };
    Some(if path.starts_with('/') {
        path.to_owned()
    } else if drive {
        format!("/{path}")
    } else {
        format!("{}/{path}", base?)
    })
}

/// Without `.`, `..`, repeated or trailing slashes.
fn collapse(full: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A [`ProxyFilter`] that applies a [`ProxyPolicy`] first and asks `inner` only about what the policy lets
/// through; `inner` hears each refusal through [`ProxyFilter::policy_refused`].
#[derive(Debug)]
pub struct PolicyFilter<F> {
    policy: ProxyPolicy,
    inner: F,
}

impl<F: ProxyFilter> PolicyFilter<F> {
    pub fn new(policy: ProxyPolicy, inner: F) -> Self {
        Self { policy, inner }
    }

    pub fn policy(&self) -> &ProxyPolicy {
        &self.policy
    }

    pub fn inner(&self) -> &F {
        &self.inner
    }

    pub fn into_inner(self) -> F {
        self.inner
    }
}

impl<F: ProxyFilter> ProxyFilter for PolicyFilter<F> {
    fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> impl Future<Output = Option<Upstream>> + Send {
        self.inner.authenticate(user, attempt)
    }

    fn upstream_login_failed(&mut self, reason: &str) {
        self.inner.upstream_login_failed(reason);
    }

    fn channel_open(&mut self, channel_type: &ChannelType) -> bool {
        if !self.policy.allows_channel_open(channel_type) {
            self.inner.policy_refused(&format!("channel {}", channel_type.name()));
            return false;
        }
        self.inner.channel_open(channel_type)
    }

    fn channel_opened(&mut self, channel: ChannelId, channel_type: &ChannelType) {
        self.inner.channel_opened(channel, channel_type);
    }

    fn channel_request(&mut self, channel: ChannelId, request: &ChannelRequestKind) -> bool {
        if !self.policy.allows_channel_request(request) {
            let what = match request {
                ChannelRequestKind::Exec { command } => format!("exec {command}"),
                ChannelRequestKind::Subsystem { name } => format!("subsystem {name}"),
                ChannelRequestKind::Env { name, .. } => format!("env {name}"),
                other => format!("request {}", other.name()),
            };
            self.inner.policy_refused(&what);
            return false;
        }
        self.inner.channel_request(channel, request)
    }

    fn global_request(&mut self, request: &GlobalRequestKind) -> bool {
        if !self.policy.allows_global_request(request) {
            self.inner.policy_refused(&format!("global request {}", request.name()));
            return false;
        }
        self.inner.global_request(request)
    }

    fn data(&mut self, channel: ChannelId, direction: Direction, stream: DataStream, data: &[u8]) {
        self.inner.data(channel, direction, stream, data);
    }

    fn channel_exit(&mut self, channel: ChannelId, exit: &ChannelExit) {
        self.inner.channel_exit(channel, exit);
    }

    fn sftp_request(&mut self, channel: ChannelId, id: u32, request: &Request) -> bool {
        if !self.policy.sftp.allows(request) {
            self.inner.policy_refused(&format!("sftp {}", sftp_operation(request)));
            return false;
        }
        self.inner.sftp_request(channel, id, request)
    }

    fn sftp_response(&mut self, channel: ChannelId, id: u32, response: &Response) {
        self.inner.sftp_response(channel, id, response);
    }

    fn channel_closed(&mut self, channel: ChannelId) {
        self.inner.channel_closed(channel);
    }

    fn policy_refused(&mut self, what: &str) {
        self.inner.policy_refused(what);
    }
}

/// A short description of an SFTP request, for refusals.
fn sftp_operation(request: &Request) -> String {
    match request {
        Request::Open { path, .. } => format!("open {path}"),
        Request::Write { .. } => "write".to_owned(),
        Request::Fsetstat { .. } => "fsetstat".to_owned(),
        Request::Lstat { path } | Request::Stat { path } => format!("stat {path}"),
        Request::Setstat { path, .. } => format!("setstat {path}"),
        Request::Opendir { path } => format!("opendir {path}"),
        Request::Remove { path } => format!("remove {path}"),
        Request::Mkdir { path, .. } => format!("mkdir {path}"),
        Request::Rmdir { path } => format!("rmdir {path}"),
        Request::Readlink { path } => format!("readlink {path}"),
        Request::Rename { from, to } => format!("rename {from} {to}"),
        Request::Symlink { link, target } => format!("symlink {link} -> {target}"),
        Request::Extended { name, .. } => format!("extension {name}"),
        other => format!("packet {}", other.packet_type()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("ls *", "ls -la"));
        assert!(!wildcard_match("ls *", "cat x"));
        assert!(wildcard_match("db?.corp:54*", "db1.corp:5432"));
        assert!(!wildcard_match("db?.corp:5432", "db12.corp:5432"));
        assert!(wildcard_match("*a*b*", "xxaYYbzz"));
        assert!(!wildcard_match("*a*b", "xxaYYbzz"));
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("/a/./b/../c//", None).as_deref(), Some("/a/c"));
        assert_eq!(normalize("/../..", None).as_deref(), Some("/"));
        assert_eq!(normalize("x/../../etc", Some("/home/u")).as_deref(), Some("/home/etc"));
        assert_eq!(normalize("x", None), None);
        assert_eq!(normalize("C:\\Data\\f", None).as_deref(), Some("/C:/Data/f"));
    }

    fn open(path: &str, flags: OpenFlags) -> Request {
        Request::Open {
            path: path.to_owned(),
            flags,
            attrs: Default::default(),
        }
    }

    #[test]
    fn sftp_read_only_and_roots() {
        let policy = SftpPolicy::allow_all()
            .read_only()
            .with_roots(["/srv/share"])
            .with_home("/srv/share/u");
        assert!(policy.allows(&open("/srv/share/a", OpenFlags::READ)));
        assert!(policy.allows(&open("docs/a", OpenFlags::READ)));
        assert!(!policy.allows(&open("/srv/share/a", OpenFlags::READ | OpenFlags::WRITE)));
        assert!(!policy.allows(&open("/srv/shared/a", OpenFlags::READ)));
        assert!(!policy.allows(&open("/srv/share/../x", OpenFlags::READ)));
        assert!(!policy.allows(&open("../../../etc/passwd", OpenFlags::READ)));
        assert!(policy.allows(&Request::Opendir {
            path: "/srv/share".to_owned()
        }));
        assert!(!policy.allows(&Request::Remove {
            path: "/srv/share/a".to_owned()
        }));
        assert!(policy.allows(&Request::Realpath { path: "/".to_owned() }));
        assert!(!policy.allows(&Request::Extended {
            name: "x@vendor".to_owned(),
            data: Vec::new()
        }));
        let rename = ExtendedRequest::PosixRename {
            from: "/srv/share/a".to_owned(),
            to: "/srv/share/b".to_owned(),
        };
        assert!(!policy.allows(&rename.to_request().expect("encode")));
        let statvfs = ExtendedRequest::Statvfs {
            path: "/etc".to_owned(),
        };
        assert!(!policy.allows(&statvfs.to_request().expect("encode")));

        let writable = SftpPolicy::allow_all()
            .with_roots(["/C:/Data"])
            .with_case_insensitive_paths();
        assert!(writable.allows(&open("c:\\data\\new", OpenFlags::WRITE | OpenFlags::CREATE)));
        assert!(!writable.allows(&open("relative", OpenFlags::READ)));
        let symlink = |link: &str, target: &str| Request::Symlink {
            link: link.to_owned(),
            target: target.to_owned(),
        };
        assert!(writable.allows(&symlink("/C:/Data/l", "sub/f")));
        assert!(!writable.allows(&symlink("/C:/Data/l", "../Windows")));
        assert!(SftpPolicy::allow_all().allows(&Request::Extended {
            name: "x@vendor".to_owned(),
            data: Vec::new()
        }));
    }

    #[test]
    fn backslashes_do_not_hide_a_unix_path() {
        let policy = SftpPolicy::allow_all()
            .with_roots(["/srv/share"])
            .with_home("/srv/share");
        // On a Unix server, these name files of `/etc/profile.d` and `/srv`.
        assert!(!policy.allows(&open(
            "/etc/profile.d/x\\..\\..\\..\\srv\\share\\f.sh",
            OpenFlags::WRITE
        )));
        assert!(policy.allows(&open("/srv/share/a\\b", OpenFlags::READ)));
        assert!(!policy.allows(&Request::Symlink {
            link: "/srv/share/a\\b".to_owned(),
            target: "../x".to_owned(),
        }));
        assert!(!policy.allows(&open("/srv/share/a\\..\\..\\x", OpenFlags::READ)));
    }

    /// Round 12 bug: `..` was resolved as text, but a server follows links first. With `/srv/share/x/y/d` a link
    /// to `/srv/share`, or a relative link moved up, a client could leave the roots.
    #[test]
    fn parents_do_not_leave_the_roots_through_links() {
        let policy = SftpPolicy::allow_all()
            .with_roots(["/srv/share"])
            .with_home("/srv/share/a/u");
        for path in [
            "/srv/share/x/y/d/../../etc/passwd",
            "/srv/share/x/y/d\\..\\..\\etc",
            "../../x",
            "/srv/share/x\0y",
        ] {
            assert!(!policy.allows(&open(path, OpenFlags::READ)), "{path}");
        }
        assert!(policy.allows(&open("/srv/share/..x/y..", OpenFlags::READ)));
        let symlink = |link: &str, target: &str| Request::Symlink {
            link: link.to_owned(),
            target: target.to_owned(),
        };
        assert!(!policy.allows(&symlink("/srv/share/x/y/l", "../../passwd")));
        assert!(policy.allows(&symlink("/srv/share/x/y/l", "/srv/share/f")));
        assert!(SftpPolicy::allow_all().allows(&symlink("/x/l", "../f")));
    }

    /// Round 12 bug: `/run/app/*` let `/run/app/../docker.sock` through.
    #[test]
    fn parents_do_not_leave_a_socket_pattern() {
        let policy = ProxyPolicy::deny_all().with_streamlocal_forwarding(Allow::only(["/run/app/*"]));
        for (path, allowed) in [
            ("/run/app/web.sock", true),
            ("/run/app/../docker.sock", false),
            ("/run/docker.sock\0/run/app/x", false),
        ] {
            let open = ChannelType::DirectStreamlocal {
                socket_path: path.to_owned(),
            };
            let bind = GlobalRequestKind::StreamlocalForward {
                socket_path: path.to_owned(),
            };
            assert_eq!(policy.allows_channel_open(&open), allowed, "{path}");
            assert_eq!(policy.allows_global_request(&bind), allowed, "{path}");
        }
    }

    /// Round 12 bug: a NUL hid the rest of a value from a server that stops at it.
    #[test]
    fn patterns_do_not_match_a_nul() {
        assert!(!Allow::only(["*.corp:5432"]).allows("evil.example\0.corp:5432"));
        assert!(Allow::All.allows("x\0"));
    }

    #[test]
    fn channels_and_requests() {
        let policy = ProxyPolicy::deny_all()
            .with_sessions(true)
            .with_exec(Allow::only(["whoami", "ls *"]))
            .with_subsystems(Allow::only(["sftp"]))
            .with_local_forwarding(Allow::only(["db.corp:5432"]));
        assert!(policy.allows_channel_open(&ChannelType::Session));
        let exec = |command: &str| ChannelRequestKind::Exec {
            command: command.to_owned(),
        };
        assert!(policy.allows_channel_request(&exec("whoami")));
        assert!(policy.allows_channel_request(&exec("ls /tmp")));
        assert!(!policy.allows_channel_request(&exec("whoami\nrm -rf /")));
        assert!(!policy.allows_channel_request(&exec("rm x")));
        // Round 13 bug: a command of several lines was refused even where every command may run.
        assert!(ProxyPolicy::allow_all().allows_channel_request(&exec("cd /tmp\nls")));
        assert!(!ProxyPolicy::deny_all().allows_channel_request(&exec("cd /tmp\nls")));
        assert!(!policy.allows_channel_request(&ChannelRequestKind::Shell));
        assert!(policy.allows_channel_request(&ChannelRequestKind::Subsystem {
            name: "sftp".to_owned()
        }));
        assert!(policy.allows_channel_request(&ChannelRequestKind::Signal {
            signal_name: "INT".to_owned()
        }));
        let direct = |host: &str, port| ChannelType::DirectTcpip {
            host_to_connect: host.to_owned(),
            port_to_connect: port,
            originator_address: "127.0.0.1".to_owned(),
            originator_port: 1,
        };
        assert!(policy.allows_channel_open(&direct("db.corp", 5432)));
        assert!(!policy.allows_channel_open(&direct("db.corp", 22)));
        let forward = GlobalRequestKind::TcpipForward {
            address_to_bind: "localhost".to_owned(),
            port_to_bind: 0,
        };
        assert!(!policy.allows_global_request(&forward));
        let keepalive = GlobalRequestKind::Other {
            name: "keepalive@openssh.com".to_owned(),
            data: Vec::new(),
        };
        assert!(policy.allows_global_request(&keepalive));
        let agent = ChannelRequestKind::Other {
            name: super::super::AGENT_REQUEST.to_owned(),
            data: Vec::new(),
        };
        assert!(!policy.allows_channel_request(&agent));
        assert!(ProxyPolicy::allow_all().allows_channel_request(&agent));

        let docker = ProxyPolicy::deny_all().with_streamlocal_forwarding(Allow::only(["/var/run/docker.sock"]));
        let socket = |path: &str| ChannelType::DirectStreamlocal {
            socket_path: path.to_owned(),
        };
        assert!(docker.allows_channel_open(&socket("/var/run/docker.sock")));
        assert!(!docker.allows_channel_open(&socket("/run/other.sock")));
        assert!(!policy.allows_channel_open(&socket("/var/run/docker.sock")));
        let bind = |path: &str| GlobalRequestKind::StreamlocalForward {
            socket_path: path.to_owned(),
        };
        assert!(docker.allows_global_request(&bind("/var/run/docker.sock")));
        assert!(!docker.allows_global_request(&bind("/tmp/x")));
    }
}
