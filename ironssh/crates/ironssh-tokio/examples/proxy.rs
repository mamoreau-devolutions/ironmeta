//! A logging, recording SSH proxy built on `ironssh_tokio::proxy`.
//!
//! ```sh
//! IRONSSH_SERVER=host:22 IRONSSH_USER=user IRONSSH_PASSWORD=... IRONSSH_PROXY_PASSWORD=... \
//!     cargo run -p ironssh-tokio --example proxy
//! ssh -p 2222 anyone@127.0.0.1
//! ```
//!
//! It listens on `IRONSSH_PROXY_LISTEN` (default `127.0.0.1:2222`). A client logs in with any user name
//! and the password `IRONSSH_PROXY_PASSWORD`; the proxy then logs in to `IRONSSH_SERVER` as `IRONSSH_USER`
//! with `IRONSSH_PASSWORD` (credential injection: the client never learns them). Every channel and request
//! is logged to standard error (never passwords), `exec` commands containing `IRONSSH_PROXY_DENY` are
//! refused, and with `IRONSSH_PROXY_RECORDINGS` naming a directory each session channel is recorded there
//! as an asciicast v2 file. The proxy's host key is new on every run and the server's is not checked:
//! this is an example.
//!
//! Options choose a Kerberos login to the server (`gssapi-with-mic`): `--kerberos` with the user
//! (`user@REALM`) and password, or `--current-user` as the current user of Windows, with `--kdc URL`,
//! `--delegate`, and `--sspi auto|sspi-rs|system` for the security library. The host of `IRONSSH_SERVER` must
//! then be its full name.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironssh_pdu::{ChannelRequestKind, ChannelType};
use ironssh_tokio::proxy::{
    AsciicastRecorder, AuthAttempt, ChannelExit, DataStream, Direction, LoginSlots, ProxyFilter, ServerConfig,
    Upstream, relay,
};
use ironssh_tokio::{ChannelId, Config, Credentials, HostKeyPolicy, UserKey};

#[path = "../src/accept.rs"]
mod accept;
#[path = "common/login.rs"]
mod login;
#[path = "common/text.rs"]
mod text;

/// What every connection shares.
struct Settings {
    proxy_password: String,
    server: String,
    /// The login to the server, the same for every connection.
    upstream: Config,
    deny: Option<String>,
    recordings: Option<PathBuf>,
    /// Numbers recordings.
    recordings_made: AtomicUsize,
}

/// One proxied connection's policy and observer.
struct Filter {
    settings: Arc<Settings>,
    connection: usize,
    recorders: HashMap<ChannelId, (usize, AsciicastRecorder<Vec<u8>>)>,
}

/// Everything goes through here: the peers choose parts of most messages.
fn log(connection: usize, message: std::fmt::Arguments<'_>) {
    text::report(&format!("[{connection}] {message}"));
}

impl ProxyFilter for Filter {
    async fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> Option<Upstream> {
        let accepted = matches!(attempt, AuthAttempt::Password(password) if **password == self.settings.proxy_password);
        log(
            self.connection,
            format_args!(
                "login as {user} with {}: {}",
                attempt.method(),
                if accepted { "accepted" } else { "refused" }
            ),
        );
        if !accepted {
            return None;
        }
        let stream = match tokio::net::TcpStream::connect(&self.settings.server).await {
            Ok(stream) => stream,
            Err(e) => {
                log(self.connection, format_args!("cannot reach the server: {e}"));
                return None;
            }
        };
        Some(Upstream::new(Box::new(stream), self.settings.upstream.clone()))
    }

    fn upstream_login_failed(&mut self, reason: &str) {
        log(self.connection, format_args!("upstream login failed: {reason}"));
    }

    fn upstream_logged_in(&mut self, is_delegated: bool) {
        if let Some(message) = login::missing_delegation(&self.settings.upstream, is_delegated) {
            log(self.connection, format_args!("{message}"));
        }
    }

    fn channel_opened(&mut self, channel: ChannelId, channel_type: &ChannelType) {
        log(
            self.connection,
            format_args!("channel {} opened: {channel_type:?}", channel.0),
        );
        if *channel_type == ChannelType::Session && self.settings.recordings.is_some() {
            let number = self.settings.recordings_made.fetch_add(1, Ordering::Relaxed);
            self.recorders
                .insert(channel, (number, AsciicastRecorder::new(Vec::new())));
        }
    }

    fn channel_request(&mut self, channel: ChannelId, request: &ChannelRequestKind) -> bool {
        let allowed = match (request, &self.settings.deny) {
            (ChannelRequestKind::Exec { command }, Some(deny)) => !command.contains(deny.as_str()),
            _ => true,
        };
        let verdict = if allowed { "" } else { " (refused)" };
        log(
            self.connection,
            format_args!("channel {}: {request:?}{verdict}", channel.0),
        );
        if allowed && let Some((_, recorder)) = self.recorders.get_mut(&channel) {
            let _ = recorder.request(request);
        }
        allowed
    }

    fn data(&mut self, channel: ChannelId, direction: Direction, stream: DataStream, data: &[u8]) {
        if let Some((_, recorder)) = self.recorders.get_mut(&channel) {
            let _ = recorder.data(direction, stream, data);
        }
    }

    fn channel_exit(&mut self, channel: ChannelId, exit: &ChannelExit) {
        log(self.connection, format_args!("channel {}: {exit:?}", channel.0));
    }

    fn channel_closed(&mut self, channel: ChannelId) {
        log(self.connection, format_args!("channel {} closed", channel.0));
        let Some((number, recorder)) = self.recorders.remove(&channel) else {
            return;
        };
        let Some(directory) = &self.settings.recordings else {
            return;
        };
        let path = directory.join(format!("session-{number}.cast"));
        match recorder.finish().and_then(|recording| std::fs::write(&path, recording)) {
            Ok(()) => log(self.connection, format_args!("recorded {}", path.display())),
            Err(e) => log(self.connection, format_args!("cannot write {}: {e}", path.display())),
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            text::report(&format!("error: {message}"));
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let required = |name: &str| var(name).ok_or_else(|| format!("{name} is not set"));
    let (login, rest) = login::LoginOptions::parse(std::env::args().skip(1))?;
    if !rest.is_empty() {
        // It may be a part of a password.
        return Err("it takes no arguments besides the options".to_owned());
    }
    let server = required("IRONSSH_SERVER")?;
    let credentials = Credentials {
        username: required("IRONSSH_USER")?,
        password: var("IRONSSH_PASSWORD").map(Into::into),
        private_keys: Vec::new(),
        external_keys: Vec::new(),
    };
    let mut upstream = Config::new(credentials, HostKeyPolicy::AcceptAny);
    login.apply(&mut upstream, &server)?;
    if upstream.kerberos.is_none() {
        required("IRONSSH_PASSWORD")?;
    }
    let settings = Arc::new(Settings {
        proxy_password: required("IRONSSH_PROXY_PASSWORD")?,
        server,
        upstream,
        deny: var("IRONSSH_PROXY_DENY"),
        recordings: var("IRONSSH_PROXY_RECORDINGS").map(PathBuf::from),
        recordings_made: AtomicUsize::new(0),
    });
    let listen = var("IRONSSH_PROXY_LISTEN").unwrap_or_else(|| "127.0.0.1:2222".to_owned());
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("{listen}: {e}"))?;
    let host_key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).map_err(|e| e.to_string())?;
    let host_key = UserKey::from_picky(host_key).map_err(|e| e.to_string())?;
    text::report(&format!("listening on {listen}"));
    let login_slots = LoginSlots::default();
    for connection in 0.. {
        let (socket, peer) = accept::next(|| listener.accept()).await.map_err(|e| e.to_string())?;
        log(connection, format_args!("connection from {peer}"));
        let filter = Filter {
            settings: Arc::clone(&settings),
            connection,
            recorders: HashMap::new(),
        };
        let mut config = ServerConfig::new(host_key.clone());
        config.auth_methods = vec!["password".to_owned()];
        config.login_slots = login_slots.clone();
        tokio::spawn(async move {
            let result = relay(socket, config, filter).await;
            log(
                connection,
                format_args!(
                    "ended: {}",
                    result.err().map_or_else(|| "normally".to_owned(), |e| e.to_string())
                ),
            );
        });
    }
    Ok(())
}
