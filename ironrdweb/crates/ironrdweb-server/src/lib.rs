#![doc = include_str!("../README.md")]

mod http;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ironrdweb_core::{FEED_PATH, Feed, RdpFile, Response, Url};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Where the login is.
pub const LOGIN_PATH: &str = "/RDWeb/FeedLogin/WebFeedLogin.aspx";

/// An account.
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub domain: String,
    pub password: String,
    /// The [`Resource::id`](ironrdweb_core::Resource::id)s that are not in this user's feed.
    pub hidden: Vec<String>,
}

impl User {
    pub fn new(name: &str, domain: &str, password: &str) -> Self {
        Self {
            name: name.to_owned(),
            domain: domain.to_owned(),
            password: password.to_owned(),
            hidden: Vec::new(),
        }
    }
}

/// How clients log in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Login {
    /// The feed redirects to a page with Windows authentication, which gives a cookie: as RD Web Access.
    #[default]
    Cookie,
    /// Windows authentication at every address.
    Windows,
    None,
}

#[derive(Clone)]
pub struct ServerConfig {
    pub users: Vec<User>,
    pub login: Login,
    /// The schemes in `WWW-Authenticate`.
    pub schemes: Vec<&'static str>,
    /// Refuses clients whose login is not bound to the TLS connection.
    pub require_channel_binding: bool,
    /// In the highest version that the server has. A client that asks for no version gets 1.1.
    pub feed: Feed,
    /// `.rdp` files and icons, by their paths.
    pub files: HashMap<String, Vec<u8>>,
    /// Answers that come instead, by their paths, without a login.
    pub pages: HashMap<String, Response>,
    /// Closes the connection after each answer.
    pub close: bool,
}

impl ServerConfig {
    pub fn new(feed: Feed, users: Vec<User>) -> Self {
        Self {
            users,
            login: Login::default(),
            schemes: vec!["Negotiate", "NTLM"],
            require_channel_binding: false,
            feed,
            files: HashMap::new(),
            pages: HashMap::new(),
            close: false,
        }
    }

    #[must_use]
    pub fn with_rdp_file(mut self, path: &str, file: &RdpFile) -> Self {
        self.files.insert(path.to_owned(), file.to_bytes());
        self
    }
}

/// What a client asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// Which connection, from 0.
    pub connection: usize,
    /// The path and the query.
    pub target: String,
    pub headers: Vec<(String, String)>,
    /// The status of the answer.
    pub status: u16,
}

impl Asked {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub(crate) struct Shared {
    pub(crate) config: Mutex<ServerConfig>,
    pub(crate) asked: Mutex<Vec<Asked>>,
    /// The users of the cookies.
    pub(crate) cookies: Mutex<HashMap<String, String>>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A server on a port of 127.0.0.1, until it is dropped.
pub struct TestServer {
    address: SocketAddr,
    is_tls: bool,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestServer {
    pub async fn http(config: ServerConfig) -> io::Result<Self> {
        Self::start(config, None).await
    }

    /// `certificate` is that of the server in DER, which clients bind their login to.
    pub async fn https(config: ServerConfig, tls: Arc<rustls::ServerConfig>, certificate: Vec<u8>) -> io::Result<Self> {
        Self::start(config, Some((TlsAcceptor::from(tls), certificate))).await
    }

    async fn start(config: ServerConfig, tls: Option<(TlsAcceptor, Vec<u8>)>) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            config: Mutex::new(config),
            asked: Mutex::default(),
            cookies: Mutex::default(),
        });
        let is_tls = tls.is_some();
        let state = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut index = 0;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let (state, tls) = (Arc::clone(&state), tls.clone());
                tokio::spawn(async move {
                    // A client that goes away is no error of the server.
                    let _ = match tls {
                        Some((acceptor, certificate)) => match acceptor.accept(stream).await {
                            Ok(stream) => http::serve(stream, &state, index, Some(&certificate)).await,
                            Err(error) => Err(error),
                        },
                        None => http::serve(stream, &state, index, None).await,
                    };
                });
                index += 1;
            }
        });
        Ok(Self {
            address,
            is_tls,
            shared,
            task,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The URL of `path`, on `localhost` over TLS: certificates have names.
    pub fn url(&self, path: &str) -> Url {
        let port = self.address.port();
        let base = match self.is_tls {
            true => format!("https://localhost:{port}"),
            false => format!("http://127.0.0.1:{port}"),
        };
        Url::parse(&format!("{base}{path}")).unwrap_or_else(|_| unreachable!("a path of a test"))
    }

    pub fn feed_url(&self) -> Url {
        self.url(FEED_PATH)
    }

    /// Changes what the server has while it runs.
    pub fn change(&self, change: impl FnOnce(&mut ServerConfig)) {
        change(&mut lock(&self.shared.config));
    }

    /// The cookies are too old from now on.
    pub fn forget_cookies(&self) {
        lock(&self.shared.cookies).clear();
    }

    /// What clients asked for since the last call.
    pub fn asked(&self) -> Vec<Asked> {
        core::mem::take(&mut lock(&self.shared.asked))
    }
}
