#![doc = include_str!("../README.md")]

mod auth;
mod base64;
mod http;
pub mod repository;
pub mod responder;
mod wql;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub use repository::{MethodHandler, Repository};
pub use responder::Responder;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// An account the server accepts (NTLM).
#[derive(Debug, Clone)]
pub struct User {
    pub username: String,
    pub password: String,
}

/// The identity and the accounts of the server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The NetBIOS name the NTLM challenge carries.
    pub computer_name: String,
    /// The domain users may give (they may also give none).
    pub domain: String,
    pub users: Vec<User>,
}

impl ServerConfig {
    /// A server named `TESTSERVER` in domain `TEST` with one account.
    pub fn with_user(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            computer_name: "TESTSERVER".to_owned(),
            domain: "TEST".to_owned(),
            users: vec![User {
                username: username.into(),
                password: password.into(),
            }],
        }
    }
}

/// A WinRM server on a local port, serving a [`Repository`] over HTTP (NTLM with message encryption).
/// Stops when dropped.
#[derive(Debug)]
pub struct WinRmServer {
    address: SocketAddr,
    repository: Arc<Mutex<Repository>>,
    task: JoinHandle<()>,
}

impl WinRmServer {
    /// Listens on `127.0.0.1` on a free port.
    pub async fn start(config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        Self::bind(
            "127.0.0.1:0".parse().map_err(std::io::Error::other)?,
            config,
            repository,
        )
        .await
    }

    /// Listens on `address`.
    pub async fn bind(address: SocketAddr, config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let repository = Arc::new(Mutex::new(repository));
        let config = Arc::new(config);
        let shared = Arc::clone(&repository);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(http::serve(stream, Arc::clone(&config), Arc::clone(&shared)));
            }
        });
        Ok(Self {
            address,
            repository,
            task,
        })
    }

    /// The listening address, such as `127.0.0.1:49152`.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The repository, to change while clients are connected (add instances, raise events).
    pub fn repository(&self) -> Arc<Mutex<Repository>> {
        Arc::clone(&self.repository)
    }
}

impl Drop for WinRmServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
