//! An LDAP proxy: the Tokio driver of the connector's [`Relay`].
//!
//! [`relay`] serves one client connection: it opens a connection to the server ([`ProxyConfig::upstream`]) and
//! moves the messages between the two through a [`MessageFilter`], which sees each one and may forward, rewrite,
//! deny or drop it. Forwarded messages go out as the bytes that came in.
//!
//! TLS is terminated at the proxy: clients reach it over LDAPS ([`relay_ldaps`]) or StartTLS with the proxy's
//! certificate ([`ProxyConfig::tls`]), and the proxy reaches the server over its own TLS (`upstream.tls`), so the
//! filter sees every message. A SASL security layer, on the other hand, runs end to end between the client and
//! the server (signing or sealing with keys the proxy does not have): after such a bind the filter sees nothing
//! more, and the relay passes the traffic through or, without [`ProxyConfig::allow_sasl_layer`], closes it.
//! Clients that bind with `GSS-SPNEGO` or `GSSAPI` on TLS, or with a simple bind, stay visible.

use std::sync::Arc;

use ironldap_connector::{MessageFilter, Output, Relay, RelayOptions, StartTlsMode};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::config::{ClientConfig, TlsMode};
use crate::connection::{MAX_MESSAGE_LEN, Setup};
use crate::{Error, Result, tls};

/// Settings of the proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The server: host, port, TLS mode and TLS settings (`auth` is not used: the client binds through the
    /// proxy).
    pub upstream: ClientConfig,
    /// The proxy's own TLS, for clients that use LDAPS or StartTLS; without it, StartTLS is answered
    /// `unavailable`. See [`server_tls_config`](crate::server_tls_config).
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Pass through the traffic a SASL security layer hides from the filter; when `false`, the proxy closes the
    /// connection instead.
    pub allow_sasl_layer: bool,
    /// The largest message accepted from either side.
    pub max_message_len: usize,
}

impl ProxyConfig {
    pub fn new(upstream: ClientConfig) -> Self {
        Self {
            upstream,
            tls: None,
            allow_sasl_layer: true,
            max_message_len: MAX_MESSAGE_LEN,
        }
    }

    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Boxed = Box<dyn Stream>;

/// Serves one client connection (plain LDAP, where the client may run StartTLS) until either side closes it.
pub async fn relay<S, F>(client: S, config: &ProxyConfig, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: MessageFilter,
{
    run(Box::new(client), config, filter).await
}

/// Serves one LDAPS client connection: the TLS handshake with the proxy's certificate, then as [`relay`].
pub async fn relay_ldaps<S, F>(client: S, config: &ProxyConfig, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: MessageFilter,
{
    let Some(tls) = &config.tls else {
        return Err(Error::Config(String::from("LDAPS needs ProxyConfig::tls")));
    };
    let client = tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?;
    run(Box::new(client), config, filter).await
}

/// Opens the connection to the server, with TLS as configured.
async fn connect_upstream(upstream: &ClientConfig) -> Result<Boxed> {
    let connect = async {
        let tcp = TcpStream::connect((upstream.host.as_str(), upstream.port())).await?;
        tcp.set_nodelay(true)?;
        Ok::<Boxed, Error>(match upstream.tls {
            TlsMode::None => Box::new(tcp),
            TlsMode::Ldaps => Box::new(tls::connect(tcp, &upstream.host, &upstream.tls_options).await?),
            TlsMode::StartTls => {
                let mut setup = Setup::new(tcp);
                setup.start_tls().await?;
                Box::new(tls::connect(setup.stream, &upstream.host, &upstream.tls_options).await?)
            }
        })
    };
    tokio::time::timeout(upstream.connect_timeout, connect)
        .await
        .map_err(|_| Error::Timeout)?
}

async fn run<F: MessageFilter>(mut client: Boxed, config: &ProxyConfig, filter: F) -> Result<()> {
    let mut server = connect_upstream(&config.upstream).await?;
    let start_tls = match (&config.tls, config.upstream.tls) {
        (None, _) => StartTlsMode::Deny,
        (Some(_), TlsMode::None) => StartTlsMode::Forward,
        (Some(_), TlsMode::Ldaps | TlsMode::StartTls) => StartTlsMode::Local,
    };
    let mut relay = Relay::new(
        filter,
        RelayOptions {
            start_tls,
            allow_sasl_layer: config.allow_sasl_layer,
            max_message_len: config.max_message_len,
        },
    );
    let mut from_client = vec![0u8; 16 * 1024];
    let mut from_server = vec![0u8; 16 * 1024];
    loop {
        let outputs = tokio::select! {
            read = client.read(&mut from_client) => {
                let n = read?;
                if n == 0 {
                    let _ = server.shutdown().await;
                    return Ok(());
                }
                relay.from_client(&from_client[..n])?
            }
            read = server.read(&mut from_server) => {
                let n = read?;
                if n == 0 {
                    let _ = client.shutdown().await;
                    return Ok(());
                }
                relay.from_server(&from_server[..n])?
            }
        };
        for output in outputs {
            match output {
                Output::ToServer(bytes) => server.write_all(&bytes).await?,
                Output::ToClient(bytes) => client.write_all(&bytes).await?,
                Output::SaslLayer => tracing::debug!("a SASL security layer hides the messages from here on"),
                Output::Close => {
                    let _ = client.shutdown().await;
                    let _ = server.shutdown().await;
                    return Ok(());
                }
                Output::StartTls { upstream } => {
                    client.flush().await?;
                    if upstream {
                        server.flush().await?;
                        let host = config.upstream.host.as_str();
                        server = Box::new(tls::connect(server, host, &config.upstream.tls_options).await?);
                    }
                    let Some(tls) = &config.tls else {
                        return Err(Error::Config(String::from("StartTLS needs ProxyConfig::tls")));
                    };
                    client = Box::new(tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?);
                    relay.tls_started()?;
                }
            }
        }
        client.flush().await?;
        server.flush().await?;
    }
}
