//! Connections to WinRM through an HTTP proxy, with `CONNECT` (RFC 9110 9.3.6).

use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironwmi_winrm::digest::DigestClient;
use ironwmi_winrm::http::{Reply, ReplyReader, base64_encode};
use ironwmi_winrm::{HttpError, HttpSecurity, split_host};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::KdcProxyConfig;
use crate::error::{Error, Result};
use crate::winrm::{blocking, http_error, login_step, tcp_connect};

/// The port of a proxy that names none.
const DEFAULT_PORT: u16 = 80;

/// `HTTP_E_STATUS_PROXY_AUTH_REQ`.
const PROXY_AUTHENTICATION_REQUIRED: u32 = 0x8019_0197;

/// An HTTP proxy between a [`WinRmClient`](crate::WinRmClient) and its server: see
/// [`WinRmConnector::with_http_proxy`](crate::WinRmConnector::with_http_proxy). It must allow `CONNECT` to the port of WinRM.
///
/// ```no_run
/// # async fn f(server: ironwmi_tokio::Credentials, password: String) -> ironwmi_tokio::Result<()> {
/// use ironwmi_tokio::{Credentials, HttpProxy, WinRmConnector};
///
/// let proxy = HttpProxy::new("proxy.example.com:8080").with_credentials(Credentials::new(r"EXAMPLE\proxyuser", password));
/// let client = WinRmConnector::http("server.example.com", server)
///     .with_http_proxy(proxy)
///     .connect("root\\cimv2")
///     .await?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct HttpProxy {
    host: String,
    port: u16,
    login: Login,
    kdc_proxy: KdcProxyConfig,
}

#[derive(Clone)]
enum Login {
    None,
    Basic(Credentials),
    Digest(Credentials),
    Package(Box<Credentials>),
}

impl core::fmt::Debug for HttpProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl HttpProxy {
    /// The proxy at `host` (`proxy` or `proxy:port`, port 80 by default), which asks for no password.
    pub fn new(host: &str) -> Self {
        let (host, port) = split_host(host, DEFAULT_PORT);
        Self {
            host: host.to_owned(),
            port,
            login: Login::None,
            kdc_proxy: KdcProxyConfig::default(),
        }
    }

    /// Authenticates to the proxy with the package of `credentials`: NTLM, Kerberos (SPN `HTTP/proxy`) or Negotiate.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.login = Login::Package(Box::new(credentials.with_current_logon()));
        self
    }

    /// Authenticates to the proxy with HTTP Basic: the password goes to it in clear. Not for the current user.
    #[must_use]
    pub fn with_basic(mut self, credentials: Credentials) -> Self {
        self.login = Login::Basic(credentials);
        self
    }

    /// Authenticates to the proxy with HTTP Digest. Not for the current user.
    #[must_use]
    pub fn with_digest(mut self, credentials: Credentials) -> Self {
        self.login = Login::Digest(credentials);
        self
    }

    /// How a KDC proxy is reached when the KDC URL of the credentials for the proxy is `https://server/KdcProxy`.
    #[must_use]
    pub fn with_kdc_proxy(mut self, config: KdcProxyConfig) -> Self {
        self.kdc_proxy = config;
        self
    }

    /// Opens a connection to `server:port` through the proxy.
    pub(crate) async fn connect(&self, server: &str, port: u16) -> Result<TcpStream> {
        if server.is_empty() || server.contains(|c: char| c <= ' ' || c == '\u{7F}') {
            return Err(http_error("invalid server name"));
        }
        let target = if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
        if let Login::Basic(account) | Login::Digest(account) = &self.login
            && account.username.is_empty()
        {
            return Err(crate::winrm::refused(
                "Basic and Digest need an account and its password for the HTTP proxy",
            ));
        }
        let mut stream = tcp_connect(&self.host, self.port).await?;
        match &self.login {
            Login::None => {
                let reply = request(&mut stream, &target, None).await?;
                opened(&reply)?;
            }
            Login::Basic(credentials) => {
                let user = user_name(credentials);
                if user.contains(':') {
                    return Err(http_error("Basic authentication cannot carry a user name with a colon"));
                }
                let account = base64_encode(format!("{user}:{}", credentials.password).as_bytes());
                let reply = request(&mut stream, &target, Some(&format!("Basic {account}"))).await?;
                opened(&reply)?;
            }
            Login::Digest(credentials) => return self.connect_digest(stream, &target, credentials).await,
            Login::Package(credentials) => self.connect_package(&mut stream, &target, credentials).await?,
        }
        Ok(stream)
    }

    async fn connect_digest(
        &self,
        mut stream: TcpStream,
        target: &str,
        credentials: &Credentials,
    ) -> Result<TcpStream> {
        let mut digest = DigestClient::new(user_name(credentials), credentials.password.clone());
        for _ in 0..4 {
            let authorization = digest.authorization("CONNECT", target);
            let reply = request(&mut stream, target, authorization.as_deref()).await?;
            if reply.status != 407 {
                opened(&reply)?;
                return Ok(stream);
            }
            let fields = reply.headers.iter();
            let fields = fields.filter(|(name, _)| name.eq_ignore_ascii_case(CHALLENGE));
            if !digest.challenged(fields.map(|(_, value)| value.as_str()), authorization.is_some()) {
                return Err(refused());
            }
            if closes(&reply) {
                stream = tcp_connect(&self.host, self.port).await?;
            }
        }
        Err(refused())
    }

    async fn connect_package(&self, stream: &mut TcpStream, target: &str, credentials: &Credentials) -> Result<()> {
        // `Kerberos` is a scheme of WinRM only.
        let scheme = match credentials.package {
            AuthPackage::Ntlm => "NTLM",
            _ => "Negotiate",
        };
        let network = self.kdc_proxy.network_client();
        let (account, spn) = (credentials.clone(), format!("HTTP/{}", self.host));
        let mut security = blocking(move || Ok(HttpSecurity::new(&account, spn)?)).await?;
        let mut proxy_token = None;
        for _ in 0..8 {
            let token;
            (security, token) = login_step(security, proxy_token, std::sync::Arc::clone(&network)).await?;
            let authorization = format!("{scheme} {}", base64_encode(&token));
            let reply = request(stream, target, Some(&authorization)).await?;
            if reply.status != 407 {
                return opened(&reply);
            }
            proxy_token = reply.token(scheme);
            if proxy_token.is_none() || security.is_complete() || closes(&reply) {
                return Err(refused());
            }
        }
        Err(refused())
    }
}

/// The name of the field with the challenges, once [`request`] renamed it.
const CHALLENGE: &str = "www-authenticate";

/// Asks for the tunnel. The challenges of the proxy are in the fields where a server has its own.
async fn request(stream: &mut TcpStream, target: &str, authorization: Option<&str>) -> Result<Reply> {
    let authorization = authorization.map_or_else(String::new, |a| format!("Proxy-Authorization: {a}\r\n"));
    let head = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: ironwmi\r\nProxy-Connection: Keep-Alive\r\n{authorization}\r\n"
    );
    stream.write_all(head.as_bytes()).await.map_err(Error::Io)?;
    let mut reader = ReplyReader::for_connect();
    let mut chunk = [0; 2048];
    let mut reply = loop {
        let count = stream.read(&mut chunk).await.map_err(Error::Io)?;
        if count == 0 {
            break reader.end()?;
        }
        if let Some(reply) = reader.push(chunk.get(..count).unwrap_or_default())? {
            break reply;
        }
    };
    reply.headers.retain(|(name, _)| !name.eq_ignore_ascii_case(CHALLENGE));
    for (name, _) in &mut reply.headers {
        if name.eq_ignore_ascii_case("proxy-authenticate") {
            CHALLENGE.clone_into(name);
        }
    }
    Ok(reply)
}

/// Whether the proxy ends the connection after its answer.
fn closes(reply: &Reply) -> bool {
    reply.closes()
        || reply
            .header("proxy-connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
}

/// Checks that the proxy opened the tunnel.
fn opened(reply: &Reply) -> Result<()> {
    match reply.status {
        200..300 if reply.closes() => Err(http_error("the HTTP proxy sent something before the server was asked")),
        200..300 => Ok(()),
        407 => Err(refused()),
        status => Err(Error::Http(HttpError::with_hresult(
            format!("the HTTP proxy does not connect to the server ({status})"),
            0x8019_0000 | u32::from(status),
        ))),
    }
}

fn refused() -> Error {
    Error::Http(HttpError::with_hresult(
        "the HTTP proxy refused the credentials, or asks for others (407)",
        PROXY_AUTHENTICATION_REQUIRED,
    ))
}

fn user_name(credentials: &Credentials) -> String {
    match &credentials.domain {
        Some(domain) if !domain.is_empty() => format!("{domain}\\{}", credentials.username),
        _ => credentials.username.clone(),
    }
}
