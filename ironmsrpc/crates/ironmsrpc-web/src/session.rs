//! The JavaScript-facing API.

use std::sync::Arc;

use gloo_net::websocket::futures::WebSocket;
use ironmsrpc_async::http::{HttpStream, ProxyAuth, ProxyOptions};
use ironmsrpc_async::{AsyncRpcClient, epm, jmux, np};
use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, ConnectorError, Credentials, SspiProvider, url_host};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use wasm_bindgen::prelude::*;

use crate::network::{FetchNetworkClient, NoBlockingNetwork};
use crate::smb::SmbConnection;

pub(crate) fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// What the browser says about `url`, which it may repeat, with only the host of it: the rest has a token.
pub(crate) fn without_token(message: &impl core::fmt::Display, url: &str) -> String {
    let host = url_host(url);
    let mut message = message.to_string().replace(url, host);
    // The browser may write the scheme and the host in another way.
    if let Some((_, target)) = url.split_once(host).filter(|(_, target)| target.len() > 1) {
        message = message.replace(target, "/...");
    }
    message
}

pub(crate) fn open_socket(url: &str) -> Result<WebSocket, JsValue> {
    WebSocket::open(url).map_err(|error| js_error(without_token(&error, url)))
}

/// An interface as `"uuid"` (version 1.0) or `"uuid:major.minor"`.
pub(crate) fn parse_interface(text: &str) -> Result<SyntaxId, JsValue> {
    let (uuid, version) = text.split_once(':').unwrap_or((text, "1.0"));
    let uuid: Uuid = uuid
        .trim()
        .parse()
        .map_err(|_| js_error(format!("bad interface UUID {uuid:?}")))?;
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    let major = major
        .trim()
        .parse()
        .map_err(|_| js_error(format!("bad interface version {version:?}")))?;
    let minor = minor
        .trim()
        .parse()
        .map_err(|_| js_error(format!("bad interface version {version:?}")))?;
    Ok(SyntaxId::new(uuid, major, minor))
}

/// How to bind: the interfaces, and the credentials if the association is authenticated.
#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct ConnectOptions {
    interfaces: Vec<String>,
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    package: Option<String>,
    kdc_proxy_url: Option<String>,
    spn: Option<String>,
    auth_level: Option<u8>,
    ndr64: bool,
    /// `None`: offer header signing (the default).
    header_signing: Option<bool>,
}

/// Without the password, and with only the host of the KDC proxy: its path has a token.
impl core::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("interfaces", &self.interfaces)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("domain", &self.domain)
            .field("package", &self.package)
            .field("kdc_proxy_url", &self.kdc_proxy_url.as_deref().map(url_host))
            .field("spn", &self.spn)
            .field("auth_level", &self.auth_level)
            .field("ndr64", &self.ndr64)
            .field("header_signing", &self.header_signing)
            .finish()
    }
}

#[wasm_bindgen]
impl ConnectOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an interface to bind, `"uuid"` or `"uuid:major.minor"`.
    #[wasm_bindgen(js_name = addInterface)]
    pub fn add_interface(mut self, interface: String) -> Self {
        self.interfaces.push(interface);
        self
    }

    /// Authenticates as `username` (`DOMAIN\user`, `user@REALM` or `user` with a domain).
    pub fn credentials(mut self, username: String, password: String) -> Self {
        self.username = Some(username);
        self.password = Some(password);
        self
    }

    pub fn domain(mut self, domain: String) -> Self {
        self.domain = Some(domain);
        self
    }

    /// `"negotiate"` (default), `"kerberos"` or `"ntlm"`.
    pub fn package(mut self, package: String) -> Self {
        self.package = Some(package);
        self
    }

    /// The KDC proxy for Kerberos: `https://gateway/jet/KdcProxy/{token}`.
    #[wasm_bindgen(js_name = kdcProxyUrl)]
    pub fn kdc_proxy_url(mut self, url: String) -> Self {
        self.kdc_proxy_url = Some(url);
        self
    }

    /// The server's SPN, `host/server.example.com`.
    pub fn spn(mut self, spn: String) -> Self {
        self.spn = Some(spn);
        self
    }

    /// The authentication level, 2 (connect) to 6 (packet privacy, the default).
    #[wasm_bindgen(js_name = authLevel)]
    pub fn auth_level(mut self, level: u8) -> Self {
        self.auth_level = Some(level);
        self
    }

    /// Offers NDR64 besides NDR20.
    pub fn ndr64(mut self, ndr64: bool) -> Self {
        self.ndr64 = ndr64;
        self
    }

    /// Whether to offer header signing (`PFC_SUPPORT_HEADER_SIGN`, by default yes): the PDU header and
    /// `sec_trailer` are then in each packet's signature.
    #[wasm_bindgen(js_name = headerSigning)]
    pub fn header_signing(mut self, header_signing: bool) -> Self {
        self.header_signing = Some(header_signing);
        self
    }
}

impl ConnectOptions {
    fn binder(&self) -> Result<Binder, JsValue> {
        let interfaces = self
            .interfaces
            .iter()
            .map(|i| parse_interface(i))
            .collect::<Result<Vec<_>, _>>()?;
        self.binder_for(interfaces, self.ndr64).map_err(js_error)
    }

    /// The binder of an association for `interfaces`, with these credentials.
    pub(crate) fn binder_for(&self, interfaces: Vec<SyntaxId>, ndr64: bool) -> Result<Binder, ConnectorError> {
        let mut config = BindConfig::new(interfaces).with_ndr64(ndr64);
        if let Some(header_signing) = self.header_signing {
            config.header_signing = header_signing;
        }
        // Level NONE: no RPC security, as over a named pipe whose SMB session authenticated the client.
        if self.auth_level == Some(AuthLevel::NONE.0) {
            return Binder::new(config);
        }
        let Some(credentials) = self.to_credentials()? else {
            return Binder::new(config);
        };
        config = config.with_auth_level(AuthLevel(self.auth_level.unwrap_or(AuthLevel::PKT_PRIVACY.0)));
        let spn = self.spn.clone().unwrap_or_default();
        let provider = SspiProvider::new(&credentials, spn, Arc::new(NoBlockingNetwork))?;
        Binder::with_security(config, Box::new(provider))
    }

    /// The credentials, if the options have a user.
    pub(crate) fn to_credentials(&self) -> Result<Option<Credentials>, ConnectorError> {
        let config_error = |reason: String| ConnectorError::Config(reason);
        let (Some(username), Some(password)) = (&self.username, &self.password) else {
            return Ok(None);
        };
        let mut credentials = Credentials::new(username.clone(), password.clone());
        credentials.domain.clone_from(&self.domain);
        credentials.kdc_url.clone_from(&self.kdc_proxy_url);
        credentials.package = match self.package.as_deref().unwrap_or("negotiate") {
            "negotiate" => AuthPackage::Negotiate,
            "kerberos" => AuthPackage::Kerberos,
            "ntlm" => AuthPackage::Ntlm,
            other => return Err(config_error(format!("unknown security package {other:?}"))),
        };
        if credentials.package == AuthPackage::Kerberos && credentials.kdc_url.is_none() {
            return Err(config_error(String::from(
                "Kerberos in a browser needs a KDC proxy URL",
            )));
        }
        Ok(Some(credentials))
    }
}

/// An RPC proxy (IIS's `/rpc/rpcproxy.dll`) between the gateway and the server, for
/// [`RpcSession::connect_http_proxy`].
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct RpcProxyOptions {
    options: ProxyOptions,
    /// Whether to authenticate to the proxy with the session's credentials (NTLM, or Negotiate: Kerberos through
    /// the KDC proxy, `HTTP/proxy` as the SPN).
    authenticate: bool,
    spn: Option<String>,
}

#[wasm_bindgen]
impl RpcProxyOptions {
    /// The proxy's name (`proxy_host`, its `Host` header) and the server and `ncacn_http` port it should reach
    /// (`server`, `593`).
    #[wasm_bindgen(constructor)]
    pub fn new(proxy_host: String, server: String, port: u16) -> Self {
        Self {
            options: ProxyOptions::new(proxy_host, server, port),
            authenticate: true,
            spn: None,
        }
    }

    /// The proxy's path, `/rpc/rpcproxy.dll` by default.
    pub fn path(mut self, path: String) -> Self {
        self.options.path = path;
        self
    }

    /// A `Basic ...` `Authorization` header instead of NTLM or Negotiate.
    pub fn basic(mut self, authorization: String) -> Self {
        self.options.authorization = Some(authorization);
        self.authenticate = false;
        self
    }

    /// No authentication to the proxy (a proxy that allows anonymous access).
    pub fn anonymous(mut self) -> Self {
        self.authenticate = false;
        self
    }

    /// The proxy's SPN, `HTTP/{proxy host}` by default.
    pub fn spn(mut self, spn: String) -> Self {
        self.spn = Some(spn);
        self
    }
}

/// A JMUX connection to Devolutions Gateway (`wss://gateway/jet/jmux?token=...`): many TCP channels over one
/// WebSocket, such as the endpoint mapper and then the port it names.
#[wasm_bindgen]
#[derive(Clone)]
pub struct JmuxConnection {
    pub(crate) mux: jmux::Jmux,
}

#[wasm_bindgen]
impl JmuxConnection {
    /// Opens the WebSocket at `url` and runs JMUX on it, in the background of the page.
    pub fn connect(url: String) -> Result<JmuxConnection, JsValue> {
        let socket = open_socket(&url)?;
        let (mux, driver) = jmux::connect(socket);
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "JMUX connection ended");
            }
        });
        Ok(Self { mux })
    }
}

/// The stream under a session: a WebSocket that carries one TCP connection, or a JMUX channel.
enum Stream {
    WebSocket(WebSocket),
    Jmux(jmux::JmuxChannel),
    Http(Box<HttpStream<jmux::JmuxChannel, jmux::JmuxChannel>>),
    Pipe(np::smb::Pipe),
}

impl futures_util::io::AsyncRead for Stream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::WebSocket(s) => core::pin::Pin::new(s).poll_read(cx, buf),
            Self::Jmux(s) => core::pin::Pin::new(s).poll_read(cx, buf),
            Self::Http(s) => core::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Pipe(s) => core::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl futures_util::io::AsyncWrite for Stream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::WebSocket(s) => core::pin::Pin::new(s).poll_write(cx, buf),
            Self::Jmux(s) => core::pin::Pin::new(s).poll_write(cx, buf),
            Self::Http(s) => core::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Pipe(s) => core::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(s) => core::pin::Pin::new(s).poll_flush(cx),
            Self::Jmux(s) => core::pin::Pin::new(s).poll_flush(cx),
            Self::Http(s) => core::pin::Pin::new(s.as_mut()).poll_flush(cx),
            Self::Pipe(s) => core::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_close(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(s) => core::pin::Pin::new(s).poll_close(cx),
            Self::Jmux(s) => core::pin::Pin::new(s).poll_close(cx),
            Self::Http(s) => core::pin::Pin::new(s.as_mut()).poll_close(cx),
            Self::Pipe(s) => core::pin::Pin::new(s).poll_close(cx),
        }
    }
}

/// An RPC association over a WebSocket to Devolutions Gateway (`wss://gateway/jet/fwd/tcp/{id}?token=...`), or
/// any WebSocket that carries the TCP byte stream.
#[wasm_bindgen]
pub struct RpcSession {
    client: Option<AsyncRpcClient<Stream>>,
}

#[wasm_bindgen]
impl RpcSession {
    /// Opens the WebSocket at `url` and binds.
    pub async fn connect(url: String, options: ConnectOptions) -> Result<RpcSession, JsValue> {
        let binder = options.binder()?;
        let socket = open_socket(&url)?;
        let client = AsyncRpcClient::bind(Stream::WebSocket(socket), binder, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    /// Opens a channel to `destination` (`tcp://host:port`) on a JMUX connection and binds.
    #[wasm_bindgen(js_name = connectChannel)]
    pub async fn connect_channel(
        jmux: &JmuxConnection,
        destination: String,
        options: ConnectOptions,
    ) -> Result<RpcSession, JsValue> {
        let binder = options.binder()?;
        let channel = jmux.mux.open(&destination).await.map_err(js_error)?;
        let client = AsyncRpcClient::bind(Stream::Jmux(channel), binder, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    /// Opens the named pipe `pipe` (such as `lsarpc`) on an SMB connection and binds over it. With
    /// `authLevel(1)` the association has no RPC security: the SMB session authenticated the client.
    #[wasm_bindgen(js_name = connectPipe)]
    pub async fn connect_pipe(
        smb: &SmbConnection,
        pipe: String,
        options: ConnectOptions,
    ) -> Result<RpcSession, JsValue> {
        let binder = options.binder()?;
        let pipe = smb.ipc.open_pipe(&pipe).await.map_err(js_error)?;
        let client = AsyncRpcClient::bind(Stream::Pipe(pipe), binder, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    fn client(&mut self) -> Result<&mut AsyncRpcClient<Stream>, JsValue> {
        self.client.as_mut().ok_or_else(|| js_error("the session is closed"))
    }

    /// RPC over HTTP v2 to `destination`, the server's `ncacn_http` endpoint (`tcp://server:593`): its two
    /// connections are two channels of the JMUX connection.
    #[wasm_bindgen(js_name = connectHttp)]
    pub async fn connect_http(
        jmux: &JmuxConnection,
        destination: String,
        options: ConnectOptions,
    ) -> Result<RpcSession, JsValue> {
        let binder = options.binder()?;
        let out_channel = jmux.mux.open(&destination).await.map_err(js_error)?;
        let in_channel = jmux.mux.open(&destination).await.map_err(js_error)?;
        let stream = HttpStream::direct(out_channel, in_channel).await.map_err(js_error)?;
        let client = AsyncRpcClient::bind(Stream::Http(Box::new(stream)), binder, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    /// RPC over HTTP v2 through an RPC proxy at `destination` (`tcp://proxy:80`): two channels of the JMUX
    /// connection, each authenticated to the proxy with the options' credentials unless `proxy` says otherwise,
    /// then the bind to the server `proxy` names.
    #[wasm_bindgen(js_name = connectHttpProxy)]
    pub async fn connect_http_proxy(
        jmux: &JmuxConnection,
        destination: String,
        proxy: RpcProxyOptions,
        options: ConnectOptions,
    ) -> Result<RpcSession, JsValue> {
        let binder = options.binder()?;
        let credentials = if proxy.authenticate {
            options.to_credentials().map_err(js_error)?
        } else {
            None
        };
        let auth = credentials.map(|credentials| {
            let scheme = if credentials.package == AuthPackage::Ntlm {
                "NTLM"
            } else {
                "Negotiate"
            };
            let spn = proxy
                .spn
                .clone()
                .unwrap_or_else(|| format!("HTTP/{}", proxy.options.proxy_host));
            ProxyAuth {
                scheme: String::from(scheme),
                make: Box::new(move || {
                    let provider =
                        SspiProvider::new(&credentials, spn.clone(), Arc::new(NoBlockingNetwork))?.for_http();
                    Ok(Box::new(provider) as Box<dyn ironmsrpc_connector::SecurityProvider>)
                }),
                network: Some(&FetchNetworkClient),
            }
        });
        let out_channel = jmux.mux.open(&destination).await.map_err(js_error)?;
        let in_channel = jmux.mux.open(&destination).await.map_err(js_error)?;
        let stream = HttpStream::through_proxy(out_channel, in_channel, &proxy.options, auth.as_ref())
            .await
            .map_err(js_error)?;
        let client = AsyncRpcClient::bind(Stream::Http(Box::new(stream)), binder, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    /// Calls `opnum` of `interface` with a marshaled stub; returns the response stub.
    pub async fn call(&mut self, interface: String, opnum: u16, stub: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        let interface = parse_interface(&interface)?;
        self.client()?
            .call(&interface, opnum, None, &stub)
            .await
            .map_err(js_error)
    }

    /// Whether the interface is bound with NDR64 (else NDR20), for marshaling stubs.
    #[wasm_bindgen(js_name = isNdr64)]
    pub fn is_ndr64(&mut self, interface: String) -> Result<bool, JsValue> {
        let interface = parse_interface(&interface)?;
        let context = self.client()?.context(&interface).map_err(js_error)?;
        Ok(context.syntax == ironmsrpc_connector::ndr::NdrSyntax::Ndr64)
    }

    /// Adds an interface to the association.
    #[wasm_bindgen(js_name = alterContext)]
    pub async fn alter_context(&mut self, interface: String, ndr64: bool) -> Result<(), JsValue> {
        let interface = parse_interface(&interface)?;
        self.client()?.alter_context(interface, ndr64).await.map_err(js_error)?;
        Ok(())
    }

    /// The TCP port of `interface`, on an association bound to the endpoint mapper.
    #[wasm_bindgen(js_name = mapTcpPort)]
    pub async fn map_tcp_port(&mut self, interface: String) -> Result<u16, JsValue> {
        let interface = parse_interface(&interface)?;
        epm::map_tcp(self.client()?, interface).await.map_err(js_error)
    }

    /// The authentication level of the association.
    #[wasm_bindgen(js_name = authLevel)]
    pub fn auth_level(&mut self) -> Result<u8, JsValue> {
        Ok(self.client()?.association().auth_level().0)
    }

    /// Whether the server accepted header signing.
    #[wasm_bindgen(js_name = isHeaderSigned)]
    pub fn is_header_signed(&mut self) -> Result<bool, JsValue> {
        Ok(self.client()?.association().is_header_signed())
    }

    /// Closes the WebSocket.
    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.client.take() {
            Some(client) => client.close().await.map_err(js_error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn urls_show_only_their_host() {
        let url = "wss://gw:7171/jet/jmux?token=made-up";
        for (message, expected) in [
            (format!("The URL '{url}' is invalid"), "The URL 'gw:7171' is invalid"),
            (
                String::from("cannot open WSS://GW:7171/jet/jmux?token=made-up"),
                "cannot open WSS://GW:7171/...",
            ),
            (String::from("Failed to fetch"), "Failed to fetch"),
        ] {
            assert_eq!(without_token(&message, url), expected);
        }
        assert_eq!(without_token(&"a/b", "https://gw/"), "a/b");
        let options = ConnectOptions {
            password: Some(String::from("made-up")),
            kdc_proxy_url: Some(String::from("https://gw:7171/jet/KdcProxy/made-up")),
            ..ConnectOptions::default()
        };
        let shown = format!("{options:?}");
        assert!(shown.contains("gw:7171"), "{shown}");
        assert!(!shown.contains("made-up"), "{shown}");
    }

    #[test]
    fn interfaces() {
        let epm = parse_interface("e1af8308-5d1f-11c9-91a4-08002b14a0fa:3.0").unwrap();
        assert_eq!(epm, epm::EPM);
        assert_eq!(
            parse_interface("e1af8308-5d1f-11c9-91a4-08002b14a0fa").unwrap().version,
            1
        );
    }
}
