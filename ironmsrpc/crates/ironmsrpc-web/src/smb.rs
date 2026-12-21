//! SMB connections for named pipes: the SMB session and `IPC$` over a WebSocket or a JMUX channel to port 445.

use gloo_net::websocket::futures::WebSocket;
use ironmsrpc_async::jmux;
use ironmsrpc_async::np::{self, smb};
use wasm_bindgen::prelude::*;

use crate::network::FetchNetworkClient;
use crate::session::{ConnectOptions, JmuxConnection, js_error};

/// An SMB connection to a server's port 445, authenticated with the credentials of the options (Kerberos through
/// their KDC proxy), connected to `IPC$`. [`RpcSession::connect_pipe`](crate::RpcSession::connect_pipe) opens
/// its pipes.
#[wasm_bindgen]
pub struct SmbConnection {
    pub(crate) ipc: smb::Tree,
}

#[wasm_bindgen]
impl SmbConnection {
    /// Over the WebSocket at `url` (`wss://gateway/jet/fwd/tcp/{id}?token=...` to port 445). `server` is the
    /// server's name, for Kerberos (`cifs/<server>`).
    pub async fn connect(url: String, server: String, options: ConnectOptions) -> Result<SmbConnection, JsValue> {
        let socket = WebSocket::open(&url).map_err(js_error)?;
        Self::over(socket, &server, &options).await
    }

    /// Over a channel to `destination` (`tcp://server:445`) of a JMUX connection.
    #[wasm_bindgen(js_name = connectChannel)]
    pub async fn connect_channel(
        jmux: &JmuxConnection,
        destination: String,
        server: String,
        options: ConnectOptions,
    ) -> Result<SmbConnection, JsValue> {
        let channel: jmux::JmuxChannel = jmux.mux.open(&destination).await.map_err(js_error)?;
        Self::over(channel, &server, &options).await
    }

    async fn over<S>(stream: S, server: &str, options: &ConnectOptions) -> Result<SmbConnection, JsValue>
    where
        S: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + 'static,
    {
        let credentials = options
            .to_credentials()
            .map_err(js_error)?
            .ok_or_else(|| js_error("an SMB session needs credentials"))?;
        let (client, driver) = smb::Client::connect_local(stream, server, smb::ClientConfig::default())
            .await
            .map_err(js_error)?;
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "the SMB connection ended");
            }
        });
        let ipc = np::connect_ipc(&client, &credentials, Some(&FetchNetworkClient))
            .await
            .map_err(js_error)?;
        Ok(Self { ipc })
    }
}
