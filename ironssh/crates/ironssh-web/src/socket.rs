//! The WebSocket under a session.
//!
//! gloo-net drops the socket's event handlers with the socket, and the browser may still fire `close` (or
//! `error`) afterwards, which throws "closure invoked recursively or after being dropped". So a dropped socket
//! is closed in the background and kept until its stream ends.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use futures_util::io::{AsyncRead, AsyncWrite};
use futures_util::{SinkExt, StreamExt as _};
use gloo_net::websocket::futures::WebSocket;

pub(crate) struct Socket(Option<WebSocket>);

impl Socket {
    /// Opens a WebSocket to `url`; the error is the browser's, as text, without the token of the URL.
    pub(crate) fn open(url: &str) -> Result<Self, String> {
        WebSocket::open(url)
            .map(|socket| Self(Some(socket)))
            .map_err(|e| crate::network::without_token(e, url))
    }

    fn inner(&mut self) -> io::Result<&mut WebSocket> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }
}

impl AsyncRead for Socket {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.get_mut().inner() {
            Ok(socket) => Pin::new(socket).poll_read(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for Socket {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut().inner() {
            Ok(socket) => Pin::new(socket).poll_write(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().inner() {
            Ok(socket) => Pin::new(socket).poll_flush(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().inner() {
            Ok(socket) => Pin::new(socket).poll_close(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(mut socket) = self.0.take() {
            wasm_bindgen_futures::spawn_local(async move {
                let _ = SinkExt::close(&mut socket).await;
                // The stream ends once the browser reports the close: the handlers may go then.
                while socket.next().await.is_some() {}
            });
        }
    }
}
