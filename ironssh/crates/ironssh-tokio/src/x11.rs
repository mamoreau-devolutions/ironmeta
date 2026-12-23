//! X11 forwarding: where the local X server listens, and joining each `x11` channel to it with the cookie
//! rewritten ([`rewrite_x11_setup`]).

use std::io;

use ironssh_connector::{X11Cookie, rewrite_x11_setup};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Where the local X server listens, from a `DISPLAY` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    /// `host:port` of the X server: port 6000 plus the display number.
    pub address: String,
    /// The local socket of a `:N` display (`/tmp/.X11-unix/XN`), tried before TCP on Unix.
    pub unix_socket: Option<String>,
    pub screen: u32,
}

impl X11Display {
    /// Parses a `DISPLAY` value: `[host]:display[.screen]`. A display without host (`:0`) is local: the
    /// Unix socket on Unix, TCP to 127.0.0.1 elsewhere (as X servers for Windows listen). An IPv6 host may be
    /// in brackets. A display starting with `/` is the path of the socket itself (macOS with XQuartz).
    pub fn parse(display: &str) -> Option<Self> {
        let (host, rest) = display.rsplit_once(':')?;
        let (number, screen) = match rest.split_once('.') {
            Some((number, screen)) => (number, screen.parse().ok()?),
            None => (rest, 0),
        };
        let number: u16 = number.parse().ok()?;
        let port = 6000u16.checked_add(number)?;
        let (address, unix_socket) = if host.is_empty() || host == "unix" {
            (format!("127.0.0.1:{port}"), Some(format!("/tmp/.X11-unix/X{number}")))
        } else if host.starts_with('/') {
            let path = display.strip_suffix(&format!(".{screen}")).unwrap_or(display);
            (format!("127.0.0.1:{port}"), Some(path.to_owned()))
        } else if host.starts_with('[') && host.ends_with(']') {
            (format!("{host}:{port}"), None)
        } else if host.contains(':') {
            (format!("[{host}]:{port}"), None)
        } else {
            (format!("{host}:{port}"), None)
        };
        Some(Self {
            address,
            unix_socket,
            screen,
        })
    }

    /// Connects to the X server.
    pub(crate) async fn connect(&self) -> io::Result<Box<dyn crate::proxy::ProxyStream>> {
        #[cfg(unix)]
        if let Some(path) = &self.unix_socket
            && let Ok(stream) = tokio::net::UnixStream::connect(path).await
        {
            return Ok(Box::new(stream));
        }
        let stream = tokio::net::TcpStream::connect(&self.address).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}

/// Reads the X client's connection setup from `channel`, writes it to `server` with the cookie rewritten,
/// then copies both ways until both ends are done.
pub(crate) async fn join<C, S>(
    mut channel: C,
    mut server: S,
    fake: &X11Cookie,
    real: Option<&X11Cookie>,
    closed: impl Future<Output = ()>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut input = Vec::new();
    let mut buf = [0u8; 4096];
    let (setup, used) = loop {
        let n = channel.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        input.extend_from_slice(&buf[..n]);
        match rewrite_x11_setup(&input, fake, real) {
            Ok(Some(done)) => break done,
            Ok(None) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())),
        }
    };
    server.write_all(&setup).await?;
    server.write_all(&input[used..]).await?;
    crate::stream::join(&mut server, &mut channel, closed).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays() {
        let local = X11Display::parse(":0").expect("display");
        assert_eq!(local.address, "127.0.0.1:6000");
        assert_eq!(local.unix_socket.as_deref(), Some("/tmp/.X11-unix/X0"));
        let remote = X11Display::parse("localhost:10.1").expect("display");
        assert_eq!(
            (remote.address.as_str(), remote.unix_socket, remote.screen),
            ("localhost:6010", None, 1)
        );
        assert_eq!(X11Display::parse("::1:2").expect("display").address, "[::1]:6002");
        assert!(X11Display::parse("nodisplay").is_none());
        assert!(X11Display::parse(":x").is_none());
    }

    /// Round 6 bug: an IPv6 host in brackets got a second pair, and macOS's socket path was taken for a host.
    #[test]
    fn bracketed_and_socket_path_displays() {
        let display = X11Display::parse("[::1]:2.1").expect("display");
        assert_eq!((display.address.as_str(), display.screen), ("[::1]:6002", 1));
        for (text, screen) in [("/tmp/launch-x/org.xquartz:0", 0), ("/tmp/launch-x/org.xquartz:0.1", 1)] {
            let display = X11Display::parse(text).expect("display");
            assert_eq!(display.unix_socket.as_deref(), Some("/tmp/launch-x/org.xquartz:0"));
            assert_eq!(display.screen, screen);
        }
    }
}
