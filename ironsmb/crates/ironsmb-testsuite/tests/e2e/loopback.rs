//! TCP connections between two sockets of a test. The tests of ironsmb-proxy, ironsmb-tokio and ironsmb-async use it
//! (`#[path]`).

use std::io;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// Makes a connection, again when the machine itself loses it: some do now and then, and then the side that accepts
/// waits for ever, though the other may take itself for connected. Both ends must be the test's own, so that this never
/// hides a proxy, a server or a client that hangs.
pub(crate) async fn connected<T>(connect: impl AsyncFn() -> io::Result<T>) -> T {
    let mut failed = Vec::new();
    while failed.len() < 4 {
        match tokio::time::timeout(Duration::from_secs(10), connect()).await {
            Ok(Ok(connection)) => return connection,
            Ok(Err(error)) => failed.push(error),
            Err(elapsed) => failed.push(elapsed.into()),
        }
    }
    panic!("no connection to this machine: {failed:?}");
}

/// Two ends of a TCP connection, of which the near one takes no more than `receive_buffer` before it is read, or what
/// the system chooses.
pub(crate) async fn tcp_pair(receive_buffer: Option<u32>) -> (TcpStream, TcpStream) {
    connected(async || connect_tcp(receive_buffer).await).await
}

/// [`tcp_pair`] with one try, for [`connected`].
pub(crate) async fn connect_tcp(receive_buffer: Option<u32>) -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let near = TcpSocket::new_v4()?;
    if let Some(size) = receive_buffer {
        near.set_recv_buffer_size(size)?;
    }
    let near = near.connect(listener.local_addr()?).await?;
    let (far, _) = listener.accept().await?;
    near.set_nodelay(true)?;
    far.set_nodelay(true)?;
    Ok((near, far))
}
