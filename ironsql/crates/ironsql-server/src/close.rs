use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// How long a peer has to close its side.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Ends a connection so that the last data written gets to the peer: tells the peer that nothing more comes, then reads and
/// drops what it still sends, until it closes too, for five seconds at most.
///
/// A socket that closes before it read everything, or that gets something afterwards, resets the connection, which drops what
/// is still on its way.
pub async fn close<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        let _ = stream.shutdown().await;
        drain(stream).await;
    })
    .await;
}

/// Reads and drops what comes, to the end, for as long as [`close`] does.
pub(crate) async fn drain<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = vec![0u8; 16 * 1024];
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        while reader.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    })
    .await;
}
