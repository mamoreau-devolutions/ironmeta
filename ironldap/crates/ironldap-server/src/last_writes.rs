//! The end of a connection, so that what was written last gets to the peer: as in `ironldap-tokio`, which this crate does
//! not depend on.

use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::Instant;

/// How long a peer may do nothing.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long a peer may go on sending once it takes nothing more.
const LONGEST: Duration = Duration::from_secs(30);

/// Writes `rest` and the end, then drops what the peer still sends until it closes its side too, or had its time: a
/// socket closed before all it received was read, or that receives more afterwards, resets the connection, and what is
/// still on its way is lost. What the peer sends is dropped from the start, as it may read nothing until then.
///
/// Returns whether all of `rest` was written.
pub(crate) async fn close<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, rest: &[u8]) -> bool {
    let (written, received) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let is_written = AtomicBool::new(false);
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write = async {
            for chunk in rest.chunks(16 * 1024) {
                writer.write_all(chunk).await?;
                written.fetch_add(1, Ordering::Relaxed);
            }
            writer.flush().await?;
            is_written.store(true, Ordering::Relaxed);
            writer.shutdown().await
        };
        let drop_received = async {
            let mut buffer = vec![0; 16 * 1024];
            while let Ok(1..) = reader.read(&mut buffer).await {
                received.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        };
        let mut both = pin!(async { tokio::try_join!(write, drop_received) });
        let (mut last_write, mut last_move) = (Instant::now(), Instant::now());
        let mut before = (0, 0);
        while last_move.elapsed() < PATIENCE && last_write.elapsed() < LONGEST {
            if tokio::time::timeout(Duration::from_secs(1), &mut both).await.is_ok() {
                break;
            }
            let now = (written.load(Ordering::Relaxed), received.load(Ordering::Relaxed));
            if now.0 != before.0 {
                last_write = Instant::now();
            }
            if now != before {
                last_move = Instant::now();
            }
            before = now;
        }
    }
    is_written.into_inner()
}
