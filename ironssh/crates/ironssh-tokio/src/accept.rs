//! Accepting connections without giving up at the first failure.

use core::time::Duration;
use std::io;

/// The next connection that `accept` gives. A client that left before it was accepted is skipped, and a shortage of sockets or
/// memory waits shortly: neither says anything about the listener, whose own failures are returned.
pub(crate) async fn next<T, F: Future<Output = io::Result<T>>>(mut accept: impl FnMut() -> F) -> io::Result<T> {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset};
    loop {
        match accept().await {
            Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted) => {}
            Err(e) if is_shortage(&e) => tokio::time::sleep(Duration::from_millis(100)).await,
            result => return result,
        }
    }
}

fn is_shortage(error: &io::Error) -> bool {
    // `WSAEMFILE` and `WSAENOBUFS`; `ENOMEM`, `ENFILE`, `EMFILE`, and `ENOBUFS` of Apple's systems and the BSDs, and of Linux.
    let codes: &[i32] = if cfg!(windows) {
        &[10024, 10055]
    } else {
        &[12, 23, 24, 55, 105]
    };
    error.raw_os_error().is_some_and(|code| codes.contains(&code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_a_failure_of_the_listener_ends_it() {
        let shortage = if cfg!(windows) { 10024 } else { 24 };
        let mut results = vec![
            Err(io::ErrorKind::InvalidInput.into()),
            Ok(7),
            Err(io::Error::from_raw_os_error(shortage)),
            Err(io::ErrorKind::ConnectionAborted.into()),
            Err(io::ErrorKind::ConnectionReset.into()),
        ];
        let start = tokio::time::Instant::now();
        let mut accept = || core::future::ready(results.pop().expect("no more calls"));
        assert_eq!(next(&mut accept).await.expect("a connection"), 7);
        assert_eq!(start.elapsed(), Duration::from_millis(100));
        let error = next(&mut accept).await.expect_err("the listener failed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
