//! What a test needs against a machine that loses a loopback connection now and then: `connect` succeeds, and the side
//! that accepts waits for ever. The tests of ironwmi-tokio and ironwmi-proxy use it (`#[path]`).

#![allow(dead_code, reason = "each test program uses its part")]

use std::io::{self, Write as _};
use std::sync::mpsc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

/// Two ends of a TCP connection, made again when the machine loses it. Both are the test's own, so that this never hides
/// a proxy, a server or a client that hangs.
pub(crate) async fn tcp_pair() -> (TcpStream, TcpStream) {
    let mut failed = Vec::new();
    while failed.len() < 4 {
        match tokio::time::timeout(Duration::from_secs(10), connect()).await {
            Ok(Ok(ends)) => return ends,
            Ok(Err(error)) => failed.push(error),
            Err(elapsed) => failed.push(elapsed.into()),
        }
    }
    panic!("no connection to this machine: {failed:?}");
}

async fn connect() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let near = TcpStream::connect(listener.local_addr()?).await?;
    let (far, _) = listener.accept().await?;
    near.set_nodelay(true)?;
    far.set_nodelay(true)?;
    Ok((near, far))
}

/// The time that a test may take, for one that accepts the connections of the library. When it is over, the program ends
/// with the name of the test: a panic would still wait for the threads that the runtime has.
pub(crate) struct TimeLimit(mpsc::Sender<()>);

impl TimeLimit {
    /// Several times what the slowest test takes on a busy machine.
    const LIMIT: Duration = Duration::from_secs(300);

    /// For the test of this thread, until this is dropped.
    pub(crate) fn start() -> Self {
        let test = std::thread::current().name().unwrap_or("a test").to_owned();
        let (running, ended) = mpsc::channel();
        std::thread::spawn(move || {
            if ended.recv_timeout(Self::LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
                // Not `eprintln`, which the test harness keeps to itself.
                let _ = writeln!(io::stderr(), "{test} did not end in {:?}", Self::LIMIT);
                std::process::abort();
            }
        });
        Self(running)
    }
}
