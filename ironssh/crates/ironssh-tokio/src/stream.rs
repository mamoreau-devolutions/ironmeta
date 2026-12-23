//! `AsyncRead` / `AsyncWrite` over a channel.

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::collections::VecDeque;
use std::future::Future;
use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::oneshot;

use crate::driver::Command;
use crate::{Channel, ChannelEvent, TokioError, TokioResult};

type Pending = oneshot::Receiver<TokioResult<()>>;

/// Writes, and their bytes, that may wait for the connection before the next one does: small messages then go out
/// together, not each after a turn of the connection's task.
const MAX_WRITES: usize = 64;
const MAX_WRITE_BYTES: usize = 64 * 1024;

fn io_error(e: TokioError) -> io::Error {
    match e {
        TokioError::Io(e) => e,
        e => io::Error::other(e),
    }
}

/// A channel as a byte stream: reads give its standard output, writes go to its standard input, and shutdown
/// sends EOF.
///
/// Standard error (extended data) is discarded, though still credited to the server's window; the exit status
/// is kept for [`exit_status`](Self::exit_status). Reads end (return 0 bytes) at the server's EOF, and fail if
/// the connection ends before it.
#[derive(Debug)]
pub struct ChannelStream {
    channel: Channel,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_done: bool,
    exit_status: Option<u32>,
    /// Writes not yet taken by the connection, oldest first, with their lengths.
    writes: VecDeque<(Pending, usize)>,
    write_bytes: usize,
    eof: Option<Pending>,
    eof_done: bool,
}

impl ChannelStream {
    pub(crate) fn new(channel: Channel) -> Self {
        Self {
            channel,
            read_buf: Vec::new(),
            read_pos: 0,
            read_done: false,
            exit_status: None,
            writes: VecDeque::new(),
            write_bytes: 0,
            eof: None,
            eof_done: false,
        }
    }

    /// The command's exit status, once the server sent it (usually right after its EOF).
    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status
    }

    /// Reads the remaining events up to the close of the channel and returns the exit status.
    pub async fn wait(mut self) -> TokioResult<Option<u32>> {
        while let Some(event) = self.channel.next_event().await {
            if let ChannelEvent::ExitStatus(status) = event {
                self.exit_status = Some(status);
            }
        }
        if self.channel.lost {
            return Err(TokioError::closed());
        }
        Ok(self.exit_status)
    }

    /// Completes once the channel is closed, by either side, or the connection ends.
    pub(crate) fn closed(&self) -> impl Future<Output = ()> + use<> {
        let (closed, waiter) = oneshot::channel();
        let id = self.channel.id;
        // Dropped with the command when the connection ended already.
        let _ = self.channel.commands.send(Command::Watch { id, closed });
        async move {
            let _ = waiter.await;
        }
    }

    fn send(&self, command: impl FnOnce(oneshot::Sender<TokioResult<()>>) -> Command) -> io::Result<Pending> {
        let (reply, pending) = oneshot::channel();
        self.channel
            .commands
            .send(command(reply))
            .map_err(|_| io_error(TokioError::closed()))?;
        Ok(pending)
    }

    /// Waits until at most `writes` writes with `bytes` bytes are left. The first error ends it.
    fn poll_writes(&mut self, cx: &mut Context<'_>, writes: usize, bytes: usize) -> Poll<io::Result<()>> {
        while let Some((pending, len)) = self.writes.front_mut() {
            let result = match Pin::new(pending).poll(cx) {
                Poll::Ready(result) => result,
                Poll::Pending if self.writes.len() <= writes && self.write_bytes <= bytes => break,
                Poll::Pending => return Poll::Pending,
            };
            self.write_bytes -= *len;
            self.writes.pop_front();
            taken(result)?;
        }
        Poll::Ready(Ok(()))
    }
}

fn poll_pending(slot: &mut Option<Pending>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let Some(pending) = slot else {
        return Poll::Ready(Ok(()));
    };
    let result = ready!(Pin::new(pending).poll(cx));
    *slot = None;
    Poll::Ready(taken(result))
}

/// What the connection answered to a command.
fn taken(result: Result<TokioResult<()>, oneshot::error::RecvError>) -> io::Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(io_error(e)),
        Err(_) => Err(io_error(TokioError::closed())),
    }
}

impl AsyncRead for ChannelStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = (this.read_buf.len() - this.read_pos).min(buf.remaining());
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_done {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.channel.poll_event(cx)) {
                Some(ChannelEvent::Data(data)) => {
                    this.read_buf = data;
                    this.read_pos = 0;
                }
                Some(ChannelEvent::ExitStatus(status)) => this.exit_status = Some(status),
                None if this.channel.lost => return Poll::Ready(Err(io_error(TokioError::closed()))),
                Some(ChannelEvent::Eof | ChannelEvent::Closed) | None => this.read_done = true,
                Some(_) => {}
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // The connection takes a write once the channel's queue is short enough, which holds back the next ones here.
        ready!(this.poll_writes(cx, MAX_WRITES - 1, MAX_WRITE_BYTES))?;
        if this.eof_done || this.eof.is_some() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "EOF already sent")));
        }
        let id = this.channel.id;
        let data = buf.to_vec();
        let pending = this.send(|reply| Command::Data { id, data, reply })?;
        this.writes.push_back((pending, buf.len()));
        this.write_bytes += buf.len();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_writes(cx, 0, 0)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_writes(cx, 0, 0))?;
        if this.eof_done {
            return Poll::Ready(Ok(()));
        }
        if this.eof.is_none() {
            let id = this.channel.id;
            this.eof = Some(this.send(|reply| Command::Eof { id, reply })?);
        }
        ready!(poll_pending(&mut this.eof, cx))?;
        this.eof_done = true;
        Poll::Ready(Ok(()))
    }
}

/// The time that a program on this side has to read the last output, once the server closed the channel.
const LINGER: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// Copies both ways between `local`, a connection on this side, and the stream of a channel, passing the end of each
/// direction on, until both are done.
///
/// `tokio::io::copy_bidirectional` ends with the first error, which is the failed write when the server closes its
/// channel while the program on this side still sends: the last output of the server would be lost.
pub(crate) async fn join<L, C>(local: &mut L, channel: &mut C, closed: impl Future<Output = ()>) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (mut local_reader, mut local_writer) = tokio::io::split(local);
    let (mut channel_reader, mut channel_writer) = tokio::io::split(channel);
    let mut down = core::pin::pin!(async {
        tokio::io::copy(&mut channel_reader, &mut local_writer).await?;
        local_writer.shutdown().await
    });
    let mut up = Box::pin(async {
        tokio::io::copy(&mut local_reader, &mut channel_writer).await?;
        channel_writer.shutdown().await
    });
    let mut is_received = false;
    let sent = tokio::select! {
        received = &mut down => {
            received?;
            is_received = true;
            tokio::select! {
                sent = up.as_mut() => sent,
                // The server takes nothing any more, which only a write would tell: a program that sends nothing, and
                // does not leave either, has a while to read the last output.
                () = async {
                    closed.await;
                    tokio::time::sleep(LINGER).await;
                } => return Ok(()),
            }
        }
        sent = &mut up => sent,
    };
    drop(up);
    if sent.is_ok() {
        return if is_received { Ok(()) } else { down.await };
    }

    // The channel takes nothing any more. What still comes is read and dropped until the output is through, and for a
    // while after it: a socket closed with something unread, or sent something once closed, loses what the program has
    // not read yet. If it was the reading that failed, it fails again.
    let mut nowhere = tokio::io::sink();
    if !is_received {
        tokio::select! {
            received = &mut down => received?,
            dropped = tokio::io::copy(&mut local_reader, &mut nowhere) => {
                dropped?;
                return down.await;
            }
        }
    }
    let _ = tokio::time::timeout(LINGER, tokio::io::copy(&mut local_reader, &mut nowhere)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

    use ironssh_connector::{ServerConfig, ServerConnector, ServerEvent, UserKey};

    use super::join;
    use crate::{Client, Config, Credentials, HostKeyPolicy};

    /// The end of each direction goes on, and the other one still carries data after it.
    #[tokio::test]
    async fn joins_until_both_ends() {
        let (mut program, mut local) = duplex(1000);
        let (mut channel, mut server) = duplex(1000);
        let joined = tokio::spawn(async move { join(&mut local, &mut channel, core::future::pending()).await });
        let served = tokio::spawn(async move {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.expect("read");
            server.write_all(&received).await.expect("write");
        });
        let (mut reader, mut writer) = tokio::io::split(&mut program);
        let data = vec![7u8; 100_000];
        let mut echoed = Vec::new();
        writer.write_all(&data).await.expect("write");
        writer.shutdown().await.expect("shutdown");
        reader.read_to_end(&mut echoed).await.expect("read");
        assert!(echoed == data);
        served.await.expect("server");
        joined.await.expect("task").expect("join");
    }

    /// The server closes its channel while the program still sends: the last output gets through whole.
    #[tokio::test]
    async fn keeps_the_last_output_of_a_closed_channel() {
        let (mut program, mut local) = duplex(1000);
        let (mut channel, mut server) = duplex(300_000);
        server.write_all(&[7; 200_000]).await.expect("write");
        drop(server);
        program.write_all(b"more").await.expect("write");
        let joined = tokio::spawn(async move { join(&mut local, &mut channel, core::future::pending()).await });
        let mut output = Vec::new();
        program.read_to_end(&mut output).await.expect("read");
        assert_eq!(output.len(), 200_000);
        drop(program);
        joined.await.expect("task").expect("join");
    }

    /// Round 20 bug: with the channel closed by the server, a forward waited for good for a program that neither sends
    /// nor leaves, with its socket and its task.
    #[tokio::test]
    async fn a_silent_program_does_not_keep_a_closed_channel() {
        let key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key");
        let mut config = ServerConfig::new(UserKey::from_picky(key).expect("key"));
        config.passwords.push(("user".to_owned(), "secret".to_owned()));
        config.direct_tcpip_targets.push(("echo".to_owned(), 7));
        let (client_end, mut stream) = duplex(100_000);
        tokio::spawn(async move {
            let mut server = ServerConnector::new(config).expect("server");
            let mut buf = vec![0u8; 10_000];
            loop {
                while let Some(event) = server.poll_event() {
                    if let ServerEvent::DirectTcpip { channel, .. } = event {
                        server.send_data(channel, b"bye").expect("data");
                        server.close(channel).expect("close");
                    }
                }
                stream.write_all(&server.take_output()).await.expect("write");
                match stream.read(&mut buf).await {
                    Ok(n) if n > 0 => server.receive(&buf[..n]).expect("receive"),
                    _ => return,
                }
            }
        });
        let config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        let client = Client::connect_stream(client_end, config).await.expect("login");
        let channel = client
            .open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into())
            .await
            .expect("open");
        let mut channel = channel.into_stream();
        let closed = channel.closed();
        let (mut program, mut local) = duplex(1000);
        let mut joined = tokio::spawn(async move { join(&mut local, &mut channel, closed).await });
        let mut output = Vec::new();
        program.read_to_end(&mut output).await.expect("read");
        assert_eq!(output, b"bye");
        assert!(
            tokio::time::timeout(super::LINGER / 4, &mut joined).await.is_err(),
            "it has a while to read"
        );
        tokio::time::timeout(super::LINGER * 20, joined)
            .await
            .expect("the forward stays")
            .expect("task")
            .expect("join");
    }
}
