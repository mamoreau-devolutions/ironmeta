//! Multiple Active Result Sets: the Session Multiplex Protocol ([MC-SMP]) on the server side.
//!
//! Once a MARS login completes, every packet is an SMP packet. Each session the client opens (SYN) gets its own
//! request loop, as a connection without MARS has, over an in-memory pipe: what the client sends on the session
//! is written to the pipe, and each TDS packet the loop answers with goes out as one DATA packet, within the send
//! window the client grants. The sessions share the connection's login, id and transaction.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::HEADER_SIZE as TDS_HEADER_SIZE;
use ironsql_pdu::smp::{HEADER_SIZE, SmpHeader, SmpKind};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadHalf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

use crate::framing::{Conn, PacketWriter};
use crate::server::{AbortOnDrop, Handler, Session, run_session};
use crate::{Error, Result};

/// Initial window of both directions ([MC-SMP] 3.1.3.1).
const INITIAL_WINDOW: u32 = 4;
/// Acknowledge once this many received packets were consumed without telling the client.
const ACK_THRESHOLD: u32 = 2;
/// Bytes buffered between the multiplexer and a session's request loop, each way.
const PIPE_SIZE: usize = 256 * 1024;

fn violation(message: impl Into<String>) -> Error {
    Error::Protocol(format!("SMP: {}", message.into()))
}

/// `a >= b` in the 32-bit sequence space, which wraps.
fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 0x8000_0000
}

/// The SMP state of one session ([MC-SMP] 3.2.1).
#[derive(Debug)]
struct SmpSession {
    id: u16,
    /// The client sent FIN.
    fin_received: bool,
    /// This side sent FIN.
    fin_sent: bool,
    /// Sequence number of the last DATA packet sent.
    seq_send: u32,
    /// Highest sequence number the client accepts.
    high_send: u32,
    /// Sequence number of the last DATA packet received.
    seq_recv: u32,
    /// Highest sequence number this side accepts.
    high_recv: u32,
    /// `WNDW` of the last packet sent.
    last_window_sent: u32,
}

impl SmpSession {
    fn accept(syn: &SmpHeader) -> Self {
        Self {
            id: syn.session,
            fin_received: false,
            fin_sent: false,
            seq_send: 0,
            high_send: syn.window,
            seq_recv: 0,
            high_recv: INITIAL_WINDOW,
            last_window_sent: INITIAL_WINDOW,
        }
    }

    fn closed(&self) -> bool {
        self.fin_received && self.fin_sent
    }

    fn can_send(&self) -> bool {
        !self.fin_sent && self.seq_send != self.high_send
    }

    /// Checks a received packet ([MC-SMP] 3.2.5.1); `true` for DATA to hand to the session.
    fn receive(&mut self, header: &SmpHeader) -> Result<bool> {
        let id = self.id;
        if self.fin_received {
            return Err(violation(format!("{:?} after FIN on session {id}", header.kind)));
        }
        if !seq_ge(header.window, self.high_send) {
            return Err(violation(format!("the window of session {id} shrank")));
        }
        let data = match header.kind {
            SmpKind::Data => {
                let expected = self.seq_recv.wrapping_add(1);
                if header.sequence != expected {
                    return Err(violation(format!(
                        "DATA {} instead of {expected} on session {id}",
                        header.sequence
                    )));
                }
                if !seq_ge(self.high_recv, header.sequence) {
                    return Err(violation(format!("DATA beyond the window on session {id}")));
                }
                self.seq_recv = header.sequence;
                true
            }
            SmpKind::Ack => false,
            SmpKind::Fin => {
                self.fin_received = true;
                false
            }
            SmpKind::Syn => return Err(violation(format!("second SYN for session {id}"))),
        };
        self.high_send = header.window;
        Ok(data)
    }

    /// One received DATA packet was handed on: the window moves. `true` when the client should be told.
    fn consumed(&mut self) -> bool {
        self.high_recv = self.high_recv.wrapping_add(1);
        self.ack_due()
    }

    fn ack_due(&self) -> bool {
        !self.fin_sent && self.high_recv.wrapping_sub(self.last_window_sent) > ACK_THRESHOLD
    }

    /// The ACK that tells the client of the window, unless another packet did.
    fn ack(&mut self) -> Option<SmpHeader> {
        self.ack_due().then(|| self.control(SmpKind::Ack))
    }

    fn data(&mut self, len: usize) -> SmpHeader {
        self.seq_send = self.seq_send.wrapping_add(1);
        self.last_window_sent = self.high_recv;
        SmpHeader {
            kind: SmpKind::Data,
            session: self.id,
            length: u32::try_from(HEADER_SIZE + len).unwrap_or(u32::MAX),
            sequence: self.seq_send,
            window: self.high_recv,
        }
    }

    fn fin(&mut self) -> Option<SmpHeader> {
        if self.fin_sent {
            return None;
        }
        self.fin_sent = true;
        Some(self.control(SmpKind::Fin))
    }

    fn control(&mut self, kind: SmpKind) -> SmpHeader {
        self.last_window_sent = self.high_recv;
        SmpHeader {
            kind,
            session: self.id,
            length: HEADER_SIZE as u32,
            sequence: self.seq_send,
            window: self.high_recv,
        }
    }
}

/// A session as the multiplexer sees it.
struct Mux {
    smp: Arc<Mutex<SmpSession>>,
    /// Woken when the client's window grows or the session ends.
    window: Arc<Notify>,
    /// The client's bytes, to the session's request loop.
    input: tokio::io::WriteHalf<DuplexStream>,
}

fn lock(smp: &Mutex<SmpSession>) -> MutexGuard<'_, SmpSession> {
    smp.lock().unwrap_or_else(PoisonError::into_inner)
}

fn frame(header: SmpHeader, data: &[u8]) -> Vec<u8> {
    let mut buf = WriteBuf::with_capacity(HEADER_SIZE + data.len());
    if header.kind == SmpKind::Data {
        header.encode_with_data(&mut buf, data);
    } else {
        header.encode(&mut buf);
    }
    buf.as_slice().to_vec()
}

/// Lets go of the tasks of closed sessions, so that a client that opens and closes sessions does not pile them up for
/// as long as its connection lasts.
fn reap(tasks: &mut JoinSet<()>) {
    while tasks.try_join_next().is_some() {}
}

/// Serves a MARS connection after its login: one request loop per SMP session.
pub(crate) async fn serve<S, H>(conn: Conn<S>, handler: Arc<H>, base: Session, packet_size: usize) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    // Aborted with the connection.
    let mut tasks = JoinSet::new();
    multiplex(conn, handler, base, packet_size, &mut tasks).await
}

/// [`serve`], with the tasks of its sessions in `tasks`.
async fn multiplex<S, H>(
    conn: Conn<S>,
    handler: Arc<H>,
    base: Session,
    packet_size: usize,
    tasks: &mut JoinSet<()>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    let (mut read, mut write) = tokio::io::split(conn);
    let (frames, mut outgoing) = mpsc::channel::<Vec<u8>>(64);
    let sender = tokio::spawn(async move {
        while let Some(bytes) = outgoing.recv().await {
            write.write_all(&bytes).await?;
            write.flush().await?;
        }
        let _ = write.shutdown().await;
        std::io::Result::Ok(())
    });
    let _sender = AbortOnDrop(sender.abort_handle());
    let mut sessions: HashMap<u16, Mux> = HashMap::new();

    let result = async {
        loop {
            let Some((header, data)) = read_smp_packet(&mut read, packet_size).await? else {
                return Ok(());
            };

            if header.kind == SmpKind::Syn {
                if sessions
                    .get(&header.session)
                    .is_some_and(|mux| !lock(&mux.smp).closed())
                {
                    return Err(violation(format!("session {} is already open", header.session)));
                }
                let smp = Arc::new(Mutex::new(SmpSession::accept(&header)));
                let window = Arc::new(Notify::new());
                let (server_side, mux_side) = tokio::io::duplex(PIPE_SIZE);
                let (from_session, input) = tokio::io::split(mux_side);
                let (session_read, session_write) = tokio::io::split(server_side);
                reap(tasks);
                let handler = Arc::clone(&handler);
                let session = base.mars_session();
                tasks.spawn(async move {
                    let writer = PacketWriter::new(packet_size);
                    if let Err(error) = run_session(&*handler, session, session_read, session_write, writer).await {
                        tracing::debug!(%error, "MARS session ended");
                    }
                });
                tasks.spawn(pump(
                    from_session,
                    Arc::clone(&smp),
                    Arc::clone(&window),
                    frames.clone(),
                ));
                sessions.insert(header.session, Mux { smp, window, input });
                continue;
            }

            let Some(mux) = sessions.get_mut(&header.session) else {
                return Err(violation(format!(
                    "{:?} for unknown session {}",
                    header.kind, header.session
                )));
            };
            let is_data = lock(&mux.smp).receive(&header)?;
            mux.window.notify_waiters();
            if is_data {
                // A closed request loop reads no more: what it would have read is dropped.
                let _ = mux.input.write_all(&data).await;
                let ack_due = lock(&mux.smp).consumed();
                if ack_due {
                    let _ = post(&frames, &mux.smp, SmpSession::ack, &[]).await;
                }
            } else if header.kind == SmpKind::Fin {
                // The request loop reads the end of its input, ends, and its pump answers with FIN.
                let _ = mux.input.shutdown().await;
            }
        }
    }
    .await;
    tasks.abort_all();
    drop(frames);
    result
}

/// Reads the next SMP packet; `None` when the client closed the connection between packets.
///
/// A DATA packet carries one TDS packet ([MC-SMP] 2.2.4): larger ones are refused before anything is allocated.
async fn read_smp_packet<R: AsyncRead + Unpin>(
    read: &mut R,
    packet_size: usize,
) -> Result<Option<(SmpHeader, Vec<u8>)>> {
    let mut bytes = [0u8; HEADER_SIZE];
    match read.read_exact(&mut bytes).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let header = SmpHeader::decode(&mut ReadCursor::new(&bytes)).map_err(|e| violation(e.to_string()))?;
    if header.data_len() > packet_size.max(ironsql_pdu::packet::MAX_PACKET_SIZE) {
        return Err(violation(format!(
            "a DATA packet of {} bytes on session {}",
            header.length, header.session
        )));
    }
    let mut data = vec![0u8; header.data_len()];
    read.read_exact(&mut data).await?;
    Ok(Some((header, data)))
}

/// Queues a packet of a session, if `make` gives a header for it. `false` once the connection is gone.
///
/// The header is made only when there is room for the packet: another task may queue one of the session meanwhile, and a
/// window that seems to shrink breaks the protocol.
async fn post(
    frames: &mpsc::Sender<Vec<u8>>,
    smp: &Mutex<SmpSession>,
    make: impl FnOnce(&mut SmpSession) -> Option<SmpHeader>,
    data: &[u8],
) -> bool {
    let Ok(room) = frames.reserve().await else {
        return false;
    };
    // Under the lock until the packet is queued.
    let mut state = lock(smp);
    if let Some(header) = make(&mut state) {
        room.send(frame(header, data));
    }
    true
}

/// Sends what a session's request loop writes, one TDS packet per DATA packet, as the client's window allows;
/// then FIN.
async fn pump(
    mut from_session: ReadHalf<DuplexStream>,
    smp: Arc<Mutex<SmpSession>>,
    window: Arc<Notify>,
    frames: mpsc::Sender<Vec<u8>>,
) {
    while let Some(packet) = read_tds_packet(&mut from_session).await {
        loop {
            let notified = window.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let ready = {
                let state = lock(&smp);
                state.fin_received || state.can_send()
            };
            if ready {
                break;
            }
            notified.await;
        }
        // After its FIN, the client reads nothing more on this session.
        let data = |state: &mut SmpSession| (!state.fin_received).then(|| state.data(packet.len()));
        if !post(&frames, &smp, data, &packet).await {
            return;
        }
    }
    let _ = post(&frames, &smp, SmpSession::fin, &[]).await;
}

/// The next whole TDS packet, header included; `None` at the end.
async fn read_tds_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Option<Vec<u8>> {
    let mut packet = vec![0u8; TDS_HEADER_SIZE];
    reader.read_exact(&mut packet).await.ok()?;
    let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if length < TDS_HEADER_SIZE {
        return None;
    }
    packet.resize(length, 0);
    reader.read_exact(&mut packet[TDS_HEADER_SIZE..]).await.ok()?;
    Some(packet)
}

#[cfg(test)]
mod tests {
    use ironsql_pdu::TdsVersion;
    use ironsql_pdu::login7::Login7;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::acceptor::{LoginCredentials, LoginInfo, NegotiatedEncryption};
    use crate::response::Reply;
    use crate::server::Query;

    struct Silent;

    impl Handler for Silent {
        async fn query(&self, _: &mut Session, _: Query) -> Vec<Reply> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn closed_sessions_leave_no_task_behind() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let info = LoginInfo {
            login: Box::new(Login7::default()),
            credentials: LoginCredentials::AccessToken(String::new()),
            encryption: NegotiatedEncryption::None,
            packet_size: 4096,
            database: String::new(),
            language: String::new(),
            tds_version: TdsVersion::V7_4,
            mars: true,
            session_recovery: false,
            column_encryption: false,
            recovered: None,
        };
        let client = tokio::spawn(async move {
            for session in 0..100 {
                let packet = |kind| {
                    let header = SmpHeader {
                        kind,
                        session,
                        length: u32::try_from(HEADER_SIZE).unwrap(),
                        sequence: 0,
                        window: INITIAL_WINDOW,
                    };
                    frame(header, &[])
                };
                client.write_all(&packet(SmpKind::Syn)).await.unwrap();
                client.write_all(&packet(SmpKind::Fin)).await.unwrap();
                let mut fin = [0u8; HEADER_SIZE];
                client.read_exact(&mut fin).await.unwrap();
                let fin = SmpHeader::decode(&mut ReadCursor::new(&fin)).unwrap();
                assert_eq!((fin.kind, fin.session), (SmpKind::Fin, session));
            }
        });
        let mut tasks = JoinSet::new();
        let base = Session::new(51, info, &[]);
        multiplex(Conn::Plain(server), Arc::new(Silent), base, 4096, &mut tasks)
            .await
            .unwrap();
        client.await.unwrap();
        assert!(tasks.len() < 10, "{} tasks", tasks.len());
    }

    /// A response waits for room among the packets to send while the client's data moves the window. The window that the
    /// packets tell never shrinks, whoever gets the room first: clients end the connection when it does.
    #[tokio::test]
    async fn the_window_does_not_shrink() {
        let smp = Arc::new(Mutex::new(SmpSession::accept(&SmpHeader {
            kind: SmpKind::Syn,
            session: 0,
            length: u32::try_from(HEADER_SIZE).unwrap(),
            sequence: 0,
            window: INITIAL_WINDOW,
        })));
        let (frames, mut outgoing) = mpsc::channel(2);
        for _ in 0..2 {
            frames.try_send(Vec::new()).unwrap();
        }
        let (mut session, mux) = tokio::io::duplex(PIPE_SIZE);
        let (from_session, _input) = tokio::io::split(mux);
        let pump = tokio::spawn(pump(
            from_session,
            Arc::clone(&smp),
            Arc::new(Notify::new()),
            frames.clone(),
        ));
        session
            .write_all(&[4, 1, 0, u8::try_from(TDS_HEADER_SIZE).unwrap(), 0, 0, 0, 0])
            .await
            .unwrap();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        // There is room at once for two, and the response only finds out at its next turn.
        for _ in 0..2 {
            outgoing.try_recv().unwrap();
        }
        while !lock(&smp).consumed() {}
        assert!(post(&frames, &smp, SmpSession::ack, &[]).await);
        drop((session, frames));
        let mut sent = Vec::new();
        while let Some(packet) = outgoing.recv().await {
            let header = SmpHeader::decode(&mut ReadCursor::new(&packet[..HEADER_SIZE])).unwrap();
            sent.push((header.kind, header.window));
        }
        pump.await.unwrap();
        assert_eq!(sent.len(), 3, "{sent:?}");
        assert!(sent.is_sorted_by_key(|(_, window)| *window), "{sent:?}");
    }

    #[tokio::test]
    async fn oversized_data_packet_is_refused() {
        // A DATA header announcing 4 GiB, and nothing after it: refused without allocating the announced size.
        let mut header = WriteBuf::new();
        SmpHeader {
            kind: SmpKind::Data,
            session: 0,
            length: u32::MAX,
            sequence: 1,
            window: 4,
        }
        .encode(&mut header);
        let mut input = header.as_slice();
        let error = read_smp_packet(&mut input, 4096).await.unwrap_err();
        assert!(error.to_string().contains("DATA packet"), "{error}");

        // A packet within bounds is read.
        let mut packet = WriteBuf::new();
        SmpHeader {
            kind: SmpKind::Data,
            session: 0,
            length: 0,
            sequence: 1,
            window: 4,
        }
        .encode_with_data(&mut packet, &[1, 2, 3]);
        let mut input = packet.as_slice();
        let (_, data) = read_smp_packet(&mut input, 4096).await.unwrap().unwrap();
        assert_eq!(data, [1, 2, 3]);
    }
}
