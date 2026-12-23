//! An SFTP (version 3) client over the `sftp` subsystem of a session channel.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use ironssh_sftp::extensions::{ExtendedRequest, Limits, StatVfs};
use ironssh_sftp::{
    DEFAULT_READ_LEN, FileAttributes, Hello, NameEntry, OpenFlags, PacketReader, Request, Response, SftpPath,
    StatusCode, packet_type,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};

use crate::{Channel, TokioError, TokioResult};

/// Requests kept in flight by [`SftpClient::read_file`] and [`SftpClient::write_file`].
const PIPELINE: usize = 16;
/// The size of each write of [`SftpClient::write_file`] and [`SftpFile::write_all`].
const WRITE_CHUNK: usize = 32 * 1024;

type ReplySender = oneshot::Sender<TokioResult<Response>>;
type ReplyReceiver = oneshot::Receiver<TokioResult<Response>>;
type PendingMap = Arc<Mutex<Option<HashMap<u32, ReplySender>>>>;

fn protocol_error(reason: impl Into<String>) -> TokioError {
    TokioError::Closed {
        reason: Some(format!("SFTP: {}", reason.into())),
    }
}

fn status_error(code: StatusCode, message: String) -> TokioError {
    TokioError::Sftp { code, message }
}

/// The entries of a `READDIR` answer, without `.` and `..`. One with a slash is not a name: a caller that
/// joins it to a local directory would write out of it; nor is an empty one, which leads to the directory itself again.
fn listed(names: Vec<NameEntry>) -> TokioResult<Vec<NameEntry>> {
    let is_none = |entry: &&NameEntry| entry.filename.is_empty() || entry.filename.as_bytes().contains(&b'/');
    if let Some(entry) = names.iter().find(is_none) {
        return Err(protocol_error(format!("a directory entry named `{}`", entry.filename)));
    }
    Ok(names
        .into_iter()
        .filter(|entry| entry.filename != "." && entry.filename != "..")
        .collect())
}

/// An SFTP session. Clones share it, and requests from any of them run concurrently; the session ends when
/// the last clone and file are dropped.
#[derive(Debug, Clone)]
pub struct SftpClient {
    requests: mpsc::UnboundedSender<(Request, ReplySender)>,
    version: u32,
    extensions: Arc<Vec<(String, String)>>,
}

impl SftpClient {
    /// Starts SFTP on a session channel: asks for the `sftp` subsystem and exchanges versions.
    pub async fn start(mut channel: Channel) -> TokioResult<Self> {
        channel.subsystem("sftp").await?;
        Self::start_on(channel.into_stream()).await
    }

    /// Runs SFTP on a stream whose other end already speaks it: a channel running `sftp-server`, or any
    /// byte stream (such as an in-memory pipe to a test server).
    pub async fn start_on<S>(mut stream: S) -> TokioResult<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        stream
            .write_all(&encode(Hello::init().encode_packet(packet_type::INIT))?)
            .await?;
        stream.flush().await?;
        let mut reader = PacketReader::new();
        let mut buf = vec![0u8; 64 * 1024];
        let hello = loop {
            if let Some(packet) = reader.next_packet().map_err(|e| protocol_error(e.to_string()))? {
                break Hello::decode_packet(&packet, packet_type::VERSION)
                    .map_err(|e| protocol_error(e.to_string()))?;
            }
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err(protocol_error("the server closed the subsystem before its version"));
            }
            reader.push(&buf[..n]);
        };
        if hello.version < 3 {
            return Err(protocol_error(format!("unsupported version {}", hello.version)));
        }

        let pending: PendingMap = Arc::new(Mutex::new(Some(HashMap::new())));
        let (requests, receiver) = mpsc::unbounded_channel();
        let (read_half, write_half) = tokio::io::split(stream);
        tokio::spawn(write_loop(write_half, receiver, Arc::clone(&pending)));
        tokio::spawn(read_loop(read_half, reader, buf, pending, requests.downgrade()));
        Ok(Self {
            requests,
            version: hello.version,
            extensions: Arc::new(hello.extensions),
        })
    }

    /// The version the server announced (3 or more; the client speaks 3).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The extensions the server announced, such as `posix-rename@openssh.com`.
    pub fn extensions(&self) -> &[(String, String)] {
        &self.extensions
    }

    /// Whether the server announced the extension `name` (such as `posix-rename@openssh.com`).
    pub fn has_extension(&self, name: &str) -> bool {
        self.extensions.iter().any(|(announced, _)| announced == name)
    }

    /// Sends an extended request the server announced; a missing extension fails with
    /// [`StatusCode::OP_UNSUPPORTED`] without a round trip.
    async fn call_extended(&self, request: &ExtendedRequest) -> TokioResult<Response> {
        if !self.has_extension(request.name()) {
            return Err(status_error(
                StatusCode::OP_UNSUPPORTED,
                format!("the server does not announce {}", request.name()),
            ));
        }
        let request = request.to_request().map_err(|e| protocol_error(e.to_string()))?;
        self.call(request).await
    }

    async fn call_extended_reply(&self, request: &ExtendedRequest) -> TokioResult<Vec<u8>> {
        match self.call_extended(request).await? {
            Response::ExtendedReply(data) => Ok(data),
            other => Err(unexpected(other)),
        }
    }

    async fn call_extended_name(&self, request: &ExtendedRequest) -> TokioResult<SftpPath> {
        match self.call_extended(request).await? {
            Response::Name(mut names) if names.len() == 1 => Ok(names.remove(0).filename),
            other => Err(unexpected(other)),
        }
    }

    /// Renames `from` to `to`, replacing `to` if it exists (`posix-rename@openssh.com`).
    pub async fn posix_rename(&self, from: impl AsRef<[u8]>, to: impl AsRef<[u8]>) -> TokioResult<()> {
        expect_ok(
            self.call_extended(&ExtendedRequest::PosixRename {
                from: from.as_ref().into(),
                to: to.as_ref().into(),
            })
            .await?,
        )
    }

    /// Creates the hard link `new` to `existing` (`hardlink@openssh.com`).
    pub async fn hardlink(&self, existing: impl AsRef<[u8]>, new: impl AsRef<[u8]>) -> TokioResult<()> {
        expect_ok(
            self.call_extended(&ExtendedRequest::Hardlink {
                existing: existing.as_ref().into(),
                new: new.as_ref().into(),
            })
            .await?,
        )
    }

    /// Sets attributes without following a final symbolic link (`lsetstat@openssh.com`).
    pub async fn lsetstat(&self, path: impl AsRef<[u8]>, attrs: FileAttributes) -> TokioResult<()> {
        expect_ok(
            self.call_extended(&ExtendedRequest::Lsetstat {
                path: path.as_ref().into(),
                attrs,
            })
            .await?,
        )
    }

    /// Statistics of the file system holding `path` (`statvfs@openssh.com`).
    pub async fn statvfs(&self, path: impl AsRef<[u8]>) -> TokioResult<StatVfs> {
        let data = self
            .call_extended_reply(&ExtendedRequest::Statvfs {
                path: path.as_ref().into(),
            })
            .await?;
        StatVfs::decode(&data).map_err(|e| protocol_error(e.to_string()))
    }

    /// The server's packet, read, write and handle limits (`limits@openssh.com`).
    pub async fn limits(&self) -> TokioResult<Limits> {
        let data = self.call_extended_reply(&ExtendedRequest::Limits).await?;
        Limits::decode(&data).map_err(|e| protocol_error(e.to_string()))
    }

    /// The canonical form of `path`, with `~` and `~user` expanded (`expand-path@openssh.com`).
    pub async fn expand_path(&self, path: impl AsRef<[u8]>) -> TokioResult<SftpPath> {
        self.call_extended_name(&ExtendedRequest::ExpandPath {
            path: path.as_ref().into(),
        })
        .await
    }

    /// The home directory of the account `user` (`home-directory`).
    pub async fn home_directory(&self, user: &str) -> TokioResult<SftpPath> {
        self.call_extended_name(&ExtendedRequest::HomeDirectory { user: user.to_owned() })
            .await
    }

    /// Copies `length` bytes (0: to the end) of `from` at `from_offset` to `to` at `to_offset`, on the server
    /// (`copy-data`): the data does not cross the network. The files may be the same if the ranges do not
    /// overlap.
    pub async fn copy_data(
        &self,
        from: &SftpFile,
        from_offset: u64,
        length: u64,
        to: &SftpFile,
        to_offset: u64,
    ) -> TokioResult<()> {
        expect_ok(
            self.call_extended(&ExtendedRequest::CopyData {
                from: from.handle.clone(),
                from_offset,
                length,
                to: to.handle.clone(),
                to_offset,
            })
            .await?,
        )
    }

    /// Queues a request; the reply comes on the receiver.
    fn send(&self, request: Request) -> ReplyReceiver {
        let (reply, receiver) = oneshot::channel();
        // A closed session drops the sender, which the receiver reports as closed.
        let _ = self.requests.send((request, reply));
        receiver
    }

    async fn call(&self, request: Request) -> TokioResult<Response> {
        wait(self.send(request)).await
    }

    async fn call_status(&self, request: Request) -> TokioResult<()> {
        expect_ok(self.call(request).await?)
    }

    async fn call_attrs(&self, request: Request) -> TokioResult<FileAttributes> {
        match self.call(request).await? {
            Response::Attrs(attrs) => Ok(attrs),
            other => Err(unexpected(other)),
        }
    }

    async fn call_handle(&self, request: Request) -> TokioResult<Vec<u8>> {
        let mut opening = Opening {
            client: self,
            receiver: self.send(request),
        };
        match (&mut opening.receiver).await.map_err(|_| TokioError::closed())?? {
            Response::Handle(handle) => Ok(handle),
            other => Err(unexpected(other)),
        }
    }

    async fn call_single_name(&self, request: Request) -> TokioResult<SftpPath> {
        match self.call(request).await? {
            Response::Name(mut names) if names.len() == 1 => Ok(names.remove(0).filename),
            other => Err(unexpected(other)),
        }
    }

    /// The canonical absolute form of `path` (`.` gives the working directory).
    pub async fn realpath(&self, path: impl AsRef<[u8]>) -> TokioResult<SftpPath> {
        self.call_single_name(Request::Realpath {
            path: path.as_ref().into(),
        })
        .await
    }

    /// The attributes of `path`, following symbolic links.
    pub async fn stat(&self, path: impl AsRef<[u8]>) -> TokioResult<FileAttributes> {
        self.call_attrs(Request::Stat {
            path: path.as_ref().into(),
        })
        .await
    }

    /// The attributes of `path` itself, even if it is a symbolic link.
    pub async fn lstat(&self, path: impl AsRef<[u8]>) -> TokioResult<FileAttributes> {
        self.call_attrs(Request::Lstat {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Changes the attributes of `path` (only the fields that are set).
    pub async fn setstat(&self, path: impl AsRef<[u8]>, attrs: FileAttributes) -> TokioResult<()> {
        self.call_status(Request::Setstat {
            path: path.as_ref().into(),
            attrs,
        })
        .await
    }

    /// The entries of a directory, without `.` and `..`.
    pub async fn read_dir(&self, path: impl AsRef<[u8]>) -> TokioResult<Vec<NameEntry>> {
        // As a file, so that the handle is closed if this call is dropped half-way.
        let directory = SftpFile {
            handle: self
                .call_handle(Request::Opendir {
                    path: path.as_ref().into(),
                })
                .await?,
            client: self.clone(),
            closed: false,
        };
        let mut entries = Vec::new();
        let result = loop {
            let request = Request::Readdir {
                handle: directory.handle.clone(),
            };
            match self.call(request).await {
                // Some servers end with an answer without names rather than `EOF`.
                Ok(Response::Name(names)) if names.is_empty() => break Ok(()),
                Ok(Response::Name(names)) => match listed(names) {
                    Ok(names) => entries.extend(names),
                    Err(e) => break Err(e),
                },
                Ok(Response::Status {
                    code: StatusCode::EOF, ..
                }) => break Ok(()),
                Ok(other) => break Err(unexpected(other)),
                Err(e) => break Err(e),
            }
        };
        let closed = directory.close().await;
        result.and(closed)?;
        Ok(entries)
    }

    pub async fn mkdir(&self, path: impl AsRef<[u8]>) -> TokioResult<()> {
        self.call_status(Request::Mkdir {
            path: path.as_ref().into(),
            attrs: FileAttributes::default(),
        })
        .await
    }

    pub async fn rmdir(&self, path: impl AsRef<[u8]>) -> TokioResult<()> {
        self.call_status(Request::Rmdir {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Removes a file.
    pub async fn remove(&self, path: impl AsRef<[u8]>) -> TokioResult<()> {
        self.call_status(Request::Remove {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Renames `from` to `to`; version 3 servers refuse if `to` exists.
    pub async fn rename(&self, from: impl AsRef<[u8]>, to: impl AsRef<[u8]>) -> TokioResult<()> {
        self.call_status(Request::Rename {
            from: from.as_ref().into(),
            to: to.as_ref().into(),
        })
        .await
    }

    /// The target of a symbolic link.
    pub async fn readlink(&self, path: impl AsRef<[u8]>) -> TokioResult<SftpPath> {
        self.call_single_name(Request::Readlink {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Creates the symbolic link `link` pointing to `target`.
    pub async fn symlink(&self, link: impl AsRef<[u8]>, target: impl AsRef<[u8]>) -> TokioResult<()> {
        self.call_status(Request::Symlink {
            link: link.as_ref().into(),
            target: target.as_ref().into(),
        })
        .await
    }

    /// Opens a file.
    pub async fn open(&self, path: impl AsRef<[u8]>, flags: OpenFlags) -> TokioResult<SftpFile> {
        let handle = self
            .call_handle(Request::Open {
                path: path.as_ref().into(),
                flags,
                attrs: FileAttributes::default(),
            })
            .await?;
        Ok(SftpFile {
            client: self.clone(),
            handle,
            closed: false,
        })
    }

    /// Reads a whole file, with several reads in flight.
    pub async fn read_file(&self, path: impl AsRef<[u8]>) -> TokioResult<Vec<u8>> {
        let file = self.open(path, OpenFlags::READ).await?;
        let result = file.read_to_end().await;
        let closed = file.close().await;
        let data = result?;
        closed?;
        Ok(data)
    }

    /// Creates or truncates a file and writes `data` to it, with several writes in flight.
    pub async fn write_file(&self, path: impl AsRef<[u8]>, data: &[u8]) -> TokioResult<()> {
        let file = self
            .open(path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
            .await?;
        let result = file.write_all(0, data).await;
        let closed = file.close().await;
        result?;
        closed
    }
}

/// A request for a handle. The call may be dropped with the answer on its way to it: nobody else would close the handle.
struct Opening<'a> {
    client: &'a SftpClient,
    receiver: ReplyReceiver,
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        // From here on the session learns that nobody takes the answer, and closes the handle itself.
        self.receiver.close();
        if let Ok(Ok(Response::Handle(handle))) = self.receiver.try_recv() {
            drop(self.client.send(Request::Close { handle }));
        }
    }
}

/// An open file of an [`SftpClient`]. Dropping it closes it without waiting for the answer.
#[derive(Debug)]
pub struct SftpFile {
    client: SftpClient,
    handle: Vec<u8>,
    closed: bool,
}

impl SftpFile {
    /// Reads up to `len` bytes at `offset`; `None` at the end of the file. Servers may return less than asked.
    pub async fn read(&self, offset: u64, len: u32) -> TokioResult<Option<Vec<u8>>> {
        let data = data_or_eof(
            self.client
                .call(Request::Read {
                    handle: self.handle.clone(),
                    offset,
                    len,
                })
                .await?,
        )?;
        // The caller asked for a part of a certain size: it may copy it to a buffer, or read on until the end.
        match &data {
            Some(data) if !u32::try_from(data.len()).is_ok_and(|got| got <= len) => {
                Err(protocol_error("a read returned more than asked"))
            }
            Some(data) if data.is_empty() && len != 0 => Err(protocol_error("a read returned no data and no EOF")),
            _ => Ok(data),
        }
    }

    /// Reads from the start to the end of the file, keeping several reads in flight. A short read is
    /// completed with a read of the rest before the reads queued after it are used.
    pub async fn read_to_end(&self) -> TokioResult<Vec<u8>> {
        let mut data = Vec::new();
        let mut next = 0u64;
        let mut in_flight = VecDeque::new();
        let read = |offset: u64, len: u32| {
            let receiver = self.client.send(Request::Read {
                handle: self.handle.clone(),
                offset,
                len,
            });
            (offset, len, receiver)
        };
        for _ in 0..PIPELINE {
            in_flight.push_back(read(next, DEFAULT_READ_LEN));
            next += u64::from(DEFAULT_READ_LEN);
        }
        while let Some((offset, len, receiver)) = in_flight.pop_front() {
            let Some(chunk) = data_or_eof(wait(receiver).await?)? else {
                // The end of the file: the reads queued after this one are past it.
                break;
            };
            let got = u32::try_from(chunk.len()).map_err(|_| protocol_error("a read returned too much"))?;
            if got > len {
                return Err(protocol_error("a read returned more than asked"));
            }
            // Asking again at the same offset would loop forever.
            if got == 0 {
                return Err(protocol_error("a read returned no data and no EOF"));
            }
            data.extend_from_slice(&chunk);
            if got < len {
                in_flight.push_front(read(offset + u64::from(got), len - got));
            } else {
                in_flight.push_back(read(next, DEFAULT_READ_LEN));
                next += u64::from(DEFAULT_READ_LEN);
            }
        }
        // Wait for the reads still in flight, so their replies do not outlive the handle.
        for (_, _, receiver) in in_flight {
            let _ = receiver.await;
        }
        Ok(data)
    }

    /// Writes `data` at `offset`, in one request (keep it under 32 KiB for every server).
    pub async fn write(&self, offset: u64, data: &[u8]) -> TokioResult<()> {
        self.client
            .call_status(Request::Write {
                handle: self.handle.clone(),
                offset,
                data: data.to_vec(),
            })
            .await
    }

    /// Writes all of `data` from `offset`, in 32 KiB pieces with several in flight.
    pub async fn write_all(&self, offset: u64, data: &[u8]) -> TokioResult<()> {
        // Checked first, so that nothing is written.
        let len = u64::try_from(data.len()).map_err(|_| protocol_error("offset overflow"))?;
        if offset.checked_add(len).is_none() {
            return Err(protocol_error("offset overflow"));
        }
        let mut in_flight = VecDeque::new();
        let mut result = Ok(());
        for (i, chunk) in data.chunks(WRITE_CHUNK).enumerate() {
            let position = offset + u64::try_from(i * WRITE_CHUNK).map_err(|_| protocol_error("offset overflow"))?;
            in_flight.push_back(self.client.send(Request::Write {
                handle: self.handle.clone(),
                offset: position,
                data: chunk.to_vec(),
            }));
            if in_flight.len() >= PIPELINE
                && let Some(receiver) = in_flight.pop_front()
            {
                result = result.and(wait(receiver).await.and_then(expect_ok));
                // A full disk, say: the rest would fail one by one.
                if result.is_err() {
                    break;
                }
            }
        }
        for receiver in in_flight {
            result = result.and(wait(receiver).await.and_then(expect_ok));
        }
        result
    }

    /// Flushes the file to storage on the server (`fsync@openssh.com`).
    pub async fn fsync(&self) -> TokioResult<()> {
        expect_ok(
            self.client
                .call_extended(&ExtendedRequest::Fsync {
                    handle: self.handle.clone(),
                })
                .await?,
        )
    }

    /// Statistics of the file system holding the file (`fstatvfs@openssh.com`).
    pub async fn statvfs(&self) -> TokioResult<StatVfs> {
        let data = self
            .client
            .call_extended_reply(&ExtendedRequest::Fstatvfs {
                handle: self.handle.clone(),
            })
            .await?;
        StatVfs::decode(&data).map_err(|e| protocol_error(e.to_string()))
    }

    /// The file's attributes.
    pub async fn stat(&self) -> TokioResult<FileAttributes> {
        self.client
            .call_attrs(Request::Fstat {
                handle: self.handle.clone(),
            })
            .await
    }

    /// Closes the file and waits for the server's answer.
    pub async fn close(mut self) -> TokioResult<()> {
        self.closed = true;
        self.client
            .call_status(Request::Close {
                handle: core::mem::take(&mut self.handle),
            })
            .await
    }
}

impl Drop for SftpFile {
    fn drop(&mut self) {
        if !self.closed {
            drop(self.client.send(Request::Close {
                handle: core::mem::take(&mut self.handle),
            }));
        }
    }
}

fn encode(packet: ironssh_sftp::EncodeResult<Vec<u8>>) -> TokioResult<Vec<u8>> {
    packet.map_err(|e| protocol_error(e.to_string()))
}

async fn wait(receiver: ReplyReceiver) -> TokioResult<Response> {
    receiver.await.map_err(|_| TokioError::closed())?
}

fn expect_ok(response: Response) -> TokioResult<()> {
    match response {
        Response::Status {
            code: StatusCode::OK, ..
        } => Ok(()),
        other => Err(unexpected(other)),
    }
}

fn data_or_eof(response: Response) -> TokioResult<Option<Vec<u8>>> {
    match response {
        Response::Data(data) => Ok(Some(data)),
        Response::Status {
            code: StatusCode::EOF, ..
        } => Ok(None),
        other => Err(unexpected(other)),
    }
}

/// A status is the server's error; anything else is a protocol error.
fn unexpected(response: Response) -> TokioError {
    match response {
        Response::Status { code, message, .. } => status_error(code, message),
        other => protocol_error(format!("unexpected response {other:?}")),
    }
}

/// Sends the requests, registering each reply before its request leaves.
async fn write_loop<S: AsyncWrite>(
    mut writer: tokio::io::WriteHalf<S>,
    mut requests: mpsc::UnboundedReceiver<(Request, ReplySender)>,
    pending: PendingMap,
) {
    let mut next_id = 0u32;
    while let Some((request, reply)) = requests.recv().await {
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        let packet = match encode(request.encode_packet(id)) {
            Ok(packet) => packet,
            Err(e) => {
                let _ = reply.send(Err(e));
                continue;
            }
        };
        {
            let mut guard = pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(map) = guard.as_mut() else {
                // The read side ended: the session is over.
                let _ = reply.send(Err(TokioError::closed()));
                continue;
            };
            map.insert(id, reply);
        }
        if writer.write_all(&packet).await.is_err() {
            break;
        }
        // A buffered stream would keep the last request to itself.
        if requests.is_empty() && writer.flush().await.is_err() {
            break;
        }
    }
    // Every handle is gone (or the stream failed): send EOF, which ends the server's subsystem.
    let _ = writer.shutdown().await;
}

/// Reads the replies and hands each to its request; when the stream ends, fails whatever is still waiting.
async fn read_loop<S: AsyncRead>(
    mut reader_half: tokio::io::ReadHalf<S>,
    mut reader: PacketReader,
    mut buf: Vec<u8>,
    pending: PendingMap,
    requests: mpsc::WeakUnboundedSender<(Request, ReplySender)>,
) {
    let reason = 'outer: loop {
        loop {
            match reader.next_packet() {
                Ok(Some(packet)) => match Response::decode_packet(&packet) {
                    Ok((id, response)) => {
                        let reply = pending
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_mut()
                            .and_then(|map| map.remove(&id));
                        match reply {
                            Some(reply) => {
                                // The caller gave up on an `open`: nobody else would close the handle.
                                if let Err(Ok(Response::Handle(handle))) = reply.send(Ok(response))
                                    && let Some(requests) = requests.upgrade()
                                {
                                    let (ignored, _) = oneshot::channel();
                                    let _ = requests.send((Request::Close { handle }, ignored));
                                }
                            }
                            None => break 'outer format!("a reply to unknown request {id}"),
                        }
                    }
                    Err(e) => break 'outer e.to_string(),
                },
                Ok(None) => break,
                Err(e) => break 'outer e.to_string(),
            }
        }
        match reader_half.read(&mut buf).await {
            Ok(0) => break "the server ended the subsystem".to_owned(),
            Ok(n) => reader.push(&buf[..n]),
            Err(e) => break e.to_string(),
        }
    };
    let waiting = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or_default();
    for (_, reply) in waiting {
        let _ = reply.send(Err(protocol_error(reason.clone())));
    }
}
