//! An SFTP (version 3) client over the `sftp` subsystem of a session channel.
//!
//! Without a task of its own, the client answers its own calls: each call takes the session, sends its
//! requests and reads the channel until its replies arrive. Calls from clones therefore run one after the
//! other, while [`SftpFile::read_to_end`] and [`SftpFile::write_all`] keep several requests in flight.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as SyncMutex, PoisonError};

use futures_util::lock::Mutex;
use ironssh_sftp::{
    DEFAULT_READ_LEN, FileAttributes, Hello, NameEntry, OpenFlags, PacketReader, Request, Response, SftpPath,
    StatusCode, packet_type,
};

use crate::{Channel, ChannelEvent, Error, Result};

/// Requests kept in flight by whole-file reads and writes.
const PIPELINE: usize = 16;
/// The size of each write of [`SftpFile::write_all`].
const WRITE_CHUNK: usize = 32 * 1024;

fn protocol_error(reason: impl Into<String>) -> Error {
    Error::Closed {
        reason: Some(format!("SFTP: {}", reason.into())),
    }
}

/// A status is the server's error; anything else is a protocol error.
fn unexpected(response: Response) -> Error {
    match response {
        Response::Status { code, message, .. } => Error::Sftp { code, message },
        other => protocol_error(format!("unexpected {}", other.name())),
    }
}

fn expect_ok(response: Response) -> Result<()> {
    match response {
        Response::Status {
            code: StatusCode::OK, ..
        } => Ok(()),
        other => Err(unexpected(other)),
    }
}

fn data_or_eof(response: Response) -> Result<Option<Vec<u8>>> {
    match response {
        Response::Data(data) => Ok(Some(data)),
        Response::Status {
            code: StatusCode::EOF, ..
        } => Ok(None),
        other => Err(unexpected(other)),
    }
}

/// The entries of a `READDIR` answer, without `.` and `..`. One with a slash is not a name: a caller that
/// joins it to a local directory would write out of it; nor is an empty one, which leads to the directory itself again.
fn listed(names: Vec<NameEntry>) -> Result<Vec<NameEntry>> {
    let is_none = |entry: &&NameEntry| entry.filename.is_empty() || entry.filename.as_bytes().contains(&b'/');
    if let Some(entry) = names.iter().find(is_none) {
        return Err(protocol_error(format!("a directory entry named `{}`", entry.filename)));
    }
    Ok(names
        .into_iter()
        .filter(|entry| entry.filename != "." && entry.filename != "..")
        .collect())
}

struct Session {
    channel: Channel,
    reader: PacketReader,
    next_id: u32,
    /// Replies read while waiting for another.
    replies: HashMap<u32, Response>,
    /// Requests sent by the call under way whose reply did not come yet.
    outstanding: HashSet<u32>,
    /// Requests whose reply nobody waits for (closes from `Drop`, and those of calls given up).
    ignored: HashSet<u32>,
    /// Handles that came for an `open` given up: closed before the next call.
    stray: Vec<Vec<u8>>,
}

impl Session {
    async fn send(&mut self, request: &Request) -> Result<u32> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let packet = request.encode_packet(id).map_err(|e| protocol_error(e.to_string()))?;
        // Before the wait: a call given up there has sent its request all the same.
        self.outstanding.insert(id);
        self.channel.write(&packet).await?;
        Ok(id)
    }

    /// Takes over what a call given up half-way left: its replies are dropped, now or when they come.
    fn settle(&mut self) {
        self.ignored.extend(self.outstanding.drain());
        for (_, response) in self.replies.drain() {
            if let Response::Handle(handle) = response {
                self.stray.push(handle);
            }
        }
    }

    /// Reads the channel until the reply to `id` is in.
    async fn wait(&mut self, id: u32) -> Result<Response> {
        loop {
            if let Some(response) = self.replies.remove(&id) {
                return Ok(response);
            }
            if let Some(packet) = self.reader.next_packet().map_err(|e| protocol_error(e.to_string()))? {
                let (reply_id, response) =
                    Response::decode_packet(&packet).map_err(|e| protocol_error(e.to_string()))?;
                if self.outstanding.remove(&reply_id) {
                    self.replies.insert(reply_id, response);
                } else if !self.ignored.remove(&reply_id) {
                    return Err(protocol_error(format!("a reply to unknown request {reply_id}")));
                } else if let Response::Handle(handle) = response {
                    self.stray.push(handle);
                }
                continue;
            }
            match self.channel.next_event().await {
                Some(ChannelEvent::Data(data)) => self.reader.push(&data),
                Some(ChannelEvent::Eof | ChannelEvent::Closed) | None => {
                    return Err(protocol_error("the server ended the subsystem"));
                }
                Some(_) => {}
            }
        }
    }

    /// Drops the reply to `id`, whether it came already or comes later.
    fn forget(&mut self, id: u32) {
        if self.replies.remove(&id).is_none() && self.outstanding.remove(&id) {
            self.ignored.insert(id);
        }
    }

    async fn call(&mut self, request: &Request) -> Result<Response> {
        let id = self.send(request).await?;
        self.wait(id).await
    }
}

struct Shared {
    session: Mutex<Session>,
    /// Handles to close, from dropped files: closed before the next call.
    to_close: SyncMutex<Vec<Vec<u8>>>,
}

/// An SFTP session. Clones share it; the session ends when the last clone and file are dropped.
#[derive(Clone)]
pub struct SftpClient {
    shared: Arc<Shared>,
    version: u32,
    extensions: Arc<Vec<(String, String)>>,
}

impl core::fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SftpClient")
            .field("version", &self.version)
            .field("extensions", &self.extensions)
            .finish_non_exhaustive()
    }
}

impl SftpClient {
    /// Starts SFTP on a session channel: asks for the `sftp` subsystem and exchanges versions.
    pub async fn start(mut channel: Channel) -> Result<Self> {
        channel.subsystem("sftp").await?;
        let init = Hello::init()
            .encode_packet(packet_type::INIT)
            .map_err(|e| protocol_error(e.to_string()))?;
        channel.write(&init).await?;
        let mut reader = PacketReader::new();
        let hello = loop {
            if let Some(packet) = reader.next_packet().map_err(|e| protocol_error(e.to_string()))? {
                break Hello::decode_packet(&packet, packet_type::VERSION)
                    .map_err(|e| protocol_error(e.to_string()))?;
            }
            match channel.next_event().await {
                Some(ChannelEvent::Data(data)) => reader.push(&data),
                Some(ChannelEvent::Eof | ChannelEvent::Closed) | None => {
                    return Err(protocol_error("the server closed the subsystem before its version"));
                }
                Some(_) => {}
            }
        };
        if hello.version < 3 {
            return Err(protocol_error(format!("unsupported version {}", hello.version)));
        }
        Ok(Self {
            shared: Arc::new(Shared {
                session: Mutex::new(Session {
                    channel,
                    reader,
                    next_id: 0,
                    replies: HashMap::new(),
                    outstanding: HashSet::new(),
                    ignored: HashSet::new(),
                    stray: Vec::new(),
                }),
                to_close: SyncMutex::new(Vec::new()),
            }),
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

    /// Takes the session, after sending the closes of dropped files.
    async fn session(&self) -> Result<futures_util::lock::MutexGuard<'_, Session>> {
        let mut session = self.shared.session.lock().await;
        session.settle();
        let dropped = core::mem::take(&mut *self.shared.to_close.lock().unwrap_or_else(PoisonError::into_inner));
        session.stray.extend(dropped);
        // One at a time: if this call is given up, the next one closes the rest.
        while let Some(handle) = session.stray.pop() {
            let id = session.send(&Request::Close { handle }).await?;
            session.forget(id);
        }
        Ok(session)
    }

    async fn call(&self, request: Request) -> Result<Response> {
        self.session().await?.call(&request).await
    }

    async fn call_status(&self, request: Request) -> Result<()> {
        expect_ok(self.call(request).await?)
    }

    async fn call_handle(&self, request: Request) -> Result<Vec<u8>> {
        match self.call(request).await? {
            Response::Handle(handle) => Ok(handle),
            other => Err(unexpected(other)),
        }
    }

    async fn call_attrs(&self, request: Request) -> Result<FileAttributes> {
        match self.call(request).await? {
            Response::Attrs(attrs) => Ok(attrs),
            other => Err(unexpected(other)),
        }
    }

    async fn call_single_name(&self, request: Request) -> Result<SftpPath> {
        match self.call(request).await? {
            Response::Name(mut names) if names.len() == 1 => Ok(names.remove(0).filename),
            other => Err(unexpected(other)),
        }
    }

    /// The canonical absolute form of `path` (`.` gives the working directory).
    pub async fn realpath(&self, path: impl AsRef<[u8]>) -> Result<SftpPath> {
        self.call_single_name(Request::Realpath {
            path: path.as_ref().into(),
        })
        .await
    }

    /// The attributes of `path`, following symbolic links.
    pub async fn stat(&self, path: impl AsRef<[u8]>) -> Result<FileAttributes> {
        self.call_attrs(Request::Stat {
            path: path.as_ref().into(),
        })
        .await
    }

    /// The attributes of `path` itself, even if it is a symbolic link.
    pub async fn lstat(&self, path: impl AsRef<[u8]>) -> Result<FileAttributes> {
        self.call_attrs(Request::Lstat {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Changes the attributes of `path` (only the fields that are set).
    pub async fn setstat(&self, path: impl AsRef<[u8]>, attrs: FileAttributes) -> Result<()> {
        self.call_status(Request::Setstat {
            path: path.as_ref().into(),
            attrs,
        })
        .await
    }

    /// The entries of a directory, without `.` and `..`.
    pub async fn read_dir(&self, path: impl AsRef<[u8]>) -> Result<Vec<NameEntry>> {
        let mut session = self.session().await?;
        // As a file, so that the handle is closed if this call is dropped half-way.
        let mut directory = match session
            .call(&Request::Opendir {
                path: path.as_ref().into(),
            })
            .await?
        {
            Response::Handle(handle) => SftpFile {
                client: self.clone(),
                handle,
                closed: false,
            },
            other => return Err(unexpected(other)),
        };
        let mut entries = Vec::new();
        let result = loop {
            let request = Request::Readdir {
                handle: directory.handle.clone(),
            };
            match session.call(&request).await {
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
        directory.closed = true;
        let handle = core::mem::take(&mut directory.handle);
        let closed = match session.call(&Request::Close { handle }).await {
            Ok(response) => expect_ok(response),
            Err(e) => Err(e),
        };
        result.and(closed)?;
        Ok(entries)
    }

    pub async fn mkdir(&self, path: impl AsRef<[u8]>) -> Result<()> {
        self.call_status(Request::Mkdir {
            path: path.as_ref().into(),
            attrs: FileAttributes::default(),
        })
        .await
    }

    pub async fn rmdir(&self, path: impl AsRef<[u8]>) -> Result<()> {
        self.call_status(Request::Rmdir {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Removes a file.
    pub async fn remove(&self, path: impl AsRef<[u8]>) -> Result<()> {
        self.call_status(Request::Remove {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Renames `from` to `to`; version 3 servers refuse if `to` exists.
    pub async fn rename(&self, from: impl AsRef<[u8]>, to: impl AsRef<[u8]>) -> Result<()> {
        self.call_status(Request::Rename {
            from: from.as_ref().into(),
            to: to.as_ref().into(),
        })
        .await
    }

    /// The target of a symbolic link.
    pub async fn readlink(&self, path: impl AsRef<[u8]>) -> Result<SftpPath> {
        self.call_single_name(Request::Readlink {
            path: path.as_ref().into(),
        })
        .await
    }

    /// Creates the symbolic link `link` pointing to `target`.
    pub async fn symlink(&self, link: impl AsRef<[u8]>, target: impl AsRef<[u8]>) -> Result<()> {
        self.call_status(Request::Symlink {
            link: link.as_ref().into(),
            target: target.as_ref().into(),
        })
        .await
    }

    /// Opens a file.
    pub async fn open(&self, path: impl AsRef<[u8]>, flags: OpenFlags) -> Result<SftpFile> {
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
    pub async fn read_file(&self, path: impl AsRef<[u8]>) -> Result<Vec<u8>> {
        let file = self.open(path, OpenFlags::READ).await?;
        let result = file.read_to_end().await;
        let closed = file.close().await;
        let data = result?;
        closed?;
        Ok(data)
    }

    /// Creates or truncates a file and writes `data` to it, with several writes in flight.
    pub async fn write_file(&self, path: impl AsRef<[u8]>, data: &[u8]) -> Result<()> {
        let file = self
            .open(path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
            .await?;
        let result = file.write_all(0, data).await;
        let closed = file.close().await;
        result?;
        closed
    }
}

/// An open file of an [`SftpClient`]. Dropping it closes it with the session's next call.
#[derive(Debug)]
pub struct SftpFile {
    client: SftpClient,
    handle: Vec<u8>,
    closed: bool,
}

impl SftpFile {
    /// Reads up to `len` bytes at `offset`; `None` at the end of the file. Servers may return less than asked.
    pub async fn read(&self, offset: u64, len: u32) -> Result<Option<Vec<u8>>> {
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
    pub async fn read_to_end(&self) -> Result<Vec<u8>> {
        let mut session = self.client.session().await?;
        let mut data = Vec::new();
        let mut next = 0u64;
        let mut in_flight = VecDeque::new();
        for _ in 0..PIPELINE {
            let request = Request::Read {
                handle: self.handle.clone(),
                offset: next,
                len: DEFAULT_READ_LEN,
            };
            in_flight.push_back((next, DEFAULT_READ_LEN, session.send(&request).await?));
            next += u64::from(DEFAULT_READ_LEN);
        }
        let mut result = Ok(());
        while let Some((offset, len, id)) = in_flight.pop_front() {
            let chunk = match session.wait(id).await.and_then(data_or_eof) {
                Ok(Some(chunk)) => chunk,
                // The end of the file: the reads queued after this one are past it.
                Ok(None) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            let got = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            if got > len {
                result = Err(protocol_error("a read returned more than asked"));
                break;
            }
            // Asking again at the same offset would loop forever.
            if got == 0 {
                result = Err(protocol_error("a read returned no data and no EOF"));
                break;
            }
            data.extend_from_slice(&chunk);
            if got < len {
                // A short read: the rest of this range comes next.
                let (offset, len) = (offset + u64::from(got), len - got);
                let request = Request::Read {
                    handle: self.handle.clone(),
                    offset,
                    len,
                };
                in_flight.push_front((offset, len, session.send(&request).await?));
            } else {
                let request = Request::Read {
                    handle: self.handle.clone(),
                    offset: next,
                    len: DEFAULT_READ_LEN,
                };
                in_flight.push_back((next, DEFAULT_READ_LEN, session.send(&request).await?));
                next += u64::from(DEFAULT_READ_LEN);
            }
        }
        // The replies still due are past the end.
        for (_, _, id) in in_flight {
            session.forget(id);
        }
        result.map(|()| data)
    }

    /// Writes `data` at `offset` in one request.
    pub async fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.client
            .call_status(Request::Write {
                handle: self.handle.clone(),
                offset,
                data: data.to_vec(),
            })
            .await
    }

    /// Writes `data` at `offset` in pieces, keeping several writes in flight.
    pub async fn write_all(&self, offset: u64, data: &[u8]) -> Result<()> {
        // Checked first, so that nothing is written.
        if offset.checked_add(data.len() as u64).is_none() {
            return Err(protocol_error("offset overflow"));
        }
        let mut session = self.client.session().await?;
        let mut in_flight = VecDeque::new();
        let mut position = offset;
        let mut result = Ok(());
        for chunk in data.chunks(WRITE_CHUNK) {
            if in_flight.len() == PIPELINE
                && let Some(id) = in_flight.pop_front()
                && let Err(e) = session.wait(id).await.and_then(expect_ok)
            {
                result = Err(e);
                break;
            }
            let request = Request::Write {
                handle: self.handle.clone(),
                offset: position,
                data: chunk.to_vec(),
            };
            in_flight.push_back(session.send(&request).await?);
            position += chunk.len() as u64;
        }
        while let Some(id) = in_flight.pop_front() {
            if result.is_err() {
                session.forget(id);
            } else if let Err(e) = session.wait(id).await.and_then(expect_ok) {
                result = Err(e);
            }
        }
        result
    }

    /// The file's attributes.
    pub async fn stat(&self) -> Result<FileAttributes> {
        self.client
            .call_attrs(Request::Fstat {
                handle: self.handle.clone(),
            })
            .await
    }

    /// Closes the file and waits for the server's answer.
    pub async fn close(mut self) -> Result<()> {
        let mut session = self.client.session().await?;
        // Not before: given up while another call has the session, the drop leaves the handle for the next one to close.
        self.closed = true;
        let handle = core::mem::take(&mut self.handle);
        expect_ok(session.call(&Request::Close { handle }).await?)
    }
}

impl Drop for SftpFile {
    fn drop(&mut self) {
        if !self.closed {
            self.client
                .shared
                .to_close
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(core::mem::take(&mut self.handle));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer of the wrong type ended up whole in the error, with the data of a file in it.
    #[test]
    fn an_unexpected_answer_is_not_shown() {
        let error = unexpected(Response::Data(b"hunter2".to_vec())).to_string();
        assert!(error.contains("SSH_FXP_DATA"), "{error}");
        assert!(!error.contains("104, 117"), "{error}");
    }
}
