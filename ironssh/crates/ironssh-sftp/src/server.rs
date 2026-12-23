//! The server side of SFTP, without I/O: [`SftpServer`] decodes requests, keeps the open handles and
//! encodes the replies, and a [`FileSystem`] does the work. [`MemoryFs`](crate::memory::MemoryFs) is an
//! in-memory one for tests.

use std::collections::{BTreeMap, VecDeque};

use crate::extensions::{self, ExtendedRequest, Limits, StatVfs};
use crate::{
    DecodeError, DecodeResult, FileAttributes, Hello, MAX_PACKET_LEN, NameEntry, OpenFlags, PacketReader, Request,
    Response, SFTP_VERSION, SftpPath, StatusCode, packet_type,
};

/// The outcome of a file system operation: an error is the status the client gets.
pub type SftpResult<T> = Result<T, StatusCode>;

/// Reads are capped at this length (OpenSSH's own limit is 255 KiB), so a reply fits in a packet.
pub const MAX_READ_LEN: u32 = 255 * 1024;

/// The file system an [`SftpServer`] serves. Paths are the bytes the client sent, nearly always
/// UTF-8; the file system resolves them (relative ones against its own working directory). Methods with a default answer
/// `SSH_FX_OP_UNSUPPORTED` or do nothing.
pub trait FileSystem {
    /// An open file.
    type File;
    /// An open directory, listed by [`readdir`](Self::readdir).
    type Dir;

    fn open(&mut self, path: &[u8], flags: OpenFlags, attrs: &FileAttributes) -> SftpResult<Self::File>;
    /// Up to `len` bytes at `offset` (fewer is fine); none at the end of the file (the client gets `EOF`).
    fn read(&mut self, file: &mut Self::File, offset: u64, len: u32) -> SftpResult<Vec<u8>>;
    fn write(&mut self, file: &mut Self::File, offset: u64, data: &[u8]) -> SftpResult<()>;
    fn fstat(&mut self, file: &mut Self::File) -> SftpResult<FileAttributes>;
    fn fsetstat(&mut self, file: &mut Self::File, attrs: &FileAttributes) -> SftpResult<()> {
        let _ = (file, attrs);
        Err(StatusCode::OP_UNSUPPORTED)
    }
    /// `fsync@openssh.com`.
    fn fsync(&mut self, file: &mut Self::File) -> SftpResult<()> {
        let _ = file;
        Ok(())
    }
    fn close(&mut self, file: Self::File) -> SftpResult<()> {
        drop(file);
        Ok(())
    }

    fn opendir(&mut self, path: &[u8]) -> SftpResult<Self::Dir>;
    /// The next entries; none at the end (the client gets `EOF`).
    fn readdir(&mut self, dir: &mut Self::Dir) -> SftpResult<Vec<NameEntry>>;
    fn closedir(&mut self, dir: Self::Dir) -> SftpResult<()> {
        drop(dir);
        Ok(())
    }

    /// Attributes, following a final symbolic link.
    fn stat(&mut self, path: &[u8]) -> SftpResult<FileAttributes>;
    /// Attributes, not following a final symbolic link.
    fn lstat(&mut self, path: &[u8]) -> SftpResult<FileAttributes>;
    fn setstat(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()>;
    /// `lsetstat@openssh.com`: like [`setstat`](Self::setstat) but not following a final symbolic link. By
    /// default a link is refused with `SSH_FX_OP_UNSUPPORTED` (its own attributes cannot be set portably),
    /// and anything else goes to `setstat`.
    fn lsetstat(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()> {
        const S_IFMT: u32 = 0o170_000;
        const S_IFLNK: u32 = 0o120_000;
        let current = self.lstat(path)?;
        if current.permissions.is_some_and(|mode| mode & S_IFMT == S_IFLNK) {
            return Err(StatusCode::OP_UNSUPPORTED);
        }
        self.setstat(path, attrs)
    }
    fn remove(&mut self, path: &[u8]) -> SftpResult<()>;
    fn mkdir(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()>;
    fn rmdir(&mut self, path: &[u8]) -> SftpResult<()>;
    /// The canonical absolute path (`.` is the working directory).
    fn realpath(&mut self, path: &[u8]) -> SftpResult<SftpPath>;
    /// Renames; `overwrite` (from `posix-rename@openssh.com`) replaces an existing `to`, which plain
    /// `SSH_FXP_RENAME` must refuse.
    fn rename(&mut self, from: &[u8], to: &[u8], overwrite: bool) -> SftpResult<()>;
    fn readlink(&mut self, path: &[u8]) -> SftpResult<SftpPath>;
    fn symlink(&mut self, link: &[u8], target: &[u8]) -> SftpResult<()>;
    /// `hardlink@openssh.com`.
    fn hardlink(&mut self, existing: &[u8], new: &[u8]) -> SftpResult<()> {
        let _ = (existing, new);
        Err(StatusCode::OP_UNSUPPORTED)
    }
    /// `statvfs@openssh.com`: statistics of the file system holding `path`. Override
    /// [`serves`](Self::serves) too, so that the server announces it.
    fn statvfs(&mut self, path: &[u8]) -> SftpResult<StatVfs> {
        let _ = path;
        Err(StatusCode::OP_UNSUPPORTED)
    }
    /// `fstatvfs@openssh.com`: the same for an open file.
    fn fstatvfs(&mut self, file: &mut Self::File) -> SftpResult<StatVfs> {
        let _ = file;
        Err(StatusCode::OP_UNSUPPORTED)
    }
    /// `home-directory`: the absolute home directory of `user` (the session's user when empty).
    fn home_directory(&mut self, user: &str) -> SftpResult<SftpPath> {
        let _ = user;
        Err(StatusCode::OP_UNSUPPORTED)
    }
    /// Whether this file system implements `extension`'s method, so that the server announces it: by
    /// default every extension but `statvfs@openssh.com`, `fstatvfs@openssh.com` and `home-directory`,
    /// whose methods default to unsupported. (`copy-data` needs nothing: the server copies with
    /// [`read`](Self::read) and [`write`](Self::write).)
    fn serves(&self, extension: &str) -> bool {
        !matches!(
            extension,
            extensions::STATVFS | extensions::FSTATVFS | extensions::HOME_DIRECTORY
        )
    }
}

/// The version string announced for an extension, as OpenSSH's sftp-server: `2` for `statvfs` and
/// `fstatvfs` (OpenSSH's client checks it), `1` for the others.
fn extension_version(name: &str) -> &'static str {
    if matches!(name, extensions::STATVFS | extensions::FSTATVFS) {
        "2"
    } else {
        "1"
    }
}

/// The default limit on open handles of [`SftpServer::with_max_handles`] (as many as OpenSSH's sftp-server
/// keeps).
pub const DEFAULT_MAX_HANDLES: usize = 512;

/// Requests wait while more bytes of replies than this are queued: small `READ`s ask for far more than they
/// weigh.
const MAX_QUEUED_REPLIES: usize = 1024 * 1024;

/// `copy-data` reads and writes this much at a time.
const COPY_CHUNK: u32 = 64 * 1024;

/// An open handle.
enum Open<F: FileSystem> {
    File(F::File),
    Dir(F::Dir),
}

/// An SFTP version 3 server over a [`FileSystem`], without I/O: feed it the bytes of the `sftp` subsystem
/// channel with [`receive`](Self::receive) and send what [`take_output`](Self::take_output) (or, one
/// reply at a time, [`poll_reply`](Self::poll_reply)) gives. It announces and serves the extensions
/// `posix-rename`, `hardlink`, `fsync`, `limits`, `lsetstat`, `expand-path` (`@openssh.com`) and `copy-data`,
/// plus `statvfs`, `fstatvfs` and `home-directory` when the file system [serves](FileSystem::serves) them, or
/// the ones [`with_extensions`](Self::with_extensions) keeps.
pub struct SftpServer<F: FileSystem> {
    fs: F,
    reader: PacketReader,
    initialized: bool,
    handles: BTreeMap<u32, Open<F>>,
    next_handle: u32,
    max_handles: usize,
    replies: VecDeque<Vec<u8>>,
    /// The bytes in `replies`.
    queued: usize,
    /// An error met while going on with requests that waited, for the next [`receive`](Self::receive).
    failed: Option<DecodeError>,
    /// The extensions announced and served.
    extensions: Vec<&'static str>,
}

impl<F: FileSystem> core::fmt::Debug for SftpServer<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SftpServer")
            .field("initialized", &self.initialized)
            .field("open_handles", &self.handles.len())
            .finish_non_exhaustive()
    }
}

/// The extensions this server can serve, each announced by default when the file system
/// [serves](FileSystem::serves) it.
pub const EXTENSIONS: [&str; 10] = [
    extensions::POSIX_RENAME,
    extensions::HARDLINK,
    extensions::FSYNC,
    extensions::LIMITS,
    extensions::LSETSTAT,
    extensions::EXPAND_PATH,
    extensions::COPY_DATA,
    extensions::STATVFS,
    extensions::FSTATVFS,
    extensions::HOME_DIRECTORY,
];

fn handle_id(handle: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(handle).ok().map(u32::from_be_bytes)
}

fn handle_of<'a, F: FileSystem>(handles: &'a mut BTreeMap<u32, Open<F>>, handle: &[u8]) -> Option<&'a mut Open<F>> {
    handles.get_mut(&handle_id(handle)?)
}

fn file_of<'a, F: FileSystem>(handles: &'a mut BTreeMap<u32, Open<F>>, handle: &[u8]) -> Option<&'a mut F::File> {
    match handle_of(handles, handle)? {
        Open::File(file) => Some(file),
        Open::Dir(_) => None,
    }
}

fn status(code: StatusCode) -> Response {
    Response::Status {
        code,
        message: code.name().to_owned(),
        language_tag: String::new(),
    }
}

fn done(result: SftpResult<()>) -> Response {
    status(result.err().unwrap_or(StatusCode::OK))
}

fn one_name(result: SftpResult<SftpPath>) -> Response {
    match result {
        Ok(name) => Response::Name(vec![NameEntry {
            longname: name.to_string(),
            filename: name,
            attrs: FileAttributes::default(),
        }]),
        Err(code) => status(code),
    }
}

fn attrs(result: SftpResult<FileAttributes>) -> Response {
    match result {
        Ok(attrs) => Response::Attrs(attrs),
        Err(code) => status(code),
    }
}

impl<F: FileSystem> SftpServer<F> {
    pub fn new(fs: F) -> Self {
        Self {
            reader: PacketReader::new(),
            initialized: false,
            handles: BTreeMap::new(),
            next_handle: 0,
            max_handles: DEFAULT_MAX_HANDLES,
            replies: VecDeque::new(),
            queued: 0,
            failed: None,
            extensions: EXTENSIONS.into_iter().filter(|name| fs.serves(name)).collect(),
            fs,
        }
    }

    /// Limits the files and directories open at once (default [`DEFAULT_MAX_HANDLES`]): past it, `OPEN` and
    /// `OPENDIR` fail with `SSH_FX_FAILURE` before reaching the file system.
    #[must_use]
    pub fn with_max_handles(mut self, max_handles: usize) -> Self {
        self.max_handles = max_handles;
        self
    }

    /// Announces and serves only these of [`EXTENSIONS`] that the file system [serves](FileSystem::serves)
    /// (others named are ignored); a request for any other extension gets `SSH_FX_OP_UNSUPPORTED`.
    #[must_use]
    pub fn with_extensions(mut self, names: &[&str]) -> Self {
        self.extensions = EXTENSIONS
            .into_iter()
            .filter(|name| names.contains(name) && self.fs.serves(name))
            .collect();
        self
    }

    pub fn fs(&self) -> &F {
        &self.fs
    }

    pub fn fs_mut(&mut self) -> &mut F {
        &mut self.fs
    }

    /// The file system, with the open handles closed.
    pub fn into_fs(mut self) -> F {
        self.close_all();
        self.fs
    }

    /// Bytes from the client: every complete packet is answered. While over 1 MiB of replies are queued, the
    /// requests left wait, and [`poll_reply`](Self::poll_reply) goes on with them: take every reply before
    /// reading more. An error (bad framing, a packet that does not decode, no `SSH_FXP_INIT` first) means the
    /// session should end; one in a request that waited is reported by the next call.
    pub fn receive(&mut self, data: &[u8]) -> DecodeResult<()> {
        if let Some(error) = self.failed.take() {
            return Err(error);
        }
        self.reader.push(data);
        self.answer_requests()
    }

    /// Answers the requests received, as long as few replies are queued.
    fn answer_requests(&mut self) -> DecodeResult<()> {
        while self.queued < MAX_QUEUED_REPLIES
            && let Some(packet) = self.reader.next_packet()?
        {
            if !self.initialized {
                let init = Hello::decode_packet(&packet, packet_type::INIT)?;
                let version = Hello {
                    version: init.version.min(SFTP_VERSION),
                    extensions: self
                        .extensions
                        .iter()
                        .map(|name| ((*name).to_owned(), extension_version(name).to_owned()))
                        .collect(),
                };
                self.queue(version.encode_packet(packet_type::VERSION))?;
                self.initialized = true;
                continue;
            }
            let (id, request) = match Request::decode_packet(&packet) {
                Ok(decoded) => decoded,
                // A request that does not decode still has an id to answer: `SSH_FX_BAD_MESSAGE` for a known
                // type, `SSH_FX_OP_UNSUPPORTED` for an unknown one.
                Err(error) => match packet.get(1..5) {
                    Some(&[a, b, c, d]) if packet.first().is_some_and(|kind| *kind >= packet_type::OPEN) => {
                        let id = u32::from_be_bytes([a, b, c, d]);
                        let known = packet.first().is_some_and(|kind| {
                            (packet_type::OPEN..=packet_type::SYMLINK).contains(kind) || *kind == packet_type::EXTENDED
                        });
                        let code = if known {
                            StatusCode::BAD_MESSAGE
                        } else {
                            StatusCode::OP_UNSUPPORTED
                        };
                        self.queue(status(code).encode_packet(id))?;
                        continue;
                    }
                    _ => return Err(error),
                },
            };
            let response = self.handle(request);
            // A reply over the packet limit (the canonical form of a path of 200 KB) fails that request only.
            let reply = match response.encode_packet(id) {
                Ok(reply) if reply.len() <= MAX_PACKET_LEN => Ok(reply),
                _ => status(StatusCode::FAILURE).encode_packet(id),
            };
            self.queue(reply)?;
        }
        Ok(())
    }

    /// The next reply packet (framed), in request order.
    pub fn poll_reply(&mut self) -> Option<Vec<u8>> {
        let reply = self.replies.pop_front()?;
        self.queued = self.queued.saturating_sub(reply.len());
        if self.failed.is_none() {
            self.failed = self.answer_requests().err();
        }
        Some(reply)
    }

    /// The replies to every request received so far, concatenated.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::iter::from_fn(|| self.poll_reply()).flatten().collect()
    }

    fn queue(&mut self, packet: crate::EncodeResult<Vec<u8>>) -> DecodeResult<()> {
        let packet = packet.map_err(|e| DecodeError::invalid_field("reply", "encoding", e.to_string()))?;
        self.queued += packet.len();
        self.replies.push_back(packet);
        Ok(())
    }

    /// Answers one request (the replies of [`receive`](Self::receive) come from here).
    pub fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Open { .. } | Request::Opendir { .. } if self.handles.len() >= self.max_handles => {
                status(StatusCode::FAILURE)
            }
            Request::Open { path, flags, attrs } => match self.fs.open(path.as_bytes(), flags, &attrs) {
                Ok(file) => self.new_handle(Open::File(file)),
                Err(code) => status(code),
            },
            Request::Opendir { path } => match self.fs.opendir(path.as_bytes()) {
                Ok(dir) => self.new_handle(Open::Dir(dir)),
                Err(code) => status(code),
            },
            Request::Close { handle } => match self.take_handle(&handle) {
                Some(Open::File(file)) => done(self.fs.close(file)),
                Some(Open::Dir(dir)) => done(self.fs.closedir(dir)),
                None => status(StatusCode::FAILURE),
            },
            Request::Read { handle, offset, len } => match file_of(&mut self.handles, &handle) {
                // Nothing asked for is neither the end of the file nor an error of one open for writing, as in OpenSSH.
                Some(_) if len == 0 => Response::Data(Vec::new()),
                Some(file) => match self.fs.read(file, offset, len.min(MAX_READ_LEN)) {
                    Ok(data) if data.is_empty() => status(StatusCode::EOF),
                    Ok(mut data) => {
                        data.truncate(len.min(MAX_READ_LEN) as usize);
                        Response::Data(data)
                    }
                    Err(code) => status(code),
                },
                None => status(StatusCode::FAILURE),
            },
            Request::Write { handle, offset, data } => match file_of(&mut self.handles, &handle) {
                Some(file) => done(self.fs.write(file, offset, &data)),
                None => status(StatusCode::FAILURE),
            },
            Request::Fstat { handle } => match file_of(&mut self.handles, &handle) {
                Some(file) => attrs(self.fs.fstat(file)),
                None => status(StatusCode::FAILURE),
            },
            Request::Fsetstat { handle, attrs } => match file_of(&mut self.handles, &handle) {
                Some(file) => done(self.fs.fsetstat(file, &attrs)),
                None => status(StatusCode::FAILURE),
            },
            Request::Readdir { handle } => {
                let Some(Open::Dir(dir)) = handle_of(&mut self.handles, &handle) else {
                    return status(StatusCode::FAILURE);
                };
                match self.fs.readdir(dir) {
                    Ok(entries) if entries.is_empty() => status(StatusCode::EOF),
                    Ok(entries) => Response::Name(entries),
                    Err(code) => status(code),
                }
            }
            Request::Stat { path } => attrs(self.fs.stat(path.as_bytes())),
            Request::Lstat { path } => attrs(self.fs.lstat(path.as_bytes())),
            Request::Setstat { path, attrs } => done(self.fs.setstat(path.as_bytes(), &attrs)),
            Request::Remove { path } => done(self.fs.remove(path.as_bytes())),
            Request::Mkdir { path, attrs } => done(self.fs.mkdir(path.as_bytes(), &attrs)),
            Request::Rmdir { path } => done(self.fs.rmdir(path.as_bytes())),
            Request::Realpath { path } => one_name(self.fs.realpath(path.as_bytes())),
            Request::Rename { from, to } => done(self.fs.rename(from.as_bytes(), to.as_bytes(), false)),
            Request::Readlink { path } => one_name(self.fs.readlink(path.as_bytes())),
            Request::Symlink { link, target } => done(self.fs.symlink(link.as_bytes(), target.as_bytes())),
            Request::Extended { name, data } => self.extended(&name, &data),
        }
    }

    fn extended(&mut self, name: &str, data: &[u8]) -> Response {
        if !self.extensions.contains(&name) {
            return status(StatusCode::OP_UNSUPPORTED);
        }
        let request = match ExtendedRequest::from_request(name, data) {
            Ok(Some(request)) => request,
            Ok(None) => return status(StatusCode::OP_UNSUPPORTED),
            Err(_) => return status(StatusCode::BAD_MESSAGE),
        };
        match request {
            ExtendedRequest::PosixRename { from, to } => done(self.fs.rename(from.as_bytes(), to.as_bytes(), true)),
            ExtendedRequest::Hardlink { existing, new } => done(self.fs.hardlink(existing.as_bytes(), new.as_bytes())),
            ExtendedRequest::Fsync { handle } => match file_of(&mut self.handles, &handle) {
                Some(file) => done(self.fs.fsync(file)),
                None => status(StatusCode::FAILURE),
            },
            ExtendedRequest::Lsetstat { path, attrs } => done(self.fs.lsetstat(path.as_bytes(), &attrs)),
            ExtendedRequest::ExpandPath { path } => one_name(self.expand_path(path.as_bytes())),
            ExtendedRequest::Statvfs { path } => match self.fs.statvfs(path.as_bytes()) {
                Ok(stats) => Response::ExtendedReply(stats.encode()),
                Err(code) => status(code),
            },
            ExtendedRequest::Fstatvfs { handle } => match file_of(&mut self.handles, &handle) {
                Some(file) => match self.fs.fstatvfs(file) {
                    Ok(stats) => Response::ExtendedReply(stats.encode()),
                    Err(code) => status(code),
                },
                None => status(StatusCode::FAILURE),
            },
            ExtendedRequest::HomeDirectory { user } => one_name(self.fs.home_directory(&user)),
            ExtendedRequest::CopyData {
                from,
                from_offset,
                length,
                to,
                to_offset,
            } => done(self.copy_data(&from, from_offset, length, &to, to_offset)),
            ExtendedRequest::Limits => Response::ExtendedReply(
                Limits {
                    max_packet_length: MAX_PACKET_LEN as u64,
                    max_read_length: u64::from(MAX_READ_LEN),
                    max_write_length: u64::from(MAX_READ_LEN),
                    max_open_handles: self.max_handles as u64,
                }
                .encode(),
            ),
        }
    }

    /// `expand-path@openssh.com`: the canonical path, with a leading `~` (or `~user`) standing for the home
    /// directory. For a file system that names none, `~` is the working directory, as OpenSSH's server starts
    /// in the user's home.
    fn expand_path(&mut self, path: &[u8]) -> SftpResult<SftpPath> {
        let Some(rest) = path.strip_prefix(b"~") else {
            return self.fs.realpath(path);
        };
        let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        let (user, tail) = rest.split_at(end);
        let user = core::str::from_utf8(user).map_err(|_| StatusCode::FAILURE)?;
        let home = match self.fs.home_directory(user) {
            Err(StatusCode::OP_UNSUPPORTED) if user.is_empty() => ".".into(),
            home => home?,
        };
        self.fs.realpath(&[home.as_bytes(), b"/", tail].concat())
    }

    /// `copy-data`: `length` bytes (0: to the end of the source) through [`FileSystem::read`] and
    /// [`FileSystem::write`]. Overlapping ranges of one handle are refused, as OpenSSH does.
    fn copy_data(&mut self, from: &[u8], from_offset: u64, length: u64, to: &[u8], to_offset: u64) -> SftpResult<()> {
        if file_of(&mut self.handles, from).is_none() || file_of(&mut self.handles, to).is_none() {
            return Err(StatusCode::FAILURE);
        }
        if from == to {
            let end = |offset: u64| {
                if length == 0 {
                    u64::MAX
                } else {
                    offset.saturating_add(length)
                }
            };
            if from_offset < end(to_offset) && to_offset < end(from_offset) {
                return Err(StatusCode::FAILURE);
            }
        }
        // The end is where it is now: with two handles on one file, copying past it would otherwise grow the
        // source as fast as it is read, as far as the length goes.
        let source = file_of(&mut self.handles, from).ok_or(StatusCode::FAILURE)?;
        let size = self.fs.fstat(source)?.size.ok_or(StatusCode::FAILURE)?;
        let available = size.saturating_sub(from_offset);
        let to_end = length == 0;
        let is_short = !to_end && length > available;
        let length = if to_end { available } else { length.min(available) };
        let mut copied = 0u64;
        while copied < length {
            let want = u32::try_from(length - copied).unwrap_or(COPY_CHUNK).min(COPY_CHUNK);
            let source = file_of(&mut self.handles, from).ok_or(StatusCode::FAILURE)?;
            let data = self.fs.read(source, from_offset.saturating_add(copied), want)?;
            if data.is_empty() {
                // The source ended: fine for "to the end", short otherwise.
                return if to_end { Ok(()) } else { Err(StatusCode::EOF) };
            }
            let target = file_of(&mut self.handles, to).ok_or(StatusCode::FAILURE)?;
            self.fs.write(target, to_offset.saturating_add(copied), &data)?;
            copied += data.len() as u64;
        }
        if is_short { Err(StatusCode::EOF) } else { Ok(()) }
    }

    fn new_handle(&mut self, open: Open<F>) -> Response {
        // Handle numbers are not reused while open, even after wrapping around.
        let mut id = self.next_handle;
        while self.handles.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        self.next_handle = id.wrapping_add(1);
        self.handles.insert(id, open);
        Response::Handle(id.to_be_bytes().to_vec())
    }

    fn take_handle(&mut self, handle: &[u8]) -> Option<Open<F>> {
        self.handles.remove(&handle_id(handle)?)
    }

    fn close_all(&mut self) {
        for (_, open) in core::mem::take(&mut self.handles) {
            // Errors closing at the end of a session have nobody to go to.
            let _ = match open {
                Open::File(file) => self.fs.close(file),
                Open::Dir(dir) => self.fs.closedir(dir),
            };
        }
    }
}
