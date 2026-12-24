#![doc = include_str!("../README.md")]

pub use ironssh_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironssh_core::{ReadCursor, WriteBuf};
pub use path::SftpPath;

pub mod extensions;
pub mod local;
pub mod memory;
mod path;
pub mod scp;
pub mod server;

/// The protocol version this crate speaks.
pub const SFTP_VERSION: u32 = 3;

/// The largest packet [`PacketReader`] accepts: OpenSSH's limit (256 KiB) with room for its headers.
pub const MAX_PACKET_LEN: usize = 256 * 1024 + 1024;

/// A read length servers are known to honor in full (OpenSSH caps reads at 255 KiB, others at 32 KiB).
pub const DEFAULT_READ_LEN: u32 = 32 * 1024;

/// Packet types.
pub mod packet_type {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const FSTAT: u8 = 8;
    pub const SETSTAT: u8 = 9;
    pub const FSETSTAT: u8 = 10;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    pub const REALPATH: u8 = 16;
    pub const STAT: u8 = 17;
    pub const RENAME: u8 = 18;
    pub const READLINK: u8 = 19;
    pub const SYMLINK: u8 = 20;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
    pub const EXTENDED_REPLY: u8 = 201;
}

/// `SSH_FXF_*` flags of `SSH_FXP_OPEN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenFlags(pub u32);

impl OpenFlags {
    pub const READ: Self = Self(0x01);
    pub const WRITE: Self = Self(0x02);
    pub const APPEND: Self = Self(0x04);
    pub const CREATE: Self = Self(0x08);
    pub const TRUNCATE: Self = Self(0x10);
    pub const EXCLUSIVE: Self = Self(0x20);

    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for OpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// `SSH_FX_*` status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(pub u32);

impl StatusCode {
    pub const OK: Self = Self(0);
    pub const EOF: Self = Self(1);
    pub const NO_SUCH_FILE: Self = Self(2);
    pub const PERMISSION_DENIED: Self = Self(3);
    pub const FAILURE: Self = Self(4);
    pub const BAD_MESSAGE: Self = Self(5);
    pub const NO_CONNECTION: Self = Self(6);
    pub const CONNECTION_LOST: Self = Self(7);
    pub const OP_UNSUPPORTED: Self = Self(8);

    pub fn name(self) -> &'static str {
        match self.0 {
            0 => "ok",
            1 => "end of file",
            2 => "no such file",
            3 => "permission denied",
            4 => "failure",
            5 => "bad message",
            6 => "no connection",
            7 => "connection lost",
            8 => "operation unsupported",
            _ => "unknown status",
        }
    }
}

impl core::fmt::Display for StatusCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", self.name(), self.0)
    }
}

const ATTR_SIZE: u32 = 0x01;
const ATTR_UIDGID: u32 = 0x02;
const ATTR_PERMISSIONS: u32 = 0x04;
const ATTR_ACMODTIME: u32 = 0x08;
const ATTR_EXTENDED: u32 = 0x8000_0000;

/// File type bits of `permissions` (POSIX `S_IFMT`).
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

/// File attributes; each field is optional on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileAttributes {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    /// POSIX mode bits, file type included.
    pub permissions: Option<u32>,
    /// Access and modification times, in seconds since the Unix epoch.
    pub atime_mtime: Option<(u32, u32)>,
    pub extended: Vec<(String, Vec<u8>)>,
}

impl FileAttributes {
    fn file_type(&self) -> Option<u32> {
        self.permissions.map(|p| p & S_IFMT)
    }

    pub fn is_dir(&self) -> bool {
        self.file_type() == Some(S_IFDIR)
    }

    pub fn is_file(&self) -> bool {
        self.file_type() == Some(S_IFREG)
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type() == Some(S_IFLNK)
    }

    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let mut flags = 0;
        if self.size.is_some() {
            flags |= ATTR_SIZE;
        }
        if self.uid_gid.is_some() {
            flags |= ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= ATTR_PERMISSIONS;
        }
        if self.atime_mtime.is_some() {
            flags |= ATTR_ACMODTIME;
        }
        if !self.extended.is_empty() {
            flags |= ATTR_EXTENDED;
        }
        dst.write_u32(flags);
        if let Some(size) = self.size {
            dst.write_u64(size);
        }
        if let Some((uid, gid)) = self.uid_gid {
            dst.write_u32(uid);
            dst.write_u32(gid);
        }
        if let Some(permissions) = self.permissions {
            dst.write_u32(permissions);
        }
        if let Some((atime, mtime)) = self.atime_mtime {
            dst.write_u32(atime);
            dst.write_u32(mtime);
        }
        if !self.extended.is_empty() {
            dst.write_u32(count(self.extended.len(), "FileAttributes", "extended")?);
            for (name, data) in &self.extended {
                dst.write_utf8(name)?;
                dst.write_string(data)?;
            }
        }
        Ok(())
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let flags = src.read_u32()?;
        let mut attrs = Self::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(src.read_u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.uid_gid = Some((src.read_u32()?, src.read_u32()?));
        }
        if flags & ATTR_PERMISSIONS != 0 {
            attrs.permissions = Some(src.read_u32()?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.atime_mtime = Some((src.read_u32()?, src.read_u32()?));
        }
        if flags & ATTR_EXTENDED != 0 {
            let n = src.read_u32()?;
            for _ in 0..n {
                let name = src.read_utf8()?.to_owned();
                let data = src.read_string()?.to_vec();
                attrs.extended.push((name, data));
            }
        }
        Ok(attrs)
    }
}

fn count(n: usize, context: &'static str, field: &'static str) -> EncodeResult<u32> {
    u32::try_from(n).map_err(|_| EncodeError::invalid_field(context, field, "too many entries"))
}

fn read_path(src: &mut ReadCursor<'_>) -> DecodeResult<SftpPath> {
    Ok(src.read_string()?.into())
}

/// A request from the client, with the fields after its `uint32 id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Open {
        path: SftpPath,
        flags: OpenFlags,
        attrs: FileAttributes,
    },
    Close {
        handle: Vec<u8>,
    },
    Read {
        handle: Vec<u8>,
        offset: u64,
        len: u32,
    },
    Write {
        handle: Vec<u8>,
        offset: u64,
        data: Vec<u8>,
    },
    Lstat {
        path: SftpPath,
    },
    Fstat {
        handle: Vec<u8>,
    },
    Setstat {
        path: SftpPath,
        attrs: FileAttributes,
    },
    Fsetstat {
        handle: Vec<u8>,
        attrs: FileAttributes,
    },
    Opendir {
        path: SftpPath,
    },
    Readdir {
        handle: Vec<u8>,
    },
    Remove {
        path: SftpPath,
    },
    Mkdir {
        path: SftpPath,
        attrs: FileAttributes,
    },
    Rmdir {
        path: SftpPath,
    },
    Realpath {
        path: SftpPath,
    },
    Stat {
        path: SftpPath,
    },
    Rename {
        from: SftpPath,
        to: SftpPath,
    },
    Readlink {
        path: SftpPath,
    },
    /// Encoded as OpenSSH does: `target` first, then `link`.
    Symlink {
        link: SftpPath,
        target: SftpPath,
    },
    Extended {
        name: String,
        data: Vec<u8>,
    },
}

impl Request {
    pub fn packet_type(&self) -> u8 {
        use packet_type as t;
        match self {
            Self::Open { .. } => t::OPEN,
            Self::Close { .. } => t::CLOSE,
            Self::Read { .. } => t::READ,
            Self::Write { .. } => t::WRITE,
            Self::Lstat { .. } => t::LSTAT,
            Self::Fstat { .. } => t::FSTAT,
            Self::Setstat { .. } => t::SETSTAT,
            Self::Fsetstat { .. } => t::FSETSTAT,
            Self::Opendir { .. } => t::OPENDIR,
            Self::Readdir { .. } => t::READDIR,
            Self::Remove { .. } => t::REMOVE,
            Self::Mkdir { .. } => t::MKDIR,
            Self::Rmdir { .. } => t::RMDIR,
            Self::Realpath { .. } => t::REALPATH,
            Self::Stat { .. } => t::STAT,
            Self::Rename { .. } => t::RENAME,
            Self::Readlink { .. } => t::READLINK,
            Self::Symlink { .. } => t::SYMLINK,
            Self::Extended { .. } => t::EXTENDED,
        }
    }

    /// The whole packet (length, type, id, fields).
    pub fn encode_packet(&self, id: u32) -> EncodeResult<Vec<u8>> {
        frame(self.packet_type(), |dst| {
            dst.write_u32(id);
            self.encode_fields(dst)
        })
    }

    fn encode_fields(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match self {
            Self::Open { path, flags, attrs } => {
                dst.write_string(path.as_bytes())?;
                dst.write_u32(flags.0);
                attrs.encode(dst)?;
            }
            Self::Close { handle } | Self::Fstat { handle } | Self::Readdir { handle } => dst.write_string(handle)?,
            Self::Read { handle, offset, len } => {
                dst.write_string(handle)?;
                dst.write_u64(*offset);
                dst.write_u32(*len);
            }
            Self::Write { handle, offset, data } => {
                dst.write_string(handle)?;
                dst.write_u64(*offset);
                dst.write_string(data)?;
            }
            Self::Lstat { path }
            | Self::Opendir { path }
            | Self::Remove { path }
            | Self::Rmdir { path }
            | Self::Realpath { path }
            | Self::Stat { path }
            | Self::Readlink { path } => dst.write_string(path.as_bytes())?,
            Self::Setstat { path, attrs } | Self::Mkdir { path, attrs } => {
                dst.write_string(path.as_bytes())?;
                attrs.encode(dst)?;
            }
            Self::Fsetstat { handle, attrs } => {
                dst.write_string(handle)?;
                attrs.encode(dst)?;
            }
            Self::Rename { from, to } => {
                dst.write_string(from.as_bytes())?;
                dst.write_string(to.as_bytes())?;
            }
            Self::Symlink { link, target } => {
                dst.write_string(target.as_bytes())?;
                dst.write_string(link.as_bytes())?;
            }
            Self::Extended { name, data } => {
                dst.write_utf8(name)?;
                dst.write_slice(data);
            }
        }
        Ok(())
    }

    /// Decodes a packet without its length (for test servers).
    pub fn decode_packet(packet: &[u8]) -> DecodeResult<(u32, Self)> {
        use packet_type as t;
        let mut src = ReadCursor::new(packet);
        let kind = src.read_u8()?;
        let id = src.read_u32()?;
        let request = match kind {
            t::OPEN => Self::Open {
                path: read_path(&mut src)?,
                flags: OpenFlags(src.read_u32()?),
                attrs: FileAttributes::decode(&mut src)?,
            },
            t::CLOSE => Self::Close {
                handle: src.read_string()?.to_vec(),
            },
            t::READ => Self::Read {
                handle: src.read_string()?.to_vec(),
                offset: src.read_u64()?,
                len: src.read_u32()?,
            },
            t::WRITE => Self::Write {
                handle: src.read_string()?.to_vec(),
                offset: src.read_u64()?,
                data: src.read_string()?.to_vec(),
            },
            t::LSTAT => Self::Lstat {
                path: read_path(&mut src)?,
            },
            t::FSTAT => Self::Fstat {
                handle: src.read_string()?.to_vec(),
            },
            t::SETSTAT => Self::Setstat {
                path: read_path(&mut src)?,
                attrs: FileAttributes::decode(&mut src)?,
            },
            t::FSETSTAT => Self::Fsetstat {
                handle: src.read_string()?.to_vec(),
                attrs: FileAttributes::decode(&mut src)?,
            },
            t::OPENDIR => Self::Opendir {
                path: read_path(&mut src)?,
            },
            t::READDIR => Self::Readdir {
                handle: src.read_string()?.to_vec(),
            },
            t::REMOVE => Self::Remove {
                path: read_path(&mut src)?,
            },
            t::MKDIR => Self::Mkdir {
                path: read_path(&mut src)?,
                attrs: FileAttributes::decode(&mut src)?,
            },
            t::RMDIR => Self::Rmdir {
                path: read_path(&mut src)?,
            },
            t::REALPATH => Self::Realpath {
                path: read_path(&mut src)?,
            },
            t::STAT => Self::Stat {
                path: read_path(&mut src)?,
            },
            t::RENAME => Self::Rename {
                from: read_path(&mut src)?,
                to: read_path(&mut src)?,
            },
            t::READLINK => Self::Readlink {
                path: read_path(&mut src)?,
            },
            t::SYMLINK => {
                let target = read_path(&mut src)?;
                let link = read_path(&mut src)?;
                Self::Symlink { link, target }
            }
            t::EXTENDED => Self::Extended {
                name: src.read_utf8()?.to_owned(),
                data: src.read_remaining().to_vec(),
            },
            other => return Err(DecodeError::unsupported("Request", format!("packet type {other}"))),
        };
        Ok((id, request))
    }
}

/// One entry of `SSH_FXP_NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    pub filename: SftpPath,
    /// An `ls -l` style line, for display only.
    pub longname: String,
    pub attrs: FileAttributes,
}

/// A response from the server, with the fields after its `uint32 id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Status {
        code: StatusCode,
        message: String,
        language_tag: String,
    },
    Handle(Vec<u8>),
    Data(Vec<u8>),
    Name(Vec<NameEntry>),
    Attrs(FileAttributes),
    ExtendedReply(Vec<u8>),
}

impl Response {
    /// The name of the packet type, to show in an error: `Debug` also prints the data.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status { .. } => "SSH_FXP_STATUS",
            Self::Handle(_) => "SSH_FXP_HANDLE",
            Self::Data(_) => "SSH_FXP_DATA",
            Self::Name(_) => "SSH_FXP_NAME",
            Self::Attrs(_) => "SSH_FXP_ATTRS",
            Self::ExtendedReply(_) => "SSH_FXP_EXTENDED_REPLY",
        }
    }

    /// The whole packet (length, type, id, fields), for test servers.
    pub fn encode_packet(&self, id: u32) -> EncodeResult<Vec<u8>> {
        use packet_type as t;
        let kind = match self {
            Self::Status { .. } => t::STATUS,
            Self::Handle(_) => t::HANDLE,
            Self::Data(_) => t::DATA,
            Self::Name(_) => t::NAME,
            Self::Attrs(_) => t::ATTRS,
            Self::ExtendedReply(_) => t::EXTENDED_REPLY,
        };
        frame(kind, |dst| {
            dst.write_u32(id);
            match self {
                Self::Status {
                    code,
                    message,
                    language_tag,
                } => {
                    dst.write_u32(code.0);
                    dst.write_utf8(message)?;
                    dst.write_utf8(language_tag)?;
                }
                Self::Handle(bytes) | Self::Data(bytes) => dst.write_string(bytes)?,
                Self::Name(entries) => {
                    dst.write_u32(count(entries.len(), "Response", "names")?);
                    for entry in entries {
                        dst.write_string(entry.filename.as_bytes())?;
                        dst.write_utf8(&entry.longname)?;
                        entry.attrs.encode(dst)?;
                    }
                }
                Self::Attrs(attrs) => attrs.encode(dst)?,
                Self::ExtendedReply(data) => dst.write_slice(data),
            }
            Ok(())
        })
    }

    /// Decodes a packet without its length.
    pub fn decode_packet(packet: &[u8]) -> DecodeResult<(u32, Self)> {
        use packet_type as t;
        let mut src = ReadCursor::new(packet);
        let kind = src.read_u8()?;
        let id = src.read_u32()?;
        let response = match kind {
            t::STATUS => {
                let code = StatusCode(src.read_u32()?);
                // Version 3 servers may omit the message and language tag.
                let (message, language_tag) = if src.is_empty() {
                    (String::new(), String::new())
                } else {
                    let message = String::from_utf8_lossy(src.read_string()?).into_owned();
                    let language_tag = if src.is_empty() {
                        String::new()
                    } else {
                        src.read_utf8()?.to_owned()
                    };
                    (message, language_tag)
                };
                Self::Status {
                    code,
                    message,
                    language_tag,
                }
            }
            t::HANDLE => Self::Handle(src.read_string()?.to_vec()),
            t::DATA => Self::Data(src.read_string()?.to_vec()),
            t::NAME => {
                let n = src.read_u32()?;
                let mut entries = Vec::new();
                for _ in 0..n {
                    entries.push(NameEntry {
                        filename: read_path(&mut src)?,
                        longname: String::from_utf8_lossy(src.read_string()?).into_owned(),
                        attrs: FileAttributes::decode(&mut src)?,
                    });
                }
                Self::Name(entries)
            }
            t::ATTRS => Self::Attrs(FileAttributes::decode(&mut src)?),
            t::EXTENDED_REPLY => Self::ExtendedReply(src.read_remaining().to_vec()),
            other => return Err(DecodeError::unsupported("Response", format!("packet type {other}"))),
        };
        Ok((id, response))
    }
}

/// `SSH_FXP_INIT` (client) or `SSH_FXP_VERSION` (server): the version and the extensions, as name and data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: u32,
    pub extensions: Vec<(String, String)>,
}

impl Hello {
    /// `SSH_FXP_INIT` for version 3, without extensions.
    pub fn init() -> Self {
        Self {
            version: SFTP_VERSION,
            extensions: Vec::new(),
        }
    }

    /// The whole packet; `packet_type` is [`packet_type::INIT`] or [`packet_type::VERSION`].
    pub fn encode_packet(&self, packet_type: u8) -> EncodeResult<Vec<u8>> {
        frame(packet_type, |dst| {
            dst.write_u32(self.version);
            for (name, data) in &self.extensions {
                dst.write_utf8(name)?;
                dst.write_utf8(data)?;
            }
            Ok(())
        })
    }

    /// Decodes a packet without its length, checking its type.
    pub fn decode_packet(packet: &[u8], packet_type: u8) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(packet);
        let kind = src.read_u8()?;
        if kind != packet_type {
            return Err(DecodeError::invalid_field(
                "Hello",
                "type",
                format!("expected packet type {packet_type}, got {kind}"),
            ));
        }
        let version = src.read_u32()?;
        let mut extensions = Vec::new();
        while !src.is_empty() {
            let name = String::from_utf8_lossy(src.read_string()?).into_owned();
            let data = String::from_utf8_lossy(src.read_string()?).into_owned();
            extensions.push((name, data));
        }
        Ok(Self { version, extensions })
    }
}

fn frame(packet_type: u8, body: impl FnOnce(&mut WriteBuf) -> EncodeResult<()>) -> EncodeResult<Vec<u8>> {
    let mut dst = WriteBuf::new();
    dst.write_u32(0);
    dst.write_u8(packet_type);
    body(&mut dst)?;
    let len = u32::try_from(dst.len() - 4).map_err(|_| EncodeError::invalid_field("packet", "length", "too long"))?;
    dst.patch_u32(0, len);
    Ok(dst.into_inner())
}

/// Cuts a byte stream into packets (without their length).
#[derive(Debug, Default)]
pub struct PacketReader {
    buf: Vec<u8>,
}

impl PacketReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Bytes pushed but not yet returned as a packet: 0 at a packet boundary.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next complete packet, or `None` if more bytes are needed. A packet over [`MAX_PACKET_LEN`] is an
    /// error.
    pub fn next_packet(&mut self) -> DecodeResult<Option<Vec<u8>>> {
        let Some(len) = self.buf.get(..4) else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]]))
            .map_err(|_| DecodeError::invalid_field("packet", "length", "too long"))?;
        if len == 0 || len > MAX_PACKET_LEN {
            return Err(DecodeError::invalid_field(
                "packet",
                "length",
                format!("{len} bytes is out of bounds"),
            ));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let packet = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        Ok(Some(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn roundtrip_request(request: Request) {
        let packet = request.encode_packet(7).unwrap();
        let mut reader = PacketReader::new();
        reader.push(&packet);
        let body = reader.next_packet().unwrap().unwrap();
        assert_eq!(Request::decode_packet(&body).unwrap(), (7, request));
    }

    fn roundtrip_response(response: Response) {
        let packet = response.encode_packet(9).unwrap();
        assert_eq!(Response::decode_packet(&packet[4..]).unwrap(), (9, response));
    }

    #[test]
    fn init_and_version() {
        assert_eq!(
            Hello::init().encode_packet(packet_type::INIT).unwrap(),
            hex("00000005 01 00000003")
        );
        let version = Hello {
            version: 3,
            extensions: vec![("posix-rename@openssh.com".to_owned(), "1".to_owned())],
        };
        let packet = version.encode_packet(packet_type::VERSION).unwrap();
        assert_eq!(
            Hello::decode_packet(&packet[4..], packet_type::VERSION).unwrap(),
            version
        );
        assert!(Hello::decode_packet(&packet[4..], packet_type::INIT).is_err());
    }

    #[test]
    fn open_layout() {
        let request = Request::Open {
            path: "a".into(),
            flags: OpenFlags::READ | OpenFlags::WRITE,
            attrs: FileAttributes::default(),
        };
        assert_eq!(
            request.encode_packet(1).unwrap(),
            hex("00000012 03 00000001 00000001 61 00000003 00000000")
        );
    }

    #[test]
    fn requests_roundtrip() {
        let handle = vec![1, 2, 3];
        let attrs = FileAttributes {
            size: Some(10),
            uid_gid: Some((1, 2)),
            permissions: Some(0o100_644),
            atime_mtime: Some((3, 4)),
            extended: vec![("x@example.com".to_owned(), vec![5])],
        };
        for request in [
            Request::Open {
                path: "f".into(),
                flags: OpenFlags::CREATE | OpenFlags::TRUNCATE,
                attrs: attrs.clone(),
            },
            Request::Close { handle: handle.clone() },
            Request::Read {
                handle: handle.clone(),
                offset: 1 << 40,
                len: 32768,
            },
            Request::Write {
                handle: handle.clone(),
                offset: 5,
                data: vec![9; 3],
            },
            Request::Lstat { path: "l".into() },
            Request::Fstat { handle: handle.clone() },
            Request::Setstat {
                path: "s".into(),
                attrs: attrs.clone(),
            },
            Request::Fsetstat {
                handle: handle.clone(),
                attrs,
            },
            Request::Opendir { path: "d".into() },
            Request::Readdir { handle },
            Request::Remove { path: "r".into() },
            Request::Mkdir {
                path: "m".into(),
                attrs: FileAttributes::default(),
            },
            Request::Rmdir { path: "m".into() },
            Request::Realpath { path: ".".into() },
            Request::Stat { path: "s".into() },
            Request::Rename {
                from: "a".into(),
                to: "b".into(),
            },
            Request::Readlink { path: "l".into() },
            Request::Symlink {
                link: "l".into(),
                target: "t".into(),
            },
            Request::Extended {
                name: "statvfs@openssh.com".to_owned(),
                data: vec![0, 0, 0, 1, b'/'],
            },
        ] {
            roundtrip_request(request);
        }
        // OpenSSH order: target first.
        let symlink = Request::Symlink {
            link: "l".into(),
            target: "t".into(),
        };
        assert_eq!(
            symlink.encode_packet(2).unwrap(),
            hex("0000000f 14 00000002 00000001 74 00000001 6c")
        );
    }

    #[test]
    fn responses_roundtrip() {
        roundtrip_response(Response::Status {
            code: StatusCode::NO_SUCH_FILE,
            message: "No such file".to_owned(),
            language_tag: String::new(),
        });
        roundtrip_response(Response::Handle(vec![1]));
        roundtrip_response(Response::Data(vec![2; 100]));
        roundtrip_response(Response::Name(vec![NameEntry {
            filename: "a.txt".into(),
            longname: "-rw-r--r-- 1 u g 3 Jan 1 00:00 a.txt".to_owned(),
            attrs: FileAttributes {
                size: Some(3),
                permissions: Some(0o100_644),
                ..FileAttributes::default()
            },
        }]));
        roundtrip_response(Response::Attrs(FileAttributes {
            permissions: Some(0o040_755),
            ..FileAttributes::default()
        }));
        roundtrip_response(Response::ExtendedReply(vec![1, 2]));
        // A version 3 status without message and language tag.
        assert_eq!(
            Response::decode_packet(&hex("65 00000004 00000001")).unwrap(),
            (
                4,
                Response::Status {
                    code: StatusCode::EOF,
                    message: String::new(),
                    language_tag: String::new()
                }
            )
        );
    }

    #[test]
    fn file_types() {
        let dir = FileAttributes {
            permissions: Some(0o040_755),
            ..FileAttributes::default()
        };
        assert!(dir.is_dir() && !dir.is_file() && !dir.is_symlink());
        assert!(!FileAttributes::default().is_dir());
    }

    #[test]
    fn reader_waits_for_whole_packets_and_bounds_them() {
        let packet = Response::Data(vec![7; 10]).encode_packet(1).unwrap();
        let mut reader = PacketReader::new();
        reader.push(&packet[..3]);
        assert_eq!(reader.next_packet().unwrap(), None);
        reader.push(&packet[3..10]);
        assert_eq!(reader.next_packet().unwrap(), None);
        reader.push(&packet[10..]);
        reader.push(&packet);
        assert_eq!(reader.next_packet().unwrap().unwrap(), packet[4..]);
        assert_eq!(reader.next_packet().unwrap().unwrap(), packet[4..]);
        assert_eq!(reader.next_packet().unwrap(), None);
        let mut reader = PacketReader::new();
        reader.push(&u32::MAX.to_be_bytes());
        assert!(reader.next_packet().is_err());
    }
}
