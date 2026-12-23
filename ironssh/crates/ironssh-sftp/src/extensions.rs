//! OpenSSH's SFTP extensions (`PROTOCOL`, section 4 of OpenSSH's `PROTOCOL` file), carried in
//! [`Request::Extended`] and answered with a status,
//! [`Response::ExtendedReply`](crate::Response::ExtendedReply) or [`Response::Name`](crate::Response::Name).

use ironssh_core::{DecodeResult, EncodeResult, ReadCursor, WriteBuf};

use crate::{FileAttributes, Request, SftpPath};

pub const POSIX_RENAME: &str = "posix-rename@openssh.com";
pub const STATVFS: &str = "statvfs@openssh.com";
pub const FSTATVFS: &str = "fstatvfs@openssh.com";
pub const HARDLINK: &str = "hardlink@openssh.com";
pub const FSYNC: &str = "fsync@openssh.com";
pub const LSETSTAT: &str = "lsetstat@openssh.com";
pub const LIMITS: &str = "limits@openssh.com";
pub const EXPAND_PATH: &str = "expand-path@openssh.com";
pub const COPY_DATA: &str = "copy-data";
pub const HOME_DIRECTORY: &str = "home-directory";

/// An extended request, as typed fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedRequest {
    /// Renames, replacing `to` if it exists (status reply).
    PosixRename { from: SftpPath, to: SftpPath },
    /// File system statistics of the file system holding `path` ([`StatVfs`] reply).
    Statvfs { path: SftpPath },
    /// The same for an open file.
    Fstatvfs { handle: Vec<u8> },
    /// Creates the hard link `new` to `existing` (status reply).
    Hardlink { existing: SftpPath, new: SftpPath },
    /// Flushes an open file to storage (status reply).
    Fsync { handle: Vec<u8> },
    /// `setstat` that does not follow a final symbolic link (status reply).
    Lsetstat { path: SftpPath, attrs: FileAttributes },
    /// The server's limits ([`Limits`] reply).
    Limits,
    /// `realpath` that also expands `~` and `~user` (name reply).
    ExpandPath { path: SftpPath },
    /// Copies `length` bytes (0: to the end) from one open file to another, on the server (status reply).
    CopyData {
        from: Vec<u8>,
        from_offset: u64,
        length: u64,
        to: Vec<u8>,
        to_offset: u64,
    },
    /// The home directory of `user` (name reply).
    HomeDirectory { user: String },
}

impl ExtendedRequest {
    /// The extension name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::PosixRename { .. } => POSIX_RENAME,
            Self::Statvfs { .. } => STATVFS,
            Self::Fstatvfs { .. } => FSTATVFS,
            Self::Hardlink { .. } => HARDLINK,
            Self::Fsync { .. } => FSYNC,
            Self::Lsetstat { .. } => LSETSTAT,
            Self::Limits => LIMITS,
            Self::ExpandPath { .. } => EXPAND_PATH,
            Self::CopyData { .. } => COPY_DATA,
            Self::HomeDirectory { .. } => HOME_DIRECTORY,
        }
    }

    /// Decodes the extended request `name` (from [`Request::Extended`]); `None` for an extension this crate
    /// does not know.
    pub fn from_request(name: &str, data: &[u8]) -> DecodeResult<Option<Self>> {
        let mut src = ReadCursor::new(data);
        let path = |src: &mut ReadCursor<'_>| -> DecodeResult<SftpPath> { Ok(src.read_string()?.into()) };
        Ok(Some(match name {
            POSIX_RENAME => Self::PosixRename {
                from: path(&mut src)?,
                to: path(&mut src)?,
            },
            STATVFS => Self::Statvfs { path: path(&mut src)? },
            FSTATVFS => Self::Fstatvfs {
                handle: src.read_string()?.to_vec(),
            },
            HARDLINK => Self::Hardlink {
                existing: path(&mut src)?,
                new: path(&mut src)?,
            },
            FSYNC => Self::Fsync {
                handle: src.read_string()?.to_vec(),
            },
            LSETSTAT => Self::Lsetstat {
                path: path(&mut src)?,
                attrs: FileAttributes::decode(&mut src)?,
            },
            LIMITS => Self::Limits,
            EXPAND_PATH => Self::ExpandPath { path: path(&mut src)? },
            COPY_DATA => Self::CopyData {
                from: src.read_string()?.to_vec(),
                from_offset: src.read_u64()?,
                length: src.read_u64()?,
                to: src.read_string()?.to_vec(),
                to_offset: src.read_u64()?,
            },
            HOME_DIRECTORY => Self::HomeDirectory {
                user: String::from_utf8_lossy(src.read_string()?).into_owned(),
            },
            _ => return Ok(None),
        }))
    }

    /// The [`Request::Extended`] carrying it.
    pub fn to_request(&self) -> EncodeResult<Request> {
        let mut data = WriteBuf::new();
        match self {
            Self::PosixRename { from, to } => {
                data.write_string(from.as_bytes())?;
                data.write_string(to.as_bytes())?;
            }
            Self::Statvfs { path } | Self::ExpandPath { path } => data.write_string(path.as_bytes())?,
            Self::Fstatvfs { handle } | Self::Fsync { handle } => data.write_string(handle)?,
            Self::Hardlink { existing, new } => {
                data.write_string(existing.as_bytes())?;
                data.write_string(new.as_bytes())?;
            }
            Self::Lsetstat { path, attrs } => {
                data.write_string(path.as_bytes())?;
                attrs.encode(&mut data)?;
            }
            Self::Limits => {}
            Self::CopyData {
                from,
                from_offset,
                length,
                to,
                to_offset,
            } => {
                data.write_string(from)?;
                data.write_u64(*from_offset);
                data.write_u64(*length);
                data.write_string(to)?;
                data.write_u64(*to_offset);
            }
            Self::HomeDirectory { user } => data.write_utf8(user)?,
        }
        Ok(Request::Extended {
            name: self.name().to_owned(),
            data: data.into_inner(),
        })
    }
}

/// The answer to `statvfs@openssh.com`, as `statvfs(3)` gives it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatVfs {
    /// File system block size.
    pub block_size: u64,
    /// Fundamental block size, the unit of the block counts.
    pub fragment_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    /// Free blocks for unprivileged users.
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub files_available: u64,
    pub fs_id: u64,
    /// `ST_RDONLY` (1) and `ST_NOSUID` (2).
    pub flags: u64,
    pub name_max: u64,
}

impl StatVfs {
    /// Decodes the extended reply's data.
    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(data);
        let mut next = || src.read_u64();
        Ok(Self {
            block_size: next()?,
            fragment_size: next()?,
            blocks: next()?,
            blocks_free: next()?,
            blocks_available: next()?,
            files: next()?,
            files_free: next()?,
            files_available: next()?,
            fs_id: next()?,
            flags: next()?,
            name_max: next()?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        for value in [
            self.block_size,
            self.fragment_size,
            self.blocks,
            self.blocks_free,
            self.blocks_available,
            self.files,
            self.files_free,
            self.files_available,
            self.fs_id,
            self.flags,
            self.name_max,
        ] {
            dst.write_u64(value);
        }
        dst.into_inner()
    }

    /// Bytes available to unprivileged users.
    pub fn available_bytes(&self) -> u64 {
        self.blocks_available.saturating_mul(self.fragment_size)
    }

    /// Total size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.blocks.saturating_mul(self.fragment_size)
    }
}

/// The answer to `limits@openssh.com`; 0 means no limit (or unknown).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub max_packet_length: u64,
    pub max_read_length: u64,
    pub max_write_length: u64,
    pub max_open_handles: u64,
}

impl Limits {
    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(data);
        Ok(Self {
            max_packet_length: src.read_u64()?,
            max_read_length: src.read_u64()?,
            max_write_length: src.read_u64()?,
            max_open_handles: src.read_u64()?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u64(self.max_packet_length);
        dst.write_u64(self.max_read_length);
        dst.write_u64(self.max_write_length);
        dst.write_u64(self.max_open_handles);
        dst.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        let request = ExtendedRequest::PosixRename {
            from: "a".into(),
            to: "bc".into(),
        }
        .to_request()
        .unwrap();
        assert_eq!(
            request,
            Request::Extended {
                name: POSIX_RENAME.to_owned(),
                data: vec![0, 0, 0, 1, b'a', 0, 0, 0, 2, b'b', b'c'],
            }
        );
        let Request::Extended { name, data } = ExtendedRequest::CopyData {
            from: vec![1],
            from_offset: 2,
            length: 0,
            to: vec![3],
            to_offset: 4,
        }
        .to_request()
        .unwrap() else {
            unreachable!()
        };
        assert_eq!(name, COPY_DATA);
        assert_eq!(data.len(), 5 + 8 + 8 + 5 + 8);
        assert_eq!(
            ExtendedRequest::Limits.to_request().unwrap(),
            Request::Extended {
                name: LIMITS.to_owned(),
                data: Vec::new()
            }
        );
        // The packet round-trips through the generic request decoder.
        let packet = ExtendedRequest::ExpandPath { path: "~".into() }
            .to_request()
            .unwrap()
            .encode_packet(9)
            .unwrap();
        let (id, decoded) = Request::decode_packet(&packet[4..]).unwrap();
        assert_eq!(id, 9);
        assert!(matches!(decoded, Request::Extended { name, .. } if name == EXPAND_PATH));
    }

    #[test]
    fn every_request_decodes_back() {
        let attrs = FileAttributes {
            size: Some(7),
            ..FileAttributes::default()
        };
        for request in [
            ExtendedRequest::PosixRename {
                from: "a".into(),
                to: "b".into(),
            },
            ExtendedRequest::Statvfs { path: "/".into() },
            ExtendedRequest::Fstatvfs { handle: vec![1, 2] },
            ExtendedRequest::Hardlink {
                existing: "x".into(),
                new: "y".into(),
            },
            ExtendedRequest::Fsync { handle: vec![3] },
            ExtendedRequest::Lsetstat {
                path: "l".into(),
                attrs,
            },
            ExtendedRequest::Limits,
            ExtendedRequest::ExpandPath { path: "~".into() },
            ExtendedRequest::CopyData {
                from: vec![1],
                from_offset: 2,
                length: 3,
                to: vec![4],
                to_offset: 5,
            },
            ExtendedRequest::HomeDirectory { user: "u".to_owned() },
        ] {
            let Request::Extended { name, data } = request.to_request().unwrap() else {
                unreachable!()
            };
            assert_eq!(ExtendedRequest::from_request(&name, &data).unwrap(), Some(request));
        }
        assert_eq!(ExtendedRequest::from_request("other@example.com", &[]).unwrap(), None);
        assert!(ExtendedRequest::from_request(POSIX_RENAME, &[0, 0, 0, 9]).is_err());
    }

    #[test]
    fn replies() {
        let stat = StatVfs {
            block_size: 4096,
            fragment_size: 512,
            blocks: 1000,
            blocks_available: 10,
            name_max: 255,
            ..StatVfs::default()
        };
        assert_eq!(StatVfs::decode(&stat.encode()).unwrap(), stat);
        assert_eq!(stat.available_bytes(), 5120);
        assert_eq!(stat.total_bytes(), 512_000);
        assert!(StatVfs::decode(&[0; 80]).is_err());
        let limits = Limits {
            max_packet_length: 1,
            max_read_length: 2,
            max_write_length: 3,
            max_open_handles: 4,
        };
        assert_eq!(Limits::decode(&limits.encode()).unwrap(), limits);
    }
}
