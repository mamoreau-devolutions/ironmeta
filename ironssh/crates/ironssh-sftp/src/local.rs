//! [`LocalFs`]: a directory of the local file system served as the SFTP root, with blocking `std::fs` calls.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::server::{FileSystem, SftpResult};
use crate::{FileAttributes, NameEntry, OpenFlags, SftpPath, StatusCode};

/// Entries returned per `READDIR`.
const READDIR_BATCH: usize = 100;

/// A local directory served as `/`: every path the client names, relative ones from `/`, is resolved under
/// it, `..` stops at it, and a path whose existing part leads out of it through a symbolic link is refused.
/// Symbolic links are followed but not created; hard links are created within the root.
///
/// The checks run before each operation, so a process changing the directory meanwhile (replacing a
/// directory with a link) can race them: serve a directory only this server writes to, or run it as a user
/// confined by the operating system. Calls block: run the server on a thread that may block.
#[derive(Debug)]
pub struct LocalFs {
    root: PathBuf,
    /// The root as the operating system resolves it, to compare resolved paths with.
    canonical_root: PathBuf,
}

/// An open file.
#[derive(Debug)]
pub struct LocalFile {
    file: File,
    append: bool,
}

/// An open directory: its entries, listed when opened, handed out in batches.
#[derive(Debug)]
pub struct LocalDir {
    entries: Vec<NameEntry>,
}

fn status(error: &io::Error) -> StatusCode {
    match error.kind() {
        // A path below a file does not exist either, as OpenSSH answers.
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => StatusCode::NO_SUCH_FILE,
        io::ErrorKind::PermissionDenied => StatusCode::PERMISSION_DENIED,
        io::ErrorKind::Unsupported => StatusCode::OP_UNSUPPORTED,
        _ => StatusCode::FAILURE,
    }
}

/// `path` as `/`-separated components without `.` and `..` (which stops at the root).
fn virtual_components(path: &[u8]) -> SftpResult<Vec<&[u8]>> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            // A backslash or drive letter would leave the root on Windows, which also drops dots and spaces at
            // the end of a name: `...` would be the directory itself. NUL is never valid.
            part if part.contains(&0)
                || (cfg!(windows)
                    && (part.iter().any(|b| matches!(b, b'\\' | b':'))
                        || matches!(part.last(), Some(b'.' | b' ')))) =>
            {
                return Err(StatusCode::PERMISSION_DENIED);
            }
            part => parts.push(part),
        }
    }
    Ok(parts)
}

/// The local form of a name. Windows has names in Unicode only: no other exists there.
fn local_name(name: &[u8]) -> SftpResult<&std::ffi::OsStr> {
    #[cfg(unix)]
    {
        Ok(std::os::unix::ffi::OsStrExt::from_bytes(name))
    }
    #[cfg(not(unix))]
    {
        core::str::from_utf8(name)
            .map(std::ffi::OsStr::new)
            .map_err(|_| StatusCode::NO_SUCH_FILE)
    }
}

/// A local name or path for the client, as its bytes. Windows may have half a character in a name, which becomes U+FFFD.
fn name_for_client(name: &std::ffi::OsStr) -> SftpPath {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(name).into()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned().into()
    }
}

/// Windows has names for devices, such as `NUL`, in every directory: the system would open the device.
fn refuse_devices(path: &Path) -> SftpResult<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    match std::path::absolute(path) {
        Ok(absolute) if !absolute.as_os_str().to_string_lossy().starts_with(r"\\.\") => Ok(()),
        _ => Err(StatusCode::PERMISSION_DENIED),
    }
}

/// `path` for the client. Only on Windows is a backslash a separator.
fn with_slashes(path: &Path) -> SftpPath {
    let path = name_for_client(path.as_os_str());
    if !cfg!(windows) {
        return path;
    }
    let mut path = path.into_bytes();
    for byte in &mut path {
        if *byte == b'\\' {
            *byte = b'/';
        }
    }
    path.into()
}

fn unix_seconds(time: io::Result<SystemTime>) -> u32 {
    time.ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |elapsed| u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX))
}

fn attributes(metadata: &Metadata) -> FileAttributes {
    #[cfg(unix)]
    let (permissions, uid_gid) = {
        use std::os::unix::fs::MetadataExt as _;
        (metadata.mode(), Some((metadata.uid(), metadata.gid())))
    };
    #[cfg(not(unix))]
    let (permissions, uid_gid) = {
        let kind = if metadata.is_dir() {
            0o040_000
        } else if metadata.is_symlink() {
            0o120_000
        } else {
            0o100_000
        };
        let access = match (metadata.is_dir(), metadata.permissions().readonly()) {
            (true, _) => 0o755,
            (false, false) => 0o644,
            (false, true) => 0o444,
        };
        (kind | access, None)
    };
    FileAttributes {
        size: Some(metadata.len()),
        uid_gid,
        permissions: Some(permissions),
        atime_mtime: Some((unix_seconds(metadata.accessed()), unix_seconds(metadata.modified()))),
        extended: Vec::new(),
    }
}

/// An `ls -l` style line.
fn long_name(name: &SftpPath, attrs: &FileAttributes) -> String {
    let mode = attrs.permissions.unwrap_or(0);
    let kind = match mode & 0o170_000 {
        0o040_000 => 'd',
        0o120_000 => 'l',
        _ => '-',
    };
    let bits: String = (0..9)
        .map(|i| {
            if mode & (0o400 >> i) == 0 {
                '-'
            } else {
                ['r', 'w', 'x'][i % 3]
            }
        })
        .collect();
    format!("{kind}{bits} 1 owner group {:>8} {name}", attrs.size.unwrap_or(0))
}

/// Changes the owner, which only Unix has: elsewhere it fails, once the other attributes are applied.
fn change_owner(path: &Path, file: Option<&File>, (uid, gid): (u32, u32)) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{chown, fchown};
        match file {
            Some(file) => fchown(file, Some(uid), Some(gid)),
            None => chown(path, Some(uid), Some(gid)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, file, uid, gid);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Applies the attributes a client may set: size, times, permissions, owner.
fn apply_attributes(path: &Path, file: Option<&File>, attrs: &FileAttributes) -> io::Result<()> {
    if let Some(size) = attrs.size {
        match file {
            Some(file) => file.set_len(size)?,
            None => OpenOptions::new().write(true).open(path)?.set_len(size)?,
        }
    }
    // Times before permissions: a mode without write access set first would make the times fail half-way.
    if let Some((atime, mtime)) = attrs.atime_mtime {
        let times = fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(atime.into()))
            .set_modified(UNIX_EPOCH + Duration::from_secs(mtime.into()));
        match file {
            Some(file) => file.set_times(times)?,
            None => open_for_times(path)?.set_times(times)?,
        }
    }
    if let Some(mode) = attrs.permissions {
        let mut permissions = fs::metadata(path)?.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            permissions.set_mode(mode & 0o7777);
        }
        #[cfg(not(unix))]
        permissions.set_readonly(mode & 0o222 == 0);
        fs::set_permissions(path, permissions)?;
    }
    attrs.uid_gid.map_or(Ok(()), |owner| change_owner(path, file, owner))
}

/// Opens `path` (a file or a directory) only to set its times: no write access to the contents is needed
/// (a read-only file's owner may still set them), and directories open too.
fn open_for_times(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
    #[cfg(not(windows))]
    File::open(path)
}

impl LocalFs {
    /// Serves the directory `root`, which must exist.
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        let canonical_root = fs::canonicalize(&root)?;
        if !canonical_root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "the SFTP root is not a directory",
            ));
        }
        Ok(Self { root, canonical_root })
    }

    /// The local path of `path` for an operation on a final symbolic link itself (lstat, readlink, remove,
    /// rename): its parent is resolved and checked, the last name is not followed.
    fn resolve_link(&self, path: &[u8]) -> SftpResult<PathBuf> {
        let mut components = virtual_components(path)?;
        let Some(name) = components.pop() else {
            return self.resolve(path);
        };
        let mut local = self.resolve(&components.join(&b'/'))?;
        local.push(local_name(name)?);
        refuse_devices(&local)?;
        Ok(local)
    }

    /// The local path of a client's path, checked to stay under the root: the longest part that exists must
    /// resolve (through any symbolic links) under it.
    fn resolve(&self, path: &[u8]) -> SftpResult<PathBuf> {
        let mut local = self.root.clone();
        for name in virtual_components(path)? {
            local.push(local_name(name)?);
        }
        refuse_devices(&local)?;
        let mut existing = local.as_path();
        loop {
            match fs::canonicalize(existing) {
                Ok(canonical) if canonical.starts_with(&self.canonical_root) => return Ok(local),
                Ok(_) => return Err(StatusCode::PERMISSION_DENIED),
                // Something is there but does not resolve: a dangling symbolic link, whose target (possibly
                // out of the root) a create would follow. Only names that do not exist fall back to their
                // parent.
                Err(_) if fs::symlink_metadata(existing).is_ok() => return Err(StatusCode::PERMISSION_DENIED),
                Err(_) => match existing.parent() {
                    Some(parent) if parent.starts_with(&self.root) => existing = parent,
                    _ => return Err(StatusCode::PERMISSION_DENIED),
                },
            }
        }
    }
}

impl FileSystem for LocalFs {
    type File = LocalFile;
    type Dir = LocalDir;

    fn open(&mut self, path: &[u8], flags: OpenFlags, attrs: &FileAttributes) -> SftpResult<LocalFile> {
        let local = self.resolve(path)?;
        let write = flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::APPEND);
        let create = flags.contains(OpenFlags::CREATE);
        let exclusive = flags.contains(OpenFlags::EXCLUSIVE);
        let existed = local.exists();
        if create && !write && (exclusive || !existed) {
            // The standard library only creates files it opens for writing.
            let mut options = OpenOptions::new();
            options.write(true).create(!exclusive).create_new(exclusive);
            options.open(&local).map_err(|e| status(&e))?;
        }
        let mut options = OpenOptions::new();
        options
            .read(flags.contains(OpenFlags::READ) || !write)
            .write(write)
            .truncate(write && flags.contains(OpenFlags::TRUNCATE));
        if create && write && exclusive {
            options.create_new(true);
        } else {
            options.create(create && write);
        }
        let file = options.open(&local).map_err(|e| status(&e))?;
        if !existed && attrs.permissions.is_some() {
            let only_mode = FileAttributes {
                permissions: attrs.permissions,
                ..FileAttributes::default()
            };
            apply_attributes(&local, Some(&file), &only_mode).map_err(|e| status(&e))?;
        }
        Ok(LocalFile {
            file,
            append: flags.contains(OpenFlags::APPEND),
        })
    }

    fn read(&mut self, file: &mut LocalFile, offset: u64, len: u32) -> SftpResult<Vec<u8>> {
        file.file.seek(SeekFrom::Start(offset)).map_err(|e| status(&e))?;
        let mut data = Vec::new();
        (&mut file.file)
            .take(u64::from(len))
            .read_to_end(&mut data)
            .map_err(|e| status(&e))?;
        Ok(data)
    }

    fn write(&mut self, file: &mut LocalFile, offset: u64, data: &[u8]) -> SftpResult<()> {
        let position = if file.append {
            SeekFrom::End(0)
        } else {
            SeekFrom::Start(offset)
        };
        file.file.seek(position).map_err(|e| status(&e))?;
        file.file.write_all(data).map_err(|e| status(&e))
    }

    fn fstat(&mut self, file: &mut LocalFile) -> SftpResult<FileAttributes> {
        file.file.metadata().map(|m| attributes(&m)).map_err(|e| status(&e))
    }

    fn fsetstat(&mut self, file: &mut LocalFile, attrs: &FileAttributes) -> SftpResult<()> {
        if let Some(size) = attrs.size {
            file.file.set_len(size).map_err(|e| status(&e))?;
        }
        if let Some((atime, mtime)) = attrs.atime_mtime {
            let times = fs::FileTimes::new()
                .set_accessed(UNIX_EPOCH + Duration::from_secs(atime.into()))
                .set_modified(UNIX_EPOCH + Duration::from_secs(mtime.into()));
            file.file.set_times(times).map_err(|e| status(&e))?;
        }
        if let Some(mode) = attrs.permissions {
            let mut permissions = file.file.metadata().map_err(|e| status(&e))?.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                permissions.set_mode(mode & 0o7777);
            }
            #[cfg(not(unix))]
            permissions.set_readonly(mode & 0o222 == 0);
            file.file.set_permissions(permissions).map_err(|e| status(&e))?;
        }
        if let Some(owner) = attrs.uid_gid {
            change_owner(Path::new(""), Some(&file.file), owner).map_err(|e| status(&e))?;
        }
        Ok(())
    }

    fn fsync(&mut self, file: &mut LocalFile) -> SftpResult<()> {
        file.file.sync_all().map_err(|e| status(&e))
    }

    fn opendir(&mut self, path: &[u8]) -> SftpResult<LocalDir> {
        let local = self.resolve(path)?;
        let mut entries = Vec::new();
        for (name, metadata) in [(".", fs::metadata(&local)), ("..", fs::metadata(&local))] {
            let attrs = attributes(&metadata.map_err(|e| status(&e))?);
            let filename = SftpPath::from(name);
            entries.push(NameEntry {
                longname: long_name(&filename, &attrs),
                filename,
                attrs,
            });
        }
        for entry in fs::read_dir(&local).map_err(|e| status(&e))? {
            let entry = entry.map_err(|e| status(&e))?;
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let filename = name_for_client(&entry.file_name());
            let attrs = attributes(&metadata);
            entries.push(NameEntry {
                longname: long_name(&filename, &attrs),
                filename,
                attrs,
            });
        }
        entries.reverse();
        Ok(LocalDir { entries })
    }

    fn readdir(&mut self, dir: &mut LocalDir) -> SftpResult<Vec<NameEntry>> {
        let keep = dir.entries.len().saturating_sub(READDIR_BATCH);
        let mut batch = dir.entries.split_off(keep);
        batch.reverse();
        Ok(batch)
    }

    fn stat(&mut self, path: &[u8]) -> SftpResult<FileAttributes> {
        fs::metadata(self.resolve(path)?)
            .map(|m| attributes(&m))
            .map_err(|e| status(&e))
    }

    fn lstat(&mut self, path: &[u8]) -> SftpResult<FileAttributes> {
        fs::symlink_metadata(self.resolve_link(path)?)
            .map(|m| attributes(&m))
            .map_err(|e| status(&e))
    }

    fn setstat(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()> {
        apply_attributes(&self.resolve(path)?, None, attrs).map_err(|e| status(&e))
    }

    fn remove(&mut self, path: &[u8]) -> SftpResult<()> {
        fs::remove_file(self.resolve_link(path)?).map_err(|e| status(&e))
    }

    fn mkdir(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()> {
        let local = self.resolve(path)?;
        fs::create_dir(&local).map_err(|e| status(&e))?;
        if attrs.permissions.is_some() {
            let only_mode = FileAttributes {
                permissions: attrs.permissions,
                ..FileAttributes::default()
            };
            apply_attributes(&local, None, &only_mode).map_err(|e| status(&e))?;
        }
        Ok(())
    }

    fn rmdir(&mut self, path: &[u8]) -> SftpResult<()> {
        // The served root stays, even empty: without it every later request would fail.
        if virtual_components(path)?.is_empty() {
            return Err(StatusCode::FAILURE);
        }
        fs::remove_dir(self.resolve(path)?).map_err(|e| status(&e))
    }

    fn realpath(&mut self, path: &[u8]) -> SftpResult<SftpPath> {
        Ok(SftpPath::from("/").join(virtual_components(path)?.join(&b'/')))
    }

    fn rename(&mut self, from: &[u8], to: &[u8], overwrite: bool) -> SftpResult<()> {
        // As for `rmdir`, the served root stays where it is.
        if virtual_components(from)?.is_empty() || virtual_components(to)?.is_empty() {
            return Err(StatusCode::FAILURE);
        }
        let (from, to) = (self.resolve_link(from)?, self.resolve_link(to)?);
        if !overwrite && fs::symlink_metadata(&to).is_ok() {
            return Err(StatusCode::FAILURE);
        }
        fs::rename(from, to).map_err(|e| status(&e))
    }

    /// The target as stored when it is relative; an absolute one is given as a path under the root, and
    /// refused if it points out of it.
    fn readlink(&mut self, path: &[u8]) -> SftpResult<SftpPath> {
        let target = fs::read_link(self.resolve_link(path)?).map_err(|e| status(&e))?;
        if target.is_relative() {
            return Ok(with_slashes(&target));
        }
        let inside = target
            .strip_prefix(&self.canonical_root)
            .or_else(|_| target.strip_prefix(&self.root))
            .map_err(|_| StatusCode::PERMISSION_DENIED)?;
        Ok(SftpPath::from("/").join(with_slashes(inside)))
    }

    fn symlink(&mut self, _link: &[u8], _target: &[u8]) -> SftpResult<()> {
        Err(StatusCode::OP_UNSUPPORTED)
    }

    fn hardlink(&mut self, existing: &[u8], new: &[u8]) -> SftpResult<()> {
        fs::hard_link(self.resolve(existing)?, self.resolve(new)?).map_err(|e| status(&e))
    }

    /// The root, `/`, for any user: the one directory this file system serves.
    fn home_directory(&mut self, _user: &str) -> SftpResult<SftpPath> {
        Ok("/".into())
    }

    /// Everything but `statvfs` and `fstatvfs`, which the standard library cannot answer.
    fn serves(&self, extension: &str) -> bool {
        !matches!(extension, crate::extensions::STATVFS | crate::extensions::FSTATVFS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ironssh-sftp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn files_directories_and_the_root() {
        let dir = scratch("local");
        fs::create_dir(dir.join("sub")).expect("mkdir");
        let mut local = LocalFs::new(&dir).expect("root");
        let create = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
        let mut file = local
            .open(b"/sub/a.txt", create, &FileAttributes::default())
            .expect("create");
        local.write(&mut file, 0, b"hello world").expect("write");
        local.write(&mut file, 6, b"there").expect("write");
        local.close(file).expect("close");
        let mut file = local
            .open(b"sub/../sub/a.txt", OpenFlags::READ, &FileAttributes::default())
            .expect("open");
        assert_eq!(local.read(&mut file, 0, 100).expect("read"), b"hello there");
        assert_eq!(local.read(&mut file, 6, 3).expect("read"), b"the");
        assert!(local.read(&mut file, 100, 3).expect("read").is_empty());
        assert_eq!(local.fstat(&mut file).expect("fstat").size, Some(11));
        local.close(file).expect("close");

        // `..` stops at the root: this is the root's `a.txt`, which does not exist.
        assert_eq!(local.stat(b"/../../a.txt").err(), Some(StatusCode::NO_SUCH_FILE));
        assert_eq!(local.realpath(b"../sub/./x").expect("realpath"), "/sub/x");
        let mut listing = local.opendir(b"/sub").expect("opendir");
        let names: Vec<SftpPath> = local
            .readdir(&mut listing)
            .expect("readdir")
            .into_iter()
            .map(|e| e.filename)
            .collect();
        assert_eq!(names, [".", "..", "a.txt"]);
        assert!(local.readdir(&mut listing).expect("readdir").is_empty());

        local.rename(b"/sub/a.txt", b"/b.txt", false).expect("rename");
        let mut other = local
            .open(b"/c.txt", create, &FileAttributes::default())
            .expect("create");
        local.close(local_file(&mut other)).expect("close");
        assert_eq!(
            local.rename(b"/b.txt", b"/c.txt", false).err(),
            Some(StatusCode::FAILURE)
        );
        local.rename(b"/b.txt", b"/c.txt", true).expect("posix-rename");
        local
            .setstat(
                b"/c.txt",
                &FileAttributes {
                    size: Some(4),
                    ..FileAttributes::default()
                },
            )
            .expect("truncate");
        assert_eq!(local.stat(b"/c.txt").expect("stat").size, Some(4));
        local.mkdir(b"/d", &FileAttributes::default()).expect("mkdir");
        local.rmdir(b"/d").expect("rmdir");
        local.remove(b"/c.txt").expect("remove");
        assert_eq!(local.remove(b"/c.txt").err(), Some(StatusCode::NO_SUCH_FILE));
        let _ = fs::remove_dir_all(&dir);
    }

    fn local_file(file: &mut LocalFile) -> LocalFile {
        LocalFile {
            file: file.file.try_clone().expect("clone"),
            append: false,
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_stay_under_the_root() {
        let dir = scratch("windows");
        let mut local = LocalFs::new(&dir).expect("root");
        for path in [
            "/C:/Windows/win.ini",
            "C:\\Windows\\win.ini",
            "/sub\\..\\..\\x",
            "/\\\\server\\share",
        ] {
            assert_eq!(
                local.stat(path.as_bytes()).err(),
                Some(StatusCode::PERMISSION_DENIED),
                "{path}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 16 bug: Windows drops dots and spaces at the end of a name, so `/...` was the served root, which
    /// `rmdir` removed and `rename` moved.
    #[cfg(windows)]
    #[test]
    fn names_that_windows_shortens_are_refused() {
        let dir = scratch("dots");
        let mut local = LocalFs::new(&dir).expect("root");
        for path in ["/...", "/ ", "/.. ", "/. ", "/. .", "/a.", "/a ", "/a /b"] {
            assert_eq!(
                local.rmdir(path.as_bytes()),
                Err(StatusCode::PERMISSION_DENIED),
                "{path}"
            );
            assert!(local.rename(path.as_bytes(), b"/moved", true).is_err(), "{path}");
            assert!(
                local.mkdir(path.as_bytes(), &FileAttributes::default()).is_err(),
                "{path}"
            );
            assert!(dir.is_dir(), "{path}");
        }
        for path in ["/.a", "/ a", "/a. b"] {
            local.mkdir(path.as_bytes(), &FileAttributes::default()).expect("mkdir");
            local.rmdir(path.as_bytes()).expect("rmdir");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// On Unix, a name is any bytes but `/` and NUL (not on macOS, whose file system takes UTF-8 only).
    #[cfg(target_os = "linux")]
    #[test]
    fn names_that_are_not_utf8() {
        let dir = std::env::temp_dir().join(format!("ironssh-sftp-bytes-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let mut local = LocalFs::new(&dir).expect("root");
        let create = OpenFlags::WRITE | OpenFlags::CREATE;
        for name in [b"/\xE9".as_slice(), b"/\xE8", "/\u{fffd}".as_bytes()] {
            local.open(name, create, &FileAttributes::default()).expect("create");
        }
        let mut listing = local.opendir(b"/").expect("opendir");
        let mut names: Vec<_> = local.readdir(&mut listing).expect("readdir");
        names.retain(|entry| entry.filename != "." && entry.filename != "..");
        assert_eq!(names.len(), 3);
        for entry in names {
            let path = SftpPath::from("/").join(&entry.filename);
            assert!(entry.longname.ends_with(&format!(" {}", entry.filename)));
            assert_eq!(local.realpath(path.as_bytes()).as_ref(), Ok(&path));
            local.rename(path.as_bytes(), b"/\xFF", false).expect("rename");
            std::os::unix::fs::symlink(Path::new(local_name(b"\xFF").expect("name")), dir.join("l")).expect("symlink");
            assert_eq!(local.readlink(b"/l").expect("readlink").as_bytes(), b"\xFF");
            local.remove(b"/l").expect("remove the link");
            local.remove(b"/\xFF").expect("remove");
        }
        fs::remove_dir(&dir).expect("nothing left");
    }

    /// Windows has no such names.
    #[cfg(windows)]
    #[test]
    fn a_name_that_is_not_utf8_is_not_found() {
        let dir = std::env::temp_dir().join(format!("ironssh-sftp-bytes-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let mut local = LocalFs::new(&dir).expect("root");
        fs::write(dir.join("\u{fffd}"), b"x").expect("file");
        assert_eq!(local.stat(b"/\xE9").err(), Some(StatusCode::NO_SUCH_FILE));
        assert_eq!(local.remove(b"/\xE9"), Err(StatusCode::NO_SUCH_FILE));
        assert_eq!(local.stat("/\u{fffd}".as_bytes()).expect("stat").size, Some(1));
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Round 16 bug: `rename` moved the served root when a path came to it.
    #[test]
    fn the_root_cannot_be_renamed() {
        let dir = scratch("rename-root");
        let mut local = LocalFs::new(&dir).expect("root");
        for (from, to) in [("/", "/sub"), ("/", "/"), ("/sub", "/")] {
            assert!(
                local.rename(from.as_bytes(), to.as_bytes(), true).is_err(),
                "{from} {to}"
            );
            assert!(dir.is_dir());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 20 bug: `NUL` was the device, which took a file and lost it.
    #[cfg(windows)]
    #[test]
    fn names_of_windows_devices_are_refused() {
        let dir = scratch("devices");
        fs::create_dir(dir.join("sub")).expect("mkdir");
        let mut local = LocalFs::new(&dir).expect("root");
        for path in ["/NUL", "/nul", "/sub/NUL"] {
            let opened = local.open(
                path.as_bytes(),
                OpenFlags::WRITE | OpenFlags::CREATE,
                &FileAttributes::default(),
            );
            assert_eq!(opened.err(), Some(StatusCode::PERMISSION_DENIED), "{path}");
            assert_eq!(
                local.remove(path.as_bytes()),
                Err(StatusCode::PERMISSION_DENIED),
                "{path}"
            );
        }
        local.mkdir(b"/NULL", &FileAttributes::default()).expect("mkdir");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 16 bug: a backslash, an ordinary character of a name on Unix, came back as a slash.
    #[cfg(unix)]
    #[test]
    fn backslashes_in_links_stay() {
        let dir = scratch("backslash");
        std::os::unix::fs::symlink("a\\b", dir.join("relative")).expect("symlink");
        fs::write(dir.join("c\\d"), b"x").expect("write");
        let inside = fs::canonicalize(&dir).expect("root").join("c\\d");
        std::os::unix::fs::symlink(inside, dir.join("absolute")).expect("symlink");
        let mut local = LocalFs::new(&dir).expect("root");
        assert_eq!(local.readlink(b"/relative"), Ok("a\\b".into()));
        assert_eq!(local.readlink(b"/absolute"), Ok("/c\\d".into()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_out_of_the_root_are_refused() {
        let dir = scratch("links");
        let outside = scratch("outside");
        fs::write(outside.join("secret"), b"x").expect("write");
        std::os::unix::fs::symlink(&outside, dir.join("escape")).expect("symlink");
        std::os::unix::fs::symlink("inner", dir.join("relative")).expect("symlink");
        fs::write(dir.join("inner"), b"y").expect("write");
        let mut local = LocalFs::new(&dir).expect("root");
        assert_eq!(local.stat(b"/escape/secret").err(), Some(StatusCode::PERMISSION_DENIED));
        assert_eq!(local.stat(b"/escape/new").err(), Some(StatusCode::PERMISSION_DENIED));
        assert_eq!(local.stat(b"/relative").expect("stat").size, Some(1));
        assert_eq!(local.readlink(b"/relative").expect("readlink"), "inner");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    /// Round 2 bug: `rmdir /` removed the served root once it was empty, and every request failed after.
    #[test]
    fn the_root_cannot_be_removed() {
        use crate::server::FileSystem as _;

        let dir = scratch("rmdir-root");
        let mut local = LocalFs::new(&dir).expect("root");
        for root in ["/", ".", "/sub/.."] {
            assert_eq!(local.rmdir(root.as_bytes()), Err(StatusCode::FAILURE), "{root}");
        }
        assert!(dir.is_dir());
        local.mkdir(b"/sub", &FileAttributes::default()).expect("mkdir");
        local.rmdir(b"/sub").expect("rmdir");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 3 bug: setting times through SETSTAT opened the path for writing, which fails on a directory (so
    /// `put -rp` could not keep directory times) and on a read-only file; and permissions went first, so
    /// a read-only mode with times changed the mode and then failed.
    #[test]
    fn times_on_directories_and_read_only_files() {
        use crate::server::FileSystem as _;

        let dir = scratch("times");
        let mut local = LocalFs::new(&dir).expect("root");
        local.mkdir(b"/d", &FileAttributes::default()).expect("mkdir");
        let times = FileAttributes {
            atime_mtime: Some((1_000_000, 2_000_000)),
            ..FileAttributes::default()
        };
        local.setstat(b"/d", &times).expect("directory times");
        assert_eq!(
            local.stat(b"/d").expect("stat").atime_mtime.map(|t| t.1),
            Some(2_000_000)
        );
        fs::write(dir.join("f"), b"x").expect("file");
        let read_only_with_times = FileAttributes {
            permissions: Some(0o444),
            atime_mtime: Some((1_000_000, 3_000_000)),
            ..FileAttributes::default()
        };
        local
            .setstat(b"/f", &read_only_with_times)
            .expect("read-only and times");
        assert_eq!(
            local.stat(b"/f").expect("stat").atime_mtime.map(|t| t.1),
            Some(3_000_000)
        );
        // And again, now that the file is read-only.
        local.setstat(b"/f", &times).expect("times on a read-only file");
        assert_eq!(
            local.stat(b"/f").expect("stat").atime_mtime.map(|t| t.1),
            Some(2_000_000)
        );
        let writable = FileAttributes {
            permissions: Some(0o644),
            ..FileAttributes::default()
        };
        local.setstat(b"/f", &writable).expect("writable again");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 3 bug: a dangling symbolic link resolved as its parent, inside the root, so opening it with
    /// CREATE created its target, out of the root.
    #[cfg(unix)]
    #[test]
    fn dangling_links_out_of_the_root_are_refused() {
        use crate::server::FileSystem as _;

        let dir = scratch("dangling");
        let outside = scratch("dangling-outside");
        let target = outside.join("created");
        std::os::unix::fs::symlink(&target, dir.join("l")).expect("symlink");
        let mut local = LocalFs::new(&dir).expect("root");
        let flags = OpenFlags::WRITE | OpenFlags::CREATE;
        assert!(local.open(b"/l", flags, &FileAttributes::default()).is_err());
        assert!(!target.exists(), "created out of the root");
        // A name that does not exist yet is still fine.
        local.open(b"/new", flags, &FileAttributes::default()).expect("create");
        // The link itself can still be looked at and removed.
        local.lstat(b"/l").expect("lstat");
        // Its target, a path of the server, is not told.
        assert_eq!(local.readlink(b"/l"), Err(StatusCode::PERMISSION_DENIED));
        local.remove(b"/l").expect("remove");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    /// Round 11 bugs: `CREAT` without `WRITE` created nothing, and with `EXCL` always failed; a path below a
    /// file was a failure rather than missing (on Unix).
    #[test]
    fn creating_for_reading_and_paths_below_a_file() {
        let dir = scratch("create-read");
        let mut local = LocalFs::new(&dir).expect("root");
        let none = FileAttributes::default();
        for (path, flags) in [
            ("/a", OpenFlags::READ | OpenFlags::CREATE),
            ("/b", OpenFlags::READ | OpenFlags::CREATE | OpenFlags::EXCLUSIVE),
        ] {
            let mut file = local.open(path.as_bytes(), flags, &none).expect("created");
            assert!(local.read(&mut file, 0, 10).expect("read").is_empty());
            assert!(local.write(&mut file, 0, b"x").is_err());
            local.close(file).expect("close");
            assert_eq!(local.stat(path.as_bytes()).expect("stat").size, Some(0));
        }
        // Existing: opened, unless it must not exist.
        assert!(local.open(b"/a", OpenFlags::READ | OpenFlags::CREATE, &none).is_ok());
        let exclusive = OpenFlags::READ | OpenFlags::CREATE | OpenFlags::EXCLUSIVE;
        assert_eq!(local.open(b"/a", exclusive, &none).err(), Some(StatusCode::FAILURE));

        assert_eq!(local.stat(b"/a/below").err(), Some(StatusCode::NO_SUCH_FILE));
        assert_eq!(
            local.open(b"/a/below", OpenFlags::READ, &none).err(),
            Some(StatusCode::NO_SUCH_FILE)
        );
        fs::remove_dir_all(dir).expect("cleanup");
    }

    /// Round 13 bug: a change of owner succeeded without changing anything.
    #[test]
    fn a_change_of_owner_is_no_empty_promise() {
        let dir = scratch("owner");
        fs::write(dir.join("f"), b"x").expect("write");
        let mut local = LocalFs::new(&dir).expect("root");
        let mut file = local
            .open(b"/f", OpenFlags::READ | OpenFlags::WRITE, &FileAttributes::default())
            .expect("open");
        let (uid, gid) = local.stat(b"/f").expect("stat").uid_gid.unwrap_or((1000, 1000));
        let other = FileAttributes {
            uid_gid: Some((uid + 1, gid)),
            atime_mtime: Some((5, 6)),
            ..FileAttributes::default()
        };
        // Only a privileged user may give a file away.
        for result in [local.setstat(b"/f", &other), local.fsetstat(&mut file, &other)] {
            let now = local.stat(b"/f").expect("stat");
            assert_eq!(result.is_ok(), now.uid_gid == other.uid_gid, "{result:?}");
            assert_eq!(now.atime_mtime.map(|(_, mtime)| mtime), Some(6), "the rest is applied");
        }
        if let Some(own) = local.stat(b"/f").expect("stat").uid_gid {
            let own = FileAttributes {
                uid_gid: Some(own),
                ..FileAttributes::default()
            };
            local.setstat(b"/f", &own).expect("the present owner");
            local.fsetstat(&mut file, &own).expect("the present owner");
        }
        fs::remove_dir_all(dir).expect("cleanup");
    }
}
