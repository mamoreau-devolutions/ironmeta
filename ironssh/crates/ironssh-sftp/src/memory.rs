//! An in-memory [`FileSystem`] for tests: absolute paths with `/` separators, files, directories and
//! symbolic links, with optional short reads and small directory batches to exercise clients.

use std::collections::BTreeMap;

use crate::extensions::StatVfs;
use crate::server::{FileSystem, SftpResult};
use crate::{FileAttributes, NameEntry, OpenFlags, SftpPath, StatusCode};

const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;

/// What a path holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    File(Vec<u8>),
    Dir,
    Symlink(SftpPath),
}

/// An open file of [`MemoryFs`]: it stands for whatever its path holds, so once the file is renamed or removed
/// requests on it fail (or reach the file now there).
#[derive(Debug)]
pub struct MemoryFile {
    path: SftpPath,
    flags: OpenFlags,
}

/// An open directory of [`MemoryFs`]: the entries left to list.
#[derive(Debug)]
pub struct MemoryDir {
    entries: Vec<NameEntry>,
}

/// The symbolic links followed in a path, as in Linux.
const MAX_LINKS: usize = 40;

/// Files in memory, under `/` (the working directory). Relative paths are taken from `/`; `.` and `..`
/// components are resolved, before any symbolic link.
#[derive(Debug, Clone)]
pub struct MemoryFs {
    nodes: BTreeMap<SftpPath, Node>,
    /// The most bytes one read returns (to test short reads).
    max_read: usize,
    /// The most entries one `READDIR` returns.
    readdir_batch: usize,
    /// The most bytes all files may hold together.
    capacity: usize,
}

/// The default [`MemoryFs::set_capacity`]: 256 MiB.
pub const DEFAULT_CAPACITY: usize = 256 << 20;

impl Default for MemoryFs {
    fn default() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert("/".into(), Node::Dir);
        Self {
            nodes,
            max_read: usize::MAX,
            readdir_batch: 64,
            capacity: DEFAULT_CAPACITY,
        }
    }
}

fn attrs_of(node: &Node) -> FileAttributes {
    let (kind, mode, size) = match node {
        Node::File(data) => (S_IFREG, 0o644, data.len() as u64),
        Node::Dir => (S_IFDIR, 0o755, 0),
        Node::Symlink(target) => (S_IFLNK, 0o777, target.as_bytes().len() as u64),
    };
    FileAttributes {
        size: Some(size),
        permissions: Some(kind | mode),
        ..FileAttributes::default()
    }
}

/// `path` made absolute and normal: `/a/b`, `/` for the root.
fn normalize(path: &[u8]) -> SftpPath {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    SftpPath::from("/").join(parts.join(&b'/'))
}

fn parent(path: &SftpPath) -> &[u8] {
    match path.as_bytes().iter().rposition(|&b| b == b'/') {
        Some(0) | None => b"/",
        Some(i) => path.as_bytes().get(..i).unwrap_or(b"/"),
    }
}

/// What the paths under `directory` start with.
fn prefix_of(directory: &SftpPath) -> SftpPath {
    directory.join("")
}

impl MemoryFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Limits what all files hold together to `capacity` bytes (default [`DEFAULT_CAPACITY`]): a write or a
    /// size change past it fails with `SSH_FX_FAILURE`, so a client cannot make the server allocate memory by
    /// writing at a large offset.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Bytes held: file contents, but also every path name and link target, or a client could fill memory
    /// with empty files or links under long names.
    fn used(&self) -> usize {
        self.nodes
            .iter()
            .map(|(path, node)| {
                path.as_bytes().len()
                    + match node {
                        Node::File(data) => data.len(),
                        Node::Symlink(target) => target.as_bytes().len(),
                        Node::Dir => 0,
                    }
            })
            .sum()
    }

    /// Room for a new node costing `cost` bytes (its name, its contents or target).
    fn check_new(&self, cost: usize) -> SftpResult<()> {
        if self.used().saturating_add(cost) > self.capacity {
            return Err(StatusCode::FAILURE);
        }
        Ok(())
    }

    /// Fails unless a file of `current` bytes may grow to `new` bytes.
    fn check_growth(&self, current: usize, new: usize) -> SftpResult<()> {
        if new > current && self.used().saturating_sub(current).saturating_add(new) > self.capacity {
            return Err(StatusCode::FAILURE);
        }
        Ok(())
    }

    /// Makes reads return at most `max_read` bytes, to test clients' handling of short reads.
    pub fn set_max_read(&mut self, max_read: usize) {
        self.max_read = max_read.max(1);
    }

    /// Makes `READDIR` return at most `batch` entries at a time (64 by default).
    pub fn set_readdir_batch(&mut self, batch: usize) {
        self.readdir_batch = batch.max(1);
    }

    /// What `path` holds (not following a final symbolic link).
    pub fn get(&self, path: impl AsRef<[u8]>) -> Option<&Node> {
        self.nodes.get(&normalize(path.as_ref()))
    }

    /// Adds or replaces a file; its directory must exist.
    pub fn insert_file(&mut self, path: impl AsRef<[u8]>, data: impl Into<Vec<u8>>) -> SftpResult<()> {
        let path = normalize(path.as_ref());
        self.require_dir(parent(&path))?;
        self.nodes.insert(path, Node::File(data.into()));
        Ok(())
    }

    /// Every path and what it holds.
    pub fn nodes(&self) -> &BTreeMap<SftpPath, Node> {
        &self.nodes
    }

    fn require_dir(&self, path: &[u8]) -> SftpResult<()> {
        match self.nodes.get(path) {
            Some(Node::Dir) => Ok(()),
            // Nothing exists below a file, as OpenSSH answers.
            Some(_) | None => Err(StatusCode::NO_SUCH_FILE),
        }
    }

    /// `path` normalized, with every symbolic link in it followed.
    fn resolve(&self, path: &[u8]) -> SftpResult<SftpPath> {
        self.follow(path, true)
    }

    /// `path` normalized, with the symbolic links before its last name followed, for an operation on that name.
    fn resolve_link(&self, path: &[u8]) -> SftpResult<SftpPath> {
        self.follow(path, false)
    }

    fn follow(&self, path: &[u8], last: bool) -> SftpResult<SftpPath> {
        fn names(path: &SftpPath) -> impl Iterator<Item = &[u8]> {
            path.as_bytes()
                .rsplit(|&b| b == b'/')
                .filter(|name| !matches!(*name, b"" | b"."))
        }

        let path = normalize(path);
        // What is left to follow, the next name last.
        let mut left: Vec<&[u8]> = names(&path).collect();
        // Without the slash of the root.
        let mut current = Vec::new();
        let mut exists = true;
        let mut links = 0;
        while let Some(name) = left.pop() {
            // Only targets of links have some left.
            if name == b".." {
                if !exists {
                    return Err(StatusCode::NO_SUCH_FILE);
                }
                current.truncate(current.iter().rposition(|&b| b == b'/').unwrap_or(0));
                continue;
            }
            let directory = current.len();
            current.push(b'/');
            current.extend_from_slice(name);
            // Nothing is below what does not exist.
            if !exists {
                continue;
            }
            match self.nodes.get(current.as_slice()) {
                Some(Node::Symlink(target)) if last || !left.is_empty() => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(StatusCode::FAILURE);
                    }
                    current.truncate(if target.starts_with("/") { 0 } else { directory });
                    left.extend(names(target));
                }
                node => exists = node.is_some(),
            }
        }
        if current.is_empty() {
            current.push(b'/');
        }
        Ok(current.into())
    }

    /// Changes the size of the file at `path`, itself without links.
    fn set_size(&mut self, path: &SftpPath, attrs: &FileAttributes) -> SftpResult<()> {
        if let (Some(Node::File(data)), Some(size)) = (self.nodes.get(path), attrs.size) {
            let size = usize::try_from(size).map_err(|_| StatusCode::FAILURE)?;
            self.check_growth(data.len(), size)?;
        }
        match (self.nodes.get_mut(path), attrs.size) {
            (Some(Node::File(data)), Some(size)) => {
                data.resize(usize::try_from(size).map_err(|_| StatusCode::FAILURE)?, 0);
                // The capacity of this file system counts lengths: what was cut off must not stay allocated.
                if data.capacity() / 2 > data.len() {
                    data.shrink_to_fit();
                }
                Ok(())
            }
            (Some(_), Some(_)) => Err(StatusCode::FAILURE),
            (Some(_), None) => Ok(()),
            (None, _) => Err(StatusCode::NO_SUCH_FILE),
        }
    }

    fn has_children(&self, path: &SftpPath) -> bool {
        let prefix = prefix_of(path);
        self.nodes.keys().any(|key| *key != prefix && key.starts_with(&prefix))
    }
}

impl FileSystem for MemoryFs {
    type File = MemoryFile;
    type Dir = MemoryDir;

    fn open(&mut self, path: &[u8], flags: OpenFlags, _attrs: &FileAttributes) -> SftpResult<MemoryFile> {
        // What must not exist yet is not looked for behind a link.
        let exclusive = flags.contains(OpenFlags::CREATE | OpenFlags::EXCLUSIVE);
        let path = self.follow(path, !exclusive)?;
        match self.nodes.get(&path) {
            Some(Node::Dir) => return Err(StatusCode::FAILURE),
            Some(_) if exclusive => return Err(StatusCode::FAILURE),
            Some(_) => {
                if flags.contains(OpenFlags::TRUNCATE) {
                    self.nodes.insert(path.clone(), Node::File(Vec::new()));
                }
            }
            None if flags.contains(OpenFlags::CREATE) => {
                self.require_dir(parent(&path))?;
                self.check_new(path.as_bytes().len())?;
                self.nodes.insert(path.clone(), Node::File(Vec::new()));
            }
            None => return Err(StatusCode::NO_SUCH_FILE),
        }
        Ok(MemoryFile { path, flags })
    }

    fn read(&mut self, file: &mut MemoryFile, offset: u64, len: u32) -> SftpResult<Vec<u8>> {
        // Neither reading nor writing asked for is reading, as in OpenSSH.
        if !file.flags.contains(OpenFlags::READ) && file.flags.contains(OpenFlags::WRITE) {
            return Err(StatusCode::PERMISSION_DENIED);
        }
        let Some(Node::File(data)) = self.nodes.get(&file.path) else {
            return Err(StatusCode::FAILURE);
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let len = (len as usize).min(self.max_read);
        let end = data.len().min(start.saturating_add(len));
        Ok(data.get(start..end).unwrap_or_default().to_vec())
    }

    fn write(&mut self, file: &mut MemoryFile, offset: u64, bytes: &[u8]) -> SftpResult<()> {
        if !file.flags.contains(OpenFlags::WRITE) {
            return Err(StatusCode::PERMISSION_DENIED);
        }
        let current = match self.nodes.get(&file.path) {
            Some(Node::File(data)) => data.len(),
            _ => return Err(StatusCode::FAILURE),
        };
        let start = if file.flags.contains(OpenFlags::APPEND) {
            current
        } else {
            usize::try_from(offset).map_err(|_| StatusCode::FAILURE)?
        };
        let end = start.checked_add(bytes.len()).ok_or(StatusCode::FAILURE)?;
        self.check_growth(current, end)?;
        let Some(Node::File(data)) = self.nodes.get_mut(&file.path) else {
            return Err(StatusCode::FAILURE);
        };
        if data.len() < end {
            data.resize(end, 0);
        }
        data.get_mut(start..end)
            .ok_or(StatusCode::FAILURE)?
            .copy_from_slice(bytes);
        Ok(())
    }

    fn fstat(&mut self, file: &mut MemoryFile) -> SftpResult<FileAttributes> {
        self.nodes.get(&file.path).map(attrs_of).ok_or(StatusCode::FAILURE)
    }

    fn fsetstat(&mut self, file: &mut MemoryFile, attrs: &FileAttributes) -> SftpResult<()> {
        if attrs.size.is_some() && !file.flags.contains(OpenFlags::WRITE) {
            return Err(StatusCode::PERMISSION_DENIED);
        }
        let path = file.path.clone();
        self.set_size(&path, attrs)
    }

    fn opendir(&mut self, path: &[u8]) -> SftpResult<MemoryDir> {
        let path = self.resolve(path)?;
        self.require_dir(path.as_bytes())?;
        let prefix = prefix_of(&path);
        let entries = self
            .nodes
            .iter()
            .filter_map(|(key, node)| {
                let rest = key.as_bytes().strip_prefix(prefix.as_bytes())?;
                let filename = SftpPath::from(rest);
                (!rest.is_empty() && !rest.contains(&b'/')).then(|| NameEntry {
                    longname: format!("{} {filename}", if matches!(node, Node::Dir) { "d" } else { "-" }),
                    filename,
                    attrs: attrs_of(node),
                })
            })
            .collect();
        Ok(MemoryDir { entries })
    }

    fn readdir(&mut self, dir: &mut MemoryDir) -> SftpResult<Vec<NameEntry>> {
        let count = dir.entries.len().min(self.readdir_batch.max(1));
        Ok(dir.entries.drain(..count).collect())
    }

    fn stat(&mut self, path: &[u8]) -> SftpResult<FileAttributes> {
        let path = self.resolve(path)?;
        self.nodes.get(&path).map(attrs_of).ok_or(StatusCode::NO_SUCH_FILE)
    }

    fn lstat(&mut self, path: &[u8]) -> SftpResult<FileAttributes> {
        self.nodes
            .get(&self.resolve_link(path)?)
            .map(attrs_of)
            .ok_or(StatusCode::NO_SUCH_FILE)
    }

    /// Only the size is applied (a truncation or extension); other attributes are accepted and ignored.
    fn setstat(&mut self, path: &[u8], attrs: &FileAttributes) -> SftpResult<()> {
        let path = self.resolve(path)?;
        self.set_size(&path, attrs)
    }

    fn remove(&mut self, path: &[u8]) -> SftpResult<()> {
        let path = self.resolve_link(path)?;
        match self.nodes.get(&path) {
            Some(Node::Dir) => Err(StatusCode::FAILURE),
            Some(_) => {
                self.nodes.remove(&path);
                Ok(())
            }
            None => Err(StatusCode::NO_SUCH_FILE),
        }
    }

    fn mkdir(&mut self, path: &[u8], _attrs: &FileAttributes) -> SftpResult<()> {
        let path = self.resolve_link(path)?;
        if self.nodes.contains_key(&path) {
            return Err(StatusCode::FAILURE);
        }
        self.require_dir(parent(&path))?;
        self.check_new(path.as_bytes().len())?;
        self.nodes.insert(path, Node::Dir);
        Ok(())
    }

    fn rmdir(&mut self, path: &[u8]) -> SftpResult<()> {
        let path = self.resolve_link(path)?;
        match self.nodes.get(&path) {
            Some(Node::Dir) if path == "/" || self.has_children(&path) => Err(StatusCode::FAILURE),
            Some(Node::Dir) => {
                self.nodes.remove(&path);
                Ok(())
            }
            Some(_) => Err(StatusCode::FAILURE),
            None => Err(StatusCode::NO_SUCH_FILE),
        }
    }

    fn realpath(&mut self, path: &[u8]) -> SftpResult<SftpPath> {
        Ok(normalize(path))
    }

    fn rename(&mut self, from: &[u8], to: &[u8], overwrite: bool) -> SftpResult<()> {
        let (from, to) = (self.resolve_link(from)?, self.resolve_link(to)?);
        if !self.nodes.contains_key(&from) {
            return Err(StatusCode::NO_SUCH_FILE);
        }
        if from == to {
            // Plain `SSH_FXP_RENAME` refuses any existing target.
            return if overwrite { Ok(()) } else { Err(StatusCode::FAILURE) };
        }
        // The root cannot move (it would take every node with it, and leave none).
        if from == "/" || to == "/" {
            return Err(StatusCode::FAILURE);
        }
        let from_is_dir = matches!(self.nodes.get(&from), Some(Node::Dir));
        match self.nodes.get(&to) {
            Some(_) if !overwrite => return Err(StatusCode::FAILURE),
            Some(Node::Dir) if self.has_children(&to) => return Err(StatusCode::FAILURE),
            // Like rename(2): a directory replaces only a directory, and anything else only a non-directory.
            Some(node) if matches!(node, Node::Dir) != from_is_dir => return Err(StatusCode::FAILURE),
            _ => {}
        }
        self.require_dir(parent(&to))?;
        // A directory moves with everything under it.
        let prefix = prefix_of(&from);
        let moved: Vec<SftpPath> = self
            .nodes
            .keys()
            .filter(|key| **key == from || key.starts_with(&prefix))
            .cloned()
            .collect();
        if to.starts_with(&prefix) {
            return Err(StatusCode::FAILURE);
        }
        // Every path moved gets longer or shorter by as much; what is replaced goes.
        let replaced = match self.nodes.get(&to) {
            Some(Node::File(data)) => to.as_bytes().len() + data.len(),
            Some(Node::Symlink(target)) => to.as_bytes().len() + target.as_bytes().len(),
            Some(Node::Dir) => to.as_bytes().len(),
            None => 0,
        };
        let longer = moved
            .len()
            .saturating_mul(to.as_bytes().len().saturating_sub(from.as_bytes().len()));
        if longer > replaced {
            self.check_new(longer - replaced)?;
        }
        for key in moved {
            if let Some(node) = self.nodes.remove(&key) {
                let rest = key.as_bytes().get(from.as_bytes().len()..).unwrap_or_default();
                self.nodes.insert([to.as_bytes(), rest].concat().into(), node);
            }
        }
        Ok(())
    }

    fn readlink(&mut self, path: &[u8]) -> SftpResult<SftpPath> {
        match self.nodes.get(&self.resolve_link(path)?) {
            Some(Node::Symlink(target)) => Ok(target.clone()),
            Some(_) => Err(StatusCode::FAILURE),
            None => Err(StatusCode::NO_SUCH_FILE),
        }
    }

    fn symlink(&mut self, link: &[u8], target: &[u8]) -> SftpResult<()> {
        let link = self.resolve_link(link)?;
        if self.nodes.contains_key(&link) {
            return Err(StatusCode::FAILURE);
        }
        self.require_dir(parent(&link))?;
        self.check_new(link.as_bytes().len().saturating_add(target.len()))?;
        self.nodes.insert(link, Node::Symlink(target.into()));
        Ok(())
    }

    fn hardlink(&mut self, existing: &[u8], new: &[u8]) -> SftpResult<()> {
        // Files are values here: the new name gets a copy.
        let existing = self.resolve(existing)?;
        let new = self.resolve_link(new)?;
        let Some(Node::File(data)) = self.nodes.get(&existing).cloned() else {
            return Err(StatusCode::FAILURE);
        };
        if self.nodes.contains_key(&new) {
            return Err(StatusCode::FAILURE);
        }
        self.require_dir(parent(&new))?;
        // The copy counts against the capacity like any other file.
        self.check_new(new.as_bytes().len().saturating_add(data.len()))?;
        self.nodes.insert(new, Node::File(data));
        Ok(())
    }

    /// Made-up statistics: 4 KiB blocks, as many used as the files' bytes need, out of a 1 GiB file system.
    fn statvfs(&mut self, path: &[u8]) -> SftpResult<StatVfs> {
        if !self.nodes.contains_key(&self.resolve(path)?) {
            return Err(StatusCode::NO_SUCH_FILE);
        }
        Ok(self.stats())
    }

    fn fstatvfs(&mut self, _file: &mut MemoryFile) -> SftpResult<StatVfs> {
        Ok(self.stats())
    }

    /// `/home/<user>` (`/home/user` for the session's user), whether it exists or not.
    fn home_directory(&mut self, user: &str) -> SftpResult<SftpPath> {
        if user.contains('/') {
            return Err(StatusCode::FAILURE);
        }
        Ok(SftpPath::from("/home").join(if user.is_empty() { "user" } else { user }))
    }

    fn serves(&self, _extension: &str) -> bool {
        true
    }
}

impl MemoryFs {
    fn stats(&self) -> StatVfs {
        const BLOCK: u64 = 4096;
        const BLOCKS: u64 = (1 << 30) / BLOCK;
        let used: u64 = self
            .nodes
            .values()
            .map(|node| match node {
                Node::File(data) => (data.len() as u64).div_ceil(BLOCK),
                _ => 0,
            })
            .sum();
        const FILES: u64 = 1 << 20;
        let free = BLOCKS.saturating_sub(used);
        let files_free = FILES.saturating_sub(self.nodes.len() as u64);
        StatVfs {
            block_size: BLOCK,
            fragment_size: BLOCK,
            blocks: BLOCKS,
            blocks_free: free,
            blocks_available: free,
            files: FILES,
            files_free,
            files_available: files_free,
            fs_id: 0,
            flags: 0,
            name_max: 255,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::SftpServer;
    use crate::{Hello, Request, Response, packet_type};

    fn server() -> SftpServer<MemoryFs> {
        let mut server = SftpServer::new(MemoryFs::new());
        let init = Hello {
            version: 3,
            extensions: Vec::new(),
        };
        server.receive(&init.encode_packet(packet_type::INIT).unwrap()).unwrap();
        let version = server.poll_reply().unwrap();
        let hello = Hello::decode_packet(&version[4..], packet_type::VERSION).unwrap();
        assert_eq!(hello.version, 3);
        assert!(
            hello
                .extensions
                .iter()
                .any(|(name, _)| name == "posix-rename@openssh.com")
        );
        server
    }

    /// Sends one request and decodes its reply.
    fn call(server: &mut SftpServer<MemoryFs>, request: Request) -> Response {
        server.receive(&request.encode_packet(7).unwrap()).unwrap();
        let reply = server.poll_reply().unwrap();
        let (id, response) = Response::decode_packet(&reply[4..]).unwrap();
        assert_eq!(id, 7);
        response
    }

    fn code(response: &Response) -> StatusCode {
        match response {
            Response::Status { code, .. } => *code,
            other => panic!("not a status: {other:?}"),
        }
    }

    #[test]
    fn files_directories_and_links() {
        let mut server = server();
        let Response::Handle(handle) = call(
            &mut server,
            Request::Open {
                path: "a.txt".into(),
                flags: OpenFlags::WRITE | OpenFlags::CREATE,
                attrs: FileAttributes::default(),
            },
        ) else {
            panic!("no handle");
        };
        let write = Request::Write {
            handle: handle.clone(),
            offset: 3,
            data: b"lo".to_vec(),
        };
        assert_eq!(code(&call(&mut server, write)), StatusCode::OK);
        let read = Request::Read {
            handle: handle.clone(),
            offset: 0,
            len: 10,
        };
        assert_eq!(code(&call(&mut server, read)), StatusCode::PERMISSION_DENIED);
        assert_eq!(
            code(&call(&mut server, Request::Close { handle: handle.clone() })),
            StatusCode::OK
        );
        assert_eq!(code(&call(&mut server, Request::Close { handle })), StatusCode::FAILURE);
        assert_eq!(server.fs().get("/a.txt"), Some(&Node::File(vec![0, 0, 0, b'l', b'o'])));

        for path in ["/d", "/d/e"] {
            let mkdir = Request::Mkdir {
                path: path.into(),
                attrs: FileAttributes::default(),
            };
            assert_eq!(code(&call(&mut server, mkdir)), StatusCode::OK);
        }
        let symlink = Request::Symlink {
            link: "/d/link".into(),
            target: "../a.txt".into(),
        };
        assert_eq!(code(&call(&mut server, symlink)), StatusCode::OK);
        let Response::Attrs(attrs) = call(&mut server, Request::Stat { path: "/d/link".into() }) else {
            panic!("no attributes");
        };
        assert_eq!(attrs.size, Some(5));
        assert_eq!(
            code(&call(&mut server, Request::Rmdir { path: "/d".into() })),
            StatusCode::FAILURE
        );

        // A directory lists in batches, then EOF.
        server.fs_mut().set_readdir_batch(1);
        let Response::Handle(dir) = call(&mut server, Request::Opendir { path: "/d/".into() }) else {
            panic!("no handle");
        };
        let mut names = Vec::new();
        loop {
            match call(&mut server, Request::Readdir { handle: dir.clone() }) {
                Response::Name(entries) => {
                    assert_eq!(entries.len(), 1);
                    names.extend(entries.into_iter().map(|entry| entry.filename));
                }
                other => {
                    assert_eq!(code(&other), StatusCode::EOF);
                    break;
                }
            }
        }
        assert_eq!(names, ["e", "link"]);

        // Renaming a directory moves what it holds; plain rename does not overwrite.
        let rename = Request::Rename {
            from: "/d".into(),
            to: "/moved".into(),
        };
        assert_eq!(code(&call(&mut server, rename)), StatusCode::OK);
        assert!(server.fs().get("/moved/e").is_some() && server.fs().get("/d/e").is_none());
        let rename = Request::Rename {
            from: "/moved/link".into(),
            to: "/a.txt".into(),
        };
        assert_eq!(code(&call(&mut server, rename)), StatusCode::FAILURE);
        let Response::Name(names) = call(
            &mut server,
            Request::Realpath {
                path: "x/../y/.".into(),
            },
        ) else {
            panic!("no name");
        };
        assert_eq!(names[0].filename, "/y");
    }

    #[test]
    fn extensions_and_unknown_packets() {
        let mut server = server();
        server.fs_mut().insert_file("/f", b"data".to_vec()).unwrap();
        server.fs_mut().insert_file("/g", b"other".to_vec()).unwrap();
        let rename = crate::extensions::ExtendedRequest::PosixRename {
            from: "/f".into(),
            to: "/g".into(),
        };
        assert_eq!(code(&call(&mut server, rename.to_request().unwrap())), StatusCode::OK);
        assert_eq!(server.fs().get("/g"), Some(&Node::File(b"data".to_vec())));
        let Response::ExtendedReply(limits) = call(
            &mut server,
            crate::extensions::ExtendedRequest::Limits.to_request().unwrap(),
        ) else {
            panic!("no limits");
        };
        let limits = crate::extensions::Limits::decode(&limits).unwrap();
        assert_eq!(limits.max_read_length, u64::from(crate::server::MAX_READ_LEN));
        let unknown = Request::Extended {
            name: "nope@example.com".to_owned(),
            data: Vec::new(),
        };
        assert_eq!(code(&call(&mut server, unknown)), StatusCode::OP_UNSUPPORTED);

        // A packet type this crate does not know is answered by id.
        server.receive(&[0, 0, 0, 5, 150, 0, 0, 0, 42]).unwrap();
        let reply = server.poll_reply().unwrap();
        let (id, response) = Response::decode_packet(&reply[4..]).unwrap();
        assert_eq!((id, code(&response)), (42, StatusCode::OP_UNSUPPORTED));
        // Garbage framing ends the session.
        assert!(server.receive(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn short_reads_and_eof() {
        let mut server = server();
        server.fs_mut().insert_file("/big", vec![9u8; 5000]).unwrap();
        server.fs_mut().set_max_read(1000);
        let Response::Handle(handle) = call(
            &mut server,
            Request::Open {
                path: "/big".into(),
                flags: OpenFlags::READ,
                attrs: FileAttributes::default(),
            },
        ) else {
            panic!("no handle");
        };
        let read = |offset| Request::Read {
            handle: handle.clone(),
            offset,
            len: 4096,
        };
        assert!(matches!(call(&mut server, read(0)), Response::Data(data) if data.len() == 1000));
        assert!(matches!(call(&mut server, read(4500)), Response::Data(data) if data.len() == 500));
        assert_eq!(code(&call(&mut server, read(5000))), StatusCode::EOF);
        // Open handles are closed with the server.
        assert_eq!(server.into_fs().nodes().len(), 2);
    }

    /// `OPEN` and `OPENDIR` past the handle limit fail; closing a handle makes room again.
    #[test]
    fn handle_limit() {
        let mut server = server().with_max_handles(2);
        let opendir = || Request::Opendir { path: "/".into() };
        let Response::Handle(first) = call(&mut server, opendir()) else {
            panic!("no handle");
        };
        assert!(matches!(call(&mut server, opendir()), Response::Handle(_)));
        assert_eq!(code(&call(&mut server, opendir())), StatusCode::FAILURE);
        let open = Request::Open {
            path: "/f".into(),
            flags: OpenFlags::WRITE | OpenFlags::CREATE,
            attrs: FileAttributes::default(),
        };
        assert_eq!(code(&call(&mut server, open.clone())), StatusCode::FAILURE);
        assert_eq!(
            code(&call(&mut server, Request::Close { handle: first })),
            StatusCode::OK
        );
        assert!(matches!(call(&mut server, open), Response::Handle(_)));
    }

    /// Writes at a huge offset, or size changes past the capacity, fail instead of allocating.
    #[test]
    fn capacity_limits_growth() {
        use crate::server::FileSystem as _;

        let mut fs = MemoryFs::new();
        // 1000 bytes of contents, and the names "/", "/f" and "/g".
        fs.set_capacity(1005);
        let flags = OpenFlags::WRITE | OpenFlags::CREATE;
        let mut file = fs.open(b"/f", flags, &FileAttributes::default()).unwrap();
        assert_eq!(
            fs.write(&mut file, 0x0000_3238_0000_0000, b"data"),
            Err(StatusCode::FAILURE)
        );
        fs.write(&mut file, 0, &[1; 600]).unwrap();
        let mut other = fs.open(b"/g", flags, &FileAttributes::default()).unwrap();
        assert_eq!(fs.write(&mut other, 0, &[2; 401]), Err(StatusCode::FAILURE));
        fs.write(&mut other, 0, &[2; 400]).unwrap();
        // Overwriting within a file needs no room.
        fs.write(&mut file, 0, &[3; 600]).unwrap();
        let grow = FileAttributes {
            size: Some(601),
            ..FileAttributes::default()
        };
        assert_eq!(fs.setstat(b"/f", &grow), Err(StatusCode::FAILURE));
        let shrink = FileAttributes {
            size: Some(100),
            ..FileAttributes::default()
        };
        fs.setstat(b"/f", &shrink).unwrap();
        fs.write(&mut other, 400, &[2; 500]).unwrap();
    }

    /// Round 1 bugs: `hardlink` copied a file without counting it, and empty files, directories and links
    /// under long names were not counted at all, so either could fill memory past the capacity.
    #[test]
    fn capacity_counts_links_and_names() {
        use crate::server::FileSystem as _;

        let mut fs = MemoryFs::new();
        fs.set_capacity(1000);
        let flags = OpenFlags::WRITE | OpenFlags::CREATE;
        let mut file = fs.open(b"/f", flags, &FileAttributes::default()).unwrap();
        fs.write(&mut file, 0, &[1; 600]).unwrap();
        assert_eq!(fs.hardlink(b"/f", b"/copy"), Err(StatusCode::FAILURE));
        let long = format!("/{}", "n".repeat(500));
        assert_eq!(
            fs.mkdir(long.as_bytes(), &FileAttributes::default()),
            Err(StatusCode::FAILURE)
        );
        assert!(fs.open(long.as_bytes(), flags, &FileAttributes::default()).is_err());
        assert_eq!(fs.symlink(b"/l", "t".repeat(500).as_bytes()), Err(StatusCode::FAILURE));
        fs.symlink(b"/l", b"/f").unwrap();
    }

    /// Round 1 bugs: renaming `/` removed the root (and the file system with it), and a rename with
    /// overwrite replaced a directory by a file or a file by a directory.
    #[test]
    fn rename_keeps_the_root_and_node_kinds() {
        use crate::server::FileSystem as _;

        let mut fs = MemoryFs::new();
        let flags = OpenFlags::WRITE | OpenFlags::CREATE;
        fs.open(b"/file", flags, &FileAttributes::default()).unwrap();
        fs.mkdir(b"/dir", &FileAttributes::default()).unwrap();
        assert_eq!(fs.rename(b"/", b"/moved", true), Err(StatusCode::FAILURE));
        assert!(matches!(fs.get("/"), Some(Node::Dir)));
        assert_eq!(fs.rename(b"/file", b"/dir", true), Err(StatusCode::FAILURE));
        assert_eq!(fs.rename(b"/dir", b"/file", true), Err(StatusCode::FAILURE));
        assert!(matches!(fs.get("/dir"), Some(Node::Dir)));
        assert!(matches!(fs.get("/file"), Some(Node::File(_))));
        fs.mkdir(b"/empty", &FileAttributes::default()).unwrap();
        fs.rename(b"/dir", b"/empty", true).unwrap();
    }

    fn open_handle(server: &mut SftpServer<MemoryFs>, path: &str, flags: OpenFlags) -> Vec<u8> {
        let open = Request::Open {
            path: path.into(),
            flags,
            attrs: FileAttributes::default(),
        };
        match call(server, open) {
            Response::Handle(handle) => handle,
            other => panic!("{other:?}"),
        }
    }

    /// Round 2 bug: `limits@openssh.com` announced no handle limit (0) while one is enforced.
    #[test]
    fn limits_announce_the_handle_limit() {
        use crate::extensions::{ExtendedRequest, Limits};

        let mut server = SftpServer::new(MemoryFs::new()).with_max_handles(3);
        let init = Hello {
            version: 3,
            extensions: Vec::new(),
        };
        server.receive(&init.encode_packet(packet_type::INIT).unwrap()).unwrap();
        server.poll_reply().unwrap();
        let Response::ExtendedReply(data) = call(&mut server, ExtendedRequest::Limits.to_request().unwrap()) else {
            panic!("no limits");
        };
        assert_eq!(Limits::decode(&data).unwrap().max_open_handles, 3);
    }

    /// Round 2 bug: a known request that does not decode (here a truncated OPEN) got
    /// `SSH_FX_OP_UNSUPPORTED`, as if the server did not know it; it is `SSH_FX_BAD_MESSAGE`.
    #[test]
    fn a_malformed_known_request_is_a_bad_message() {
        let mut server = server();
        // length 9: OPEN, id 7, then a path length promising more bytes than there are.
        server
            .receive(&[0, 0, 0, 9, packet_type::OPEN, 0, 0, 0, 7, 0, 0, 0, 9])
            .unwrap();
        let reply = server.poll_reply().unwrap();
        let (id, response) = Response::decode_packet(&reply[4..]).unwrap();
        assert_eq!(id, 7);
        assert_eq!(code(&response), StatusCode::BAD_MESSAGE);
        // An unknown type is still unsupported.
        server.receive(&[0, 0, 0, 5, 150, 0, 0, 0, 8]).unwrap();
        let reply = server.poll_reply().unwrap();
        assert_eq!(
            code(&Response::decode_packet(&reply[4..]).unwrap().1),
            StatusCode::OP_UNSUPPORTED
        );
    }

    /// Round 2 bug: `lsetstat@openssh.com` followed a final link, so `lsetstat(link, size 0)` truncated the
    /// file the link points to.
    #[test]
    fn lsetstat_does_not_follow_links() {
        use crate::extensions::ExtendedRequest;

        let mut server = server();
        let handle = open_handle(&mut server, "/target", OpenFlags::WRITE | OpenFlags::CREATE);
        let write = Request::Write {
            handle,
            offset: 0,
            data: b"contents".to_vec(),
        };
        assert_eq!(code(&call(&mut server, write)), StatusCode::OK);
        let symlink = Request::Symlink {
            link: "/link".into(),
            target: "/target".into(),
        };
        assert_eq!(code(&call(&mut server, symlink)), StatusCode::OK);
        let lsetstat = ExtendedRequest::Lsetstat {
            path: "/link".into(),
            attrs: FileAttributes {
                size: Some(0),
                ..FileAttributes::default()
            },
        };
        call(&mut server, lsetstat.to_request().unwrap());
        let Response::Attrs(attrs) = call(&mut server, Request::Stat { path: "/target".into() }) else {
            panic!("no attributes");
        };
        assert_eq!(attrs.size, Some(8));
    }

    /// Round 2 bug: `copy-data` "to the end" between two handles on one file, to its end, grew the source as
    /// fast as it read it and never ended (until the capacity ran out). It now copies the file as it was.
    #[test]
    fn copy_data_to_the_end_ends() {
        use crate::extensions::ExtendedRequest;

        let mut server = server();
        let flags = OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE;
        let source = open_handle(&mut server, "/f", flags);
        let write = Request::Write {
            handle: source.clone(),
            offset: 0,
            data: vec![1; 100_000],
        };
        assert_eq!(code(&call(&mut server, write)), StatusCode::OK);
        let target = open_handle(&mut server, "/f", flags);
        let copy = ExtendedRequest::CopyData {
            from: source,
            from_offset: 0,
            length: 0,
            to: target,
            to_offset: 100_000,
        };
        assert_eq!(code(&call(&mut server, copy.to_request().unwrap())), StatusCode::OK);
        let Response::Attrs(attrs) = call(&mut server, Request::Stat { path: "/f".into() }) else {
            panic!("no attributes");
        };
        assert_eq!(attrs.size, Some(200_000));
    }

    /// Round 16 bug: the same with an explicit length, which no file has: it grew the file until the disk was full.
    #[test]
    fn copy_data_of_more_than_there_is_ends() {
        use crate::extensions::ExtendedRequest;

        let mut server = server();
        let flags = OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE;
        let source = open_handle(&mut server, "/f", flags);
        let write = Request::Write {
            handle: source.clone(),
            offset: 0,
            data: vec![1; 100_000],
        };
        assert_eq!(code(&call(&mut server, write)), StatusCode::OK);
        let target = open_handle(&mut server, "/f", flags);
        let copy = ExtendedRequest::CopyData {
            from: source,
            from_offset: 0,
            length: u64::MAX,
            to: target,
            to_offset: 100_000,
        };
        assert_eq!(code(&call(&mut server, copy.to_request().unwrap())), StatusCode::EOF);
        let Response::Attrs(attrs) = call(&mut server, Request::Stat { path: "/f".into() }) else {
            panic!("no attributes");
        };
        assert_eq!(attrs.size, Some(200_000));
    }

    /// Round 16 bug: a file made shorter kept its memory, which the capacity did not count: growing and cutting
    /// one file after the other filled the memory.
    #[test]
    fn a_shorter_file_gives_its_memory_back() {
        let mut fs = MemoryFs::new();
        fs.insert_file("/f", vec![1; 1 << 20]).unwrap();
        let size = |size| FileAttributes {
            size: Some(size),
            ..FileAttributes::default()
        };
        fs.setstat(b"/f", &size(10)).unwrap();
        let Some(Node::File(data)) = fs.get("/f") else {
            panic!("no file");
        };
        assert_eq!(data, &[1; 10]);
        assert!(data.capacity() < 4096, "{}", data.capacity());
    }

    /// Round 16 bug: `statvfs` with more nodes than the made-up file system has panicked, or told of a huge number.
    #[test]
    fn statistics_of_very_many_files() {
        let mut fs = MemoryFs::new();
        for i in 0..=(1 << 20) {
            fs.nodes.insert(format!("/{i}").into(), Node::Dir);
        }
        assert_eq!(fs.statvfs(b"/").unwrap().files_free, 0);
    }

    /// Round 8 bug: `expand-path@openssh.com` was announced but left `~` as it is.
    #[test]
    fn the_home_directory_is_expanded() {
        use crate::extensions::ExtendedRequest;

        let mut server = server();
        for (path, expanded) in [
            ("~", "/home/user"),
            ("~/a/../b", "/home/user/b"),
            ("~alice/c", "/home/alice/c"),
            ("/a/~", "/a/~"),
        ] {
            let request = ExtendedRequest::ExpandPath { path: path.into() };
            let Response::Name(names) = call(&mut server, request.to_request().unwrap()) else {
                panic!("no name for {path}");
            };
            assert_eq!(names[0].filename, expanded, "{path}");
        }
    }

    /// Round 8 bug: every request received was answered at once, so 64 KB of small reads made the server hold
    /// hundreds of megabytes of replies. Requests now wait for the replies before them to be taken.
    #[test]
    fn requests_wait_for_the_replies_to_go() {
        let mut fs = MemoryFs::new();
        fs.insert_file("/big", vec![7u8; 300 * 1024]).unwrap();
        let mut server = SftpServer::new(fs);
        server
            .receive(&Hello::init().encode_packet(packet_type::INIT).unwrap())
            .unwrap();
        server.poll_reply().unwrap();
        let open = Request::Open {
            path: "/big".into(),
            flags: OpenFlags::READ,
            attrs: FileAttributes::default(),
        };
        let Response::Handle(handle) = call(&mut server, open) else {
            panic!("not opened");
        };
        let mut requests = Vec::new();
        for id in 0..64 {
            let read = Request::Read {
                handle: handle.clone(),
                offset: 0,
                len: 255 * 1024,
            };
            requests.extend(read.encode_packet(id).unwrap());
        }
        // Then a packet that is no SFTP.
        requests.extend([0, 0, 0, 0]);
        server.receive(&requests).unwrap();
        // The reads that wait see the file as it is by then.
        server.fs_mut().insert_file("/big", Vec::new()).unwrap();
        let mut held = 0;
        for id in 0..64 {
            let (replied, response) = Response::decode_packet(&server.poll_reply().unwrap()[4..]).unwrap();
            assert_eq!(replied, id);
            held += usize::from(matches!(response, Response::Data(_)));
        }
        assert!(held < 8, "{held} replies held");
        assert!(server.poll_reply().is_none());
        assert!(server.receive(&[]).is_err());
    }

    /// Round 8 bug: a reply over the packet limit was sent, which ends the client's session.
    #[test]
    fn a_reply_over_the_packet_limit_is_a_failure() {
        let mut server = server();
        let request = Request::Realpath {
            path: "x".repeat(200 * 1024).into(),
        };
        assert_eq!(code(&call(&mut server, request)), StatusCode::FAILURE);
    }

    /// Round 11 bug: a read of no bytes was answered with the end of the file.
    #[test]
    fn a_read_of_nothing_is_not_the_end_of_the_file() {
        let mut server = server();
        server.fs_mut().insert_file("/a", b"hello".to_vec()).unwrap();
        let open = Request::Open {
            path: "/a".into(),
            flags: OpenFlags::WRITE,
            attrs: FileAttributes::default(),
        };
        let Response::Handle(handle) = call(&mut server, open) else {
            panic!("not opened");
        };
        let read = Request::Read {
            handle,
            offset: 2,
            len: 0,
        };
        assert_eq!(call(&mut server, read), Response::Data(Vec::new()));
    }

    /// Round 11 bugs, found by comparing with OpenSSH's `sftp-server` (tests/sftp_server_openssh.rs).
    #[test]
    fn sizes_and_renames_as_openssh() {
        let mut fs = MemoryFs::new();
        fs.insert_file("/a", b"hello".to_vec()).unwrap();
        fs.mkdir(b"/d", &FileAttributes::default()).unwrap();
        let empty = FileAttributes {
            size: Some(0),
            ..FileAttributes::default()
        };
        let mut file = fs.open(b"/a", OpenFlags::READ, &FileAttributes::default()).unwrap();
        assert!(fs.fsetstat(&mut file, &empty).is_err());
        assert_eq!(fs.stat(b"/a").unwrap().size, Some(5));
        assert!(fs.setstat(b"/d", &empty).is_err());
        assert!(fs.rename(b"/a", b"/a", false).is_err());
        assert!(fs.rename(b"/a", b"/a", true).is_ok());
        assert_eq!(
            fs.mkdir(b"/a/b", &FileAttributes::default()),
            Err(StatusCode::NO_SUCH_FILE)
        );
    }

    fn open(fs: &mut MemoryFs, path: &str, flags: OpenFlags) -> SftpResult<MemoryFile> {
        fs.open(path.as_bytes(), flags, &FileAttributes::default())
    }

    /// Round 13 bug: renaming a directory gives every path under it another name, which was not counted: some
    /// thousand files moved below a name of 200 KB filled memory past the capacity.
    #[test]
    fn capacity_counts_renames() {
        let mut fs = MemoryFs::new();
        fs.set_capacity(2000);
        fs.mkdir(b"/d", &FileAttributes::default()).unwrap();
        for i in 0..10 {
            fs.insert_file(format!("/d/{i}"), Vec::new()).unwrap();
        }
        let long = format!("/{}", "n".repeat(300));
        assert_eq!(fs.rename(b"/d", long.as_bytes(), false), Err(StatusCode::FAILURE));
        assert!(fs.get("/d/9").is_some());
        // What it replaces makes room, and so does a shorter name.
        fs.set_capacity(fs.used());
        fs.rename(b"/d", b"/e", false).unwrap();
        fs.insert_file("/some-name", b"x".to_vec()).unwrap();
        fs.rename(b"/some-name", b"/s", false).unwrap();
        assert!(fs.get("/e/9").is_some());
    }

    /// Round 13 bug: `CREAT` with `EXCL` followed a dangling link and created its target.
    #[test]
    fn exclusive_creation_does_not_follow_a_link() {
        let mut fs = MemoryFs::new();
        fs.symlink(b"/l", b"/target").unwrap();
        let exclusive = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE;
        assert_eq!(open(&mut fs, "/l", exclusive).err(), Some(StatusCode::FAILURE));
        assert!(fs.get("/target").is_none());
        open(&mut fs, "/l", OpenFlags::WRITE | OpenFlags::CREATE).unwrap();
        assert_eq!(fs.get("/target"), Some(&Node::File(Vec::new())));
    }

    /// Round 13 bug: links that lead to each other opened as a file, and `TRUNC` replaced one with a file.
    #[test]
    fn a_loop_of_links_leads_nowhere() {
        let mut fs = MemoryFs::new();
        fs.symlink(b"/a", b"b").unwrap();
        fs.symlink(b"/b", b"a").unwrap();
        for flags in [
            OpenFlags::READ,
            OpenFlags::WRITE | OpenFlags::TRUNCATE,
            OpenFlags::WRITE | OpenFlags::CREATE,
        ] {
            assert_eq!(open(&mut fs, "/a", flags).err(), Some(StatusCode::FAILURE));
        }
        assert_eq!(fs.stat(b"/a"), Err(StatusCode::FAILURE));
        assert_eq!(fs.stat(b"/a/x"), Err(StatusCode::FAILURE));
        assert_eq!(fs.readlink(b"/a").unwrap(), "b");
        fs.remove(b"/a").unwrap();
    }

    /// Round 13 bug: only a link at the end of a path was followed, so nothing was found through a link to a
    /// directory.
    #[test]
    fn links_to_directories_are_followed() {
        let mut fs = MemoryFs::new();
        let none = FileAttributes::default();
        fs.mkdir(b"/real", &none).unwrap();
        fs.mkdir(b"/real/sub", &none).unwrap();
        fs.insert_file("/real/f", b"data".to_vec()).unwrap();
        fs.symlink(b"/link", b"real/sub/..").unwrap();
        assert_eq!(fs.stat(b"/link/f").unwrap().size, Some(4));
        open(&mut fs, "/link/new", OpenFlags::WRITE | OpenFlags::CREATE).unwrap();
        fs.mkdir(b"/link/d", &none).unwrap();
        fs.rename(b"/link/f", b"/link/d/g", false).unwrap();
        fs.symlink(b"/link/l", b"d/g").unwrap();
        assert_eq!(fs.readlink(b"/link/l").unwrap(), "d/g");
        assert_eq!(fs.stat(b"/link/l").unwrap().size, Some(4));
        fs.hardlink(b"/link/l", b"/link/h").unwrap();
        fs.remove(b"/link/d/g").unwrap();
        fs.rmdir(b"/link/d").unwrap();
        assert!(fs.lstat(b"/link").unwrap().is_symlink());
        assert!(fs.lstat(b"/link/h").unwrap().is_file());
        let mut dir = fs.opendir(b"/link").unwrap();
        let names: Vec<_> = fs
            .readdir(&mut dir)
            .unwrap()
            .into_iter()
            .map(|entry| entry.filename)
            .collect();
        assert_eq!(names, ["h", "l", "new", "sub"]);
        // A directory does not move below itself through a link either.
        assert_eq!(fs.rename(b"/real", b"/link/x", false), Err(StatusCode::FAILURE));
        // A link that leads nowhere: what is below it does not exist.
        fs.symlink(b"/gone", b"/no/../real").unwrap();
        assert_eq!(fs.stat(b"/gone/h"), Err(StatusCode::NO_SUCH_FILE));
    }
}
