//! Tree connects (shares) and path-based operations.

use std::io;
use std::ops::ControlFlow;
use std::sync::Arc;

use ironsmb_connector::{Metadata, OpenOptions, normalize_share_path};
use ironsmb_core::{ReadCursor, WriteBuf};
use ironsmb_pdu::fscc::{
    AccessMask, DirectoryEntry, FileFsFullSizeInformation, FileInformationClass, FileRenameInformation,
    FsInformationClass, ImpersonationLevel, InfoType, OplockLevel, ShareAccess,
};
use ironsmb_pdu::{
    Command, CreateRequest, HeaderFlags, RequestBody, ResponseBody, ShareCapabilities, ShareFlags, ShareType,
    TreeConnectResponse,
};

use crate::client::Session;
use crate::connection::Response;
use crate::file::File;
use crate::pipe::Pipe;
use crate::{Error, Result};

#[derive(Debug)]
struct TreeInner {
    tree_id: u32,
    encrypt: bool,
    /// WRITE requests are compressed and READ responses asked to be.
    compress: bool,
    response: TreeConnectResponse,
    path: String,
}

/// A connected share.
#[derive(Debug, Clone)]
pub struct Tree {
    session: Session,
    inner: Arc<TreeInner>,
}

impl Tree {
    pub(crate) fn new(
        session: Session,
        tree_id: u32,
        encrypt: bool,
        response: TreeConnectResponse,
        path: String,
    ) -> Self {
        let info = session.client().connection_info();
        // [MS-SMB2] 3.2.5.5: TreeConnect.CompressData, or the application's CompressWrite / CompressRead; for files
        // only.
        let compress = info.compression.is_some()
            && response.share_type == ShareType::DISK
            && (info.compress_data || response.share_flags.contains(ShareFlags::COMPRESS_DATA));
        Self {
            session,
            inner: Arc::new(TreeInner {
                tree_id,
                encrypt,
                compress,
                response,
                path,
            }),
        }
    }

    /// `true` when this tree compresses WRITE requests and asks for compressed READ responses: compression was
    /// negotiated, and the share asks for it (`SMB2_SHAREFLAG_COMPRESS_DATA`) or `ClientConfig::compress_data` is
    /// set.
    pub fn compresses_data(&self) -> bool {
        self.inner.compress
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn tree_id(&self) -> u32 {
        self.inner.tree_id
    }

    /// `\\server\share`.
    pub fn path(&self) -> &str {
        &self.inner.path
    }

    pub fn share_type(&self) -> ShareType {
        self.inner.response.share_type
    }

    pub fn share_flags(&self) -> ShareFlags {
        self.inner.response.share_flags
    }

    pub fn share_capabilities(&self) -> ShareCapabilities {
        self.inner.response.capabilities
    }

    pub fn maximal_access(&self) -> AccessMask {
        self.inner.response.maximal_access
    }

    /// `true` for a DFS share: paths are sent with `SMB2_FLAGS_DFS_OPERATIONS`, prefixed with the share path.
    pub fn is_dfs(&self) -> bool {
        self.inner.response.capabilities.contains(ShareCapabilities::DFS)
    }

    /// `true` when the share's messages are encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.inner.encrypt || self.session.is_encrypted()
    }

    pub(crate) async fn send(&self, body: &RequestBody, payload_size: usize) -> Result<Response> {
        self.session
            .send_compressed(
                body,
                self.inner.tree_id,
                self.inner.encrypt,
                payload_size,
                HeaderFlags::empty(),
                self.inner.compress && matches!(body, RequestBody::Write(_)),
            )
            .await
    }

    pub(crate) fn send_detached(&self, body: &RequestBody) {
        self.session.send_detached(body, self.inner.tree_id, self.inner.encrypt);
    }

    /// Opens a file or directory (`path` is relative to the share; `/` and `\` are accepted). Oplocks and leases
    /// are not asked for: this client does not process breaks.
    pub async fn open(&self, path: &str, options: &OpenOptions) -> Result<File> {
        let name = normalize_share_path(path).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let name = if self.is_dfs() {
            let prefix = self.inner.path.trim_start_matches('\\');
            if name.is_empty() {
                prefix.to_owned()
            } else {
                format!("{prefix}\\{name}")
            }
        } else {
            name
        };
        let request = CreateRequest {
            requested_oplock_level: OplockLevel::NONE,
            impersonation_level: ImpersonationLevel::IMPERSONATION,
            desired_access: options.access,
            file_attributes: options.attributes,
            share_access: options.share,
            create_disposition: options.disposition,
            create_options: options.options,
            name,
            contexts: Vec::new(),
        };
        let flags = if self.is_dfs() {
            HeaderFlags::DFS_OPERATIONS
        } else {
            HeaderFlags::empty()
        };
        let response = self
            .session
            .send(
                &RequestBody::Create(request),
                self.inner.tree_id,
                self.inner.encrypt,
                0,
                flags,
            )
            .await?
            .check(Command::Create)?;
        let ResponseBody::Create(body) = response.body else {
            return Err(Error::protocol("unexpected CREATE response"));
        };
        Ok(File::new(self.clone(), &body))
    }

    /// Opens a named pipe (`srvsvc`, `lsarpc`, ...: the name without `\PIPE\`) on a tree connected to `IPC$`,
    /// for reading and writing.
    pub async fn open_pipe(&self, name: &str) -> Result<Pipe> {
        let options = OpenOptions::new()
            .read(true)
            .write(true)
            .share(ShareAccess::READ | ShareAccess::WRITE);
        let name = name.trim_start_matches(['\\', '/']);
        let name = name
            .strip_prefix("PIPE\\")
            .or_else(|| name.strip_prefix("pipe\\"))
            .unwrap_or(name);
        Ok(Pipe::new(self.open(name, &options).await?))
    }

    /// Creates a directory.
    pub async fn create_directory(&self, path: &str) -> Result<()> {
        let options = OpenOptions::new().directory(true).create_new(true);
        self.open(path, &options).await?.close().await
    }

    /// Creates a directory and its missing parents.
    pub async fn create_directory_all(&self, path: &str) -> Result<()> {
        let path = normalize_share_path(path).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let mut current = String::new();
        for part in path.split('\\') {
            if !current.is_empty() {
                current.push('\\');
            }
            current.push_str(part);
            let options = OpenOptions::new().directory(true).create(true);
            self.open(&current, &options).await?.close().await?;
        }
        Ok(())
    }

    /// Deletes a file.
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        let options = OpenOptions::new().directory(false).delete_on_close(true).link(true);
        self.open(path, &options).await?.close().await
    }

    /// Deletes an empty directory; for a junction or another link, the link itself. What deletes a directory with its
    /// content must not go into those either (`FileAttributes::REPARSE_POINT` in the listing): that is the content of
    /// another directory.
    pub async fn remove_directory(&self, path: &str) -> Result<()> {
        // With the delete-on-close option, Windows says nothing of a directory that is not empty, and keeps it.
        let file = self
            .open(path, &OpenOptions::new().directory(true).delete(true).link(true))
            .await?;
        let result = file.set_delete_on_close(true).await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Renames or moves a file or directory within the share.
    pub async fn rename(&self, from: &str, to: &str, replace_if_exists: bool) -> Result<()> {
        let target = normalize_share_path(to).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let file = self.open(from, &OpenOptions::new().delete(true).link(true)).await?;
        let mut buffer = WriteBuf::new();
        FileRenameInformation {
            replace_if_exists,
            root_directory: 0,
            file_name: target,
        }
        .encode(&mut buffer)?;
        let result = file
            .set_info(InfoType::FILE, FileInformationClass::RENAME.0, buffer.into_inner())
            .await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Has the server copy a file within the share: its data does not come through the client.
    ///
    /// An existing `to` is replaced with `replace_if_exists`, and stays as it is when the source cannot be opened or
    /// the server does not copy files at all (`STATUS_NOT_SUPPORTED` or `STATUS_INVALID_DEVICE_REQUEST`: read and
    /// write the file then). Once `to` is open, a copy that fails deletes `to`. A file cannot be copied onto itself
    /// (`STATUS_SHARING_VIOLATION`).
    ///
    /// Dropping the future leaves what was written; to stop a copy, use [`Tree::copy_file_with`].
    pub async fn copy_file(&self, from: &str, to: &str, replace_if_exists: bool) -> Result<()> {
        self.copy_file_with(from, to, replace_if_exists, |_| ControlFlow::Continue(()))
            .await
    }

    /// Like [`Tree::copy_file`], and calls `progress` with the bytes copied so far. `ControlFlow::Break` stops the
    /// copy: `to` is deleted, and the error is an [`io::ErrorKind::Interrupted`].
    pub async fn copy_file_with(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        progress: impl FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let source = self.open(from, &OpenOptions::new().read(true).directory(false)).await?;
        let result = self.copy_open(&source, to, replace_if_exists, progress).await;
        // The copy is whole or not, whatever becomes of the source.
        if let Err(error) = source.close().await {
            tracing::debug!(%error, "cannot close the source of a copy");
        }
        result
    }

    async fn copy_open(
        &self,
        source: &File,
        to: &str,
        replace_if_exists: bool,
        mut progress: impl FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        // Before the target is touched: servers that cannot copy fail here.
        let mut copy = source.server_copy().await?;
        let target = self.open(to, &OpenOptions::copy_target(replace_if_exists)).await?;
        let written = async {
            while target.copy_chunks(&mut copy).await? {
                if progress(copy.copied()).is_break() {
                    let stopped = io::Error::new(io::ErrorKind::Interrupted, "the copy was stopped");
                    return Err(Error::Io(stopped));
                }
            }
            Ok(())
        }
        .await;
        let closed = target.close().await;
        let result = written.and(closed);
        if result.is_err() {
            // When this fails too, it stays.
            let _ = self.remove_file(to).await;
        }
        result
    }

    /// Attributes, times and size of a file or directory.
    pub async fn metadata(&self, path: &str) -> Result<Metadata> {
        let file = self.open(path, &OpenOptions::new()).await?;
        let metadata = file.open_metadata().clone();
        file.close().await?;
        Ok(metadata)
    }

    /// `true` when the path exists.
    pub async fn exists(&self, path: &str) -> Result<bool> {
        match self.metadata(path).await {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Lists a directory (without `.` and `..`). An empty path lists the share root.
    pub async fn list_directory(&self, path: &str) -> Result<Vec<DirectoryEntry>> {
        let options = OpenOptions::new().read(true).directory(true);
        let dir = self.open(path, &options).await?;
        let result = dir.list("*").await;
        let closed = dir.close().await;
        let entries = result?;
        closed?;
        Ok(entries.into_iter().filter(|e| !e.is_dot_entry()).collect())
    }

    /// Reads a whole file.
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let file = self.open(path, &OpenOptions::new().read(true).directory(false)).await?;
        let result = file.read_to_end().await;
        let closed = file.close().await;
        let data = result?;
        closed?;
        Ok(data)
    }

    /// Creates or replaces a file with `data`.
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let options = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .directory(false);
        let file = self.open(path, &options).await?;
        let result = file.write_all_at(0, data).await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Size and free space of the volume behind the share.
    pub async fn volume_size(&self) -> Result<FileFsFullSizeInformation> {
        let root = self.open("", &OpenOptions::new().directory(true)).await?;
        let result = root
            .query_info(InfoType::FILESYSTEM, FsInformationClass::FULL_SIZE.0, 32)
            .await;
        let closed = root.close().await;
        let buffer = result?;
        closed?;
        Ok(FileFsFullSizeInformation::decode(&mut ReadCursor::new(&buffer))?)
    }

    /// Disconnects from the share.
    pub async fn disconnect(self) -> Result<()> {
        self.send(&RequestBody::TreeDisconnect, 0)
            .await?
            .check(Command::TreeDisconnect)?;
        Ok(())
    }
}
