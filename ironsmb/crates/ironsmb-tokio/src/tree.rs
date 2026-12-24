//! Tree connects (shares) and path-based operations.

use std::collections::HashMap;
use std::future::ready;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Notify, mpsc};

pub use ironsmb_connector::OpenOptions;
use ironsmb_connector::{new_lease_key, normalize_share_path};
use ironsmb_pdu::durable::{
    DurableReconnectV2, DurableRequestV2, DurableResponseV2, durable_reconnect_v1, durable_request_v1,
};
use ironsmb_pdu::fscc::{
    AccessMask, FileAttributes, FileFsFullSizeInformation, FileRenameInformation, FsInformationClass,
    ImpersonationLevel, InfoType, OplockLevel,
};
use ironsmb_pdu::oplock::{LeaseContext, LeaseFlags, LeaseKey, LeaseState};
use ironsmb_pdu::{
    Command, CompletionFilter, CreateContext, CreateRequest, CreateResponse, FileId, HeaderFlags, NtStatus,
    RequestBody, ResponseBody, ShareCapabilities, ShareFlags, ShareType, TreeConnectResponse, find_create_context,
};

use crate::client::{Session, to_the_end};
use crate::file::{DirectoryChanges, DirectoryEntry, File, HandleShared, Metadata};
use crate::oplock::{Caching, OpenRecord};
use crate::{Error, Result};

/// How long [`Tree::recover`] tries to reclaim a handle the server still holds for its lost connection.
const RECLAIM_PATIENCE: Duration = Duration::from_secs(10);

/// How long a copy that failed tries to delete what it wrote.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct TreeInner {
    tree_id: u32,
    encrypt: bool,
    /// WRITE requests are compressed and READ responses asked to be.
    compress: bool,
    response: TreeConnectResponse,
    path: String,
    /// Leases held on directories of the share, by lowercase path: the parent lease key of opens below them.
    directory_leases: Mutex<HashMap<String, (LeaseKey, Weak<OpenRecord>)>>,
    /// The durable handles opened on the tree, which [`Tree::recover`] reclaims.
    durable_opens: Mutex<Vec<Weak<HandleShared>>>,
    /// The tree that replaced this one after its connection was lost.
    recovered: tokio::sync::Mutex<Option<Tree>>,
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
        // [MS-SMB2] 3.2.5.5: TreeConnect.CompressData, or the application's CompressWrite / CompressRead.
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
                directory_leases: Mutex::new(HashMap::new()),
                durable_opens: Mutex::new(Vec::new()),
                recovered: tokio::sync::Mutex::new(None),
            }),
        }
    }

    /// The lease an open of this tree holds on the parent directory of `name` ([MS-SMB2] 3.2.4.3.8).
    fn parent_lease(&self, name: &str) -> Option<LeaseKey> {
        let parent = name.rsplit_once('\\').map_or("", |(parent, _)| parent).to_lowercase();
        let mut leases = self
            .inner
            .directory_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        leases.retain(|_, (_, open)| open.strong_count() > 0);
        leases.get(&parent).map(|(key, _)| *key)
    }

    /// `true` when this tree compresses WRITE requests and asks for compressed READ responses: compression was
    /// negotiated, and the share asks for it (`SMB2_SHAREFLAG_COMPRESS_DATA`) or
    /// [`ClientConfig::compress_data`](crate::ClientConfig::compress_data) is set.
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

    /// `true` for a continuously available share, whose opens can be persistent (`OpenOptions::persistent`).
    pub fn is_continuously_available(&self) -> bool {
        self.inner
            .response
            .capabilities
            .contains(ShareCapabilities::CONTINUOUS_AVAILABILITY)
    }

    pub fn maximal_access(&self) -> AccessMask {
        self.inner.response.maximal_access
    }

    /// `true` for a DFS share: paths are sent as `server\\share\\path` with `SMB2_FLAGS_DFS_OPERATIONS`
    /// ([MS-SMB2] 3.2.4.3), and the server answers `STATUS_PATH_NOT_COVERED` for paths under a DFS link
    /// (see [`DfsResolver`](crate::DfsResolver)).
    pub fn is_dfs(&self) -> bool {
        self.inner.response.capabilities.contains(ShareCapabilities::DFS)
    }

    /// `true` when messages on this share are encrypted (by the share or the session).
    pub fn is_encrypted(&self) -> bool {
        self.inner.encrypt || self.session.is_encrypted()
    }

    pub(crate) async fn send(&self, body: RequestBody, payload_size: usize) -> Result<crate::connection::Response> {
        if self.inner.compress && matches!(body, RequestBody::Write(_)) {
            return self
                .session
                .send_compressed(body, self.inner.tree_id, self.inner.encrypt, payload_size)
                .await;
        }
        self.session
            .send(body, self.inner.tree_id, self.inner.encrypt, payload_size)
            .await
    }

    /// Like [`Tree::send`], for a request that waits for something else than the server: it has no timeout.
    /// `accepted` is notified when the server says that it waits.
    pub(crate) async fn send_waiting(
        &self,
        body: RequestBody,
        payload_size: usize,
        accepted: Arc<Notify>,
    ) -> Result<crate::connection::Response> {
        let (tree_id, encrypt) = (self.inner.tree_id, self.inner.encrypt);
        let compress = self.inner.compress && matches!(body, RequestBody::Write(_));
        self.session
            .send_waiting(body, tree_id, encrypt, payload_size, compress, accepted)
            .await
    }

    /// Opens a file or directory (`path` is relative to the share; `/` and `\` are accepted).
    pub async fn open(&self, path: &str, options: &OpenOptions) -> Result<File> {
        let name = normalize_share_path(path).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let info = self.session.client().connection_info();
        let parent = options.parent_lease.or_else(|| self.parent_lease(&name));
        let (requested_oplock_level, mut contexts) = self.caching_request(options.lease, options.oplock, parent);
        let mut create_guid = None;
        if options.durable || options.persistent {
            if info.dialect.is_smb3() {
                let request = DurableRequestV2 {
                    create_guid: new_lease_key(),
                    persistent: options.persistent
                        && info.supports_persistent_handles()
                        && self.is_continuously_available(),
                    ..DurableRequestV2::default()
                };
                create_guid = Some(request.create_guid);
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST_V2,
                    request.encode(),
                ));
            } else {
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST,
                    durable_request_v1(),
                ));
            }
        }
        let breaks = self.session.client().connection().break_position();
        let body = self.create(&name, options, requested_oplock_level, contexts).await?;
        let durable = granted_durability(&body).map(|(timeout, persistent)| DurableHandle {
            path: name.clone(),
            options: options.clone(),
            file_id: body.file_id,
            create_guid,
            timeout,
            persistent,
        });
        Ok(self.finish_open(&name, body, durable, breaks))
    }

    /// Reopens a durable handle after its connection was lost ([MS-SMB2] 3.2.4.4), on this tree: a tree of the
    /// same share, on a session of the same user. The file keeps its oplock or lease, and what was written
    /// through it.
    pub async fn reconnect(&self, handle: &DurableHandle) -> Result<File> {
        let (requested_oplock_level, mut contexts) =
            self.caching_request(handle.lease(), handle.oplock(), handle.options.parent_lease);
        match handle.create_guid {
            Some(create_guid) => {
                let reconnect = DurableReconnectV2 {
                    file_id: handle.file_id,
                    create_guid,
                    persistent: handle.persistent,
                };
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_RECONNECT_V2,
                    reconnect.encode(),
                ));
            }
            None => contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_RECONNECT,
                durable_reconnect_v1(handle.file_id),
            )),
        }
        let breaks = self.session.client().connection().break_position();
        let body = self
            .create(&handle.path, &handle.options, requested_oplock_level, contexts)
            .await?;
        let durable = DurableHandle {
            file_id: body.file_id,
            ..handle.clone()
        };
        let path = handle.path.clone();
        Ok(self.finish_open(&path, body, Some(durable), breaks))
    }

    /// The oplock level and the lease context to ask for.
    fn caching_request(
        &self,
        lease: Option<(LeaseKey, LeaseState)>,
        oplock: OplockLevel,
        parent: Option<LeaseKey>,
    ) -> (OplockLevel, Vec<CreateContext>) {
        let info = self.session.client().connection_info();
        match lease {
            Some((key, state)) if info.supports_leasing() => {
                let v2 = info.dialect.is_smb3();
                let parent = parent.filter(|_| v2);
                let lease = LeaseContext {
                    key,
                    state,
                    v2,
                    flags: if parent.is_some() {
                        LeaseFlags::PARENT_LEASE_KEY_SET
                    } else {
                        LeaseFlags::empty()
                    },
                    parent_key: parent.unwrap_or_default(),
                    ..LeaseContext::default()
                };
                let context = CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode());
                (OplockLevel::LEASE, vec![context])
            }
            _ => (oplock, Vec::new()),
        }
    }

    async fn create(
        &self,
        name: &str,
        options: &OpenOptions,
        requested_oplock_level: OplockLevel,
        contexts: Vec<CreateContext>,
    ) -> Result<CreateResponse> {
        let request = CreateRequest {
            requested_oplock_level,
            impersonation_level: ImpersonationLevel::IMPERSONATION,
            desired_access: options.access,
            file_attributes: options.attributes,
            share_access: options.share,
            create_disposition: options.disposition,
            create_options: options.options,
            name: if self.is_dfs() {
                let prefix = self.inner.path.trim_start_matches('\\');
                if name.is_empty() {
                    prefix.to_owned()
                } else {
                    format!("{prefix}\\{name}")
                }
            } else {
                name.to_owned()
            },
            contexts,
        };
        let flags = if self.is_dfs() {
            HeaderFlags::DFS_OPERATIONS
        } else {
            HeaderFlags::empty()
        };
        let response = self
            .session
            .send_with_flags(
                RequestBody::Create(request),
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
        Ok(body)
    }

    /// `breaks` is the [`Connection::break_position`](crate::connection::Connection::break_position) before the
    /// CREATE.
    fn finish_open(&self, name: &str, body: CreateResponse, durable: Option<DurableHandle>, breaks: u64) -> File {
        let caching = granted_caching(&body);
        let directory = body.file_attributes.contains(FileAttributes::DIRECTORY);
        let mut record = None;
        if caching != Caching::None {
            let open = OpenRecord::new(
                body.file_id,
                self.session.session_id(),
                self.inner.tree_id,
                // Break acknowledgments go encrypted when the share or the session asks for it.
                self.is_encrypted(),
                caching,
            );
            self.session.client().connection().register_open(&open, breaks);
            if let (true, Caching::Lease { key, .. }) = (directory, caching) {
                self.inner
                    .directory_leases
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(name.to_lowercase(), (key, Arc::downgrade(&open)));
            }
            record = Some(open);
        }
        let durable_open = durable.is_some();
        let file = File::new(self.clone(), &body, record, durable);
        if durable_open {
            self.register_durable(file.shared());
        }
        file
    }

    fn register_durable(&self, shared: &Arc<HandleShared>) {
        let mut opens = self.inner.durable_opens.lock().unwrap_or_else(PoisonError::into_inner);
        opens.retain(|open| open.strong_count() > 0);
        opens.push(Arc::downgrade(shared));
    }

    /// [`Tree::reconnect`], again for a while when the server still holds the handle for its lost connection
    /// (it has not noticed the loss yet).
    async fn reclaim(&self, handle: &DurableHandle) -> Result<File> {
        let deadline = tokio::time::Instant::now() + RECLAIM_PATIENCE;
        loop {
            match self.reconnect(handle).await {
                Err(error)
                    if matches!(
                        error.status(),
                        Some(NtStatus::OBJECT_NAME_NOT_FOUND | NtStatus::FILE_NOT_AVAILABLE)
                    ) && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    }

    /// Replaces a tree whose connection was lost ([MS-SMB2] 3.2.4.4, 3.2.7.1): connects again to the same server
    /// with the same `ClientConfig` (and so the same `ClientGuid`), sets up a session with the same credentials,
    /// connects the share, and reclaims there every durable handle still open on this tree. Their [`File`]s
    /// carry on with the new tree and FileId; a handle the server no longer has stays lost (its requests fail).
    /// Files call it on their own when a request fails with their connection; concurrent calls share one
    /// reconnection. Needs a client made with [`Client::connect`](crate::Client::connect).
    ///
    /// Returns the tree itself while its session still has a connection. The recovery goes on when its caller leaves:
    /// the other files need it, and the server closes a handle whose reopening is given up.
    pub async fn recover(&self) -> Result<Tree> {
        let mut tree = self.clone();
        while tree.session.channel_count() == 0 {
            // The replacement may be lost too: it reclaims the handles it holds then.
            tree = tokio::spawn(async move { tree.recover_once().await })
                .await
                .map_err(|error| Error::protocol(format!("the recovery failed: {error}")))??;
        }
        Ok(tree)
    }

    async fn recover_once(&self) -> Result<Tree> {
        let mut recovered = self.inner.recovered.lock().await;
        if let Some(tree) = recovered.as_ref() {
            return Ok(tree.clone());
        }
        let client = self.session.client().reconnect().await?;
        let session = self.session.reestablish(&client).await?;
        let tree = session.tree_connect(&self.inner.path).await?;
        let opens = std::mem::take(&mut *self.inner.durable_opens.lock().unwrap_or_else(PoisonError::into_inner));
        let mut reclaimed = 0usize;
        for open in opens.iter().filter_map(Weak::upgrade) {
            if open.closed.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }
            let Some(handle) = open.binding().durable_handle() else {
                continue;
            };
            match tree.reclaim(&handle).await {
                Ok(file) => {
                    if file.hand_over(&open) {
                        tree.register_durable(&open);
                        reclaimed += 1;
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, path = handle.path(), "durable handle not reclaimed");
                    if session.channel_count() == 0 {
                        // The next recovery tries again.
                        tree.register_durable(&open);
                    }
                }
            }
        }
        tracing::debug!(path = %self.inner.path, reclaimed, "tree recovered");
        *recovered = Some(tree.clone());
        Ok(tree)
    }

    /// Watches a directory for changes (see [`File::change_notify`]). Returns once the server watches it, so that no
    /// change made after that, by anyone, is missed.
    pub async fn watch(&self, path: &str, filter: CompletionFilter, recursive: bool) -> Result<Watcher> {
        let directory = self.open(path, &OpenOptions::new().read(true).directory(true)).await?;
        let mut watcher = Watcher {
            directory: Arc::new(directory),
            filter,
            recursive,
            pending: tokio::sync::Mutex::new(None),
        };
        let accepted = Arc::<Notify>::default();
        let mut request = watcher.request(Arc::clone(&accepted));
        let accept = async {
            tokio::select! {
                () = accepted.notified() => (),
                // Changes already, or an error: for `next`.
                changes = &mut request => request = tokio::spawn(ready(changes.unwrap_or_else(|e| Err(lost_task(&e))))),
            }
        };
        let accept = match self.session.client().connection().request_timeout() {
            Some(timeout) => tokio::time::timeout(timeout, accept).await.map_err(|_| Error::Timeout),
            None => {
                accept.await;
                Ok(())
            }
        };
        *watcher.pending.get_mut() = Some(request);
        accept?;
        Ok(watcher)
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
        let mut buffer = ironsmb_core::WriteBuf::new();
        FileRenameInformation {
            replace_if_exists,
            root_directory: 0,
            file_name: target,
        }
        .encode(&mut buffer)?;
        let result = file
            .set_info(
                InfoType::FILE,
                ironsmb_pdu::fscc::FileInformationClass::RENAME.0,
                buffer.into_inner(),
            )
            .await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Has the server copy a file within the share: its data does not come through the client.
    ///
    /// An existing `to` is replaced with `replace_if_exists`, and stays as it is when the source cannot be opened or
    /// the server does not copy files at all (`STATUS_NOT_SUPPORTED` or `STATUS_INVALID_DEVICE_REQUEST`: read and
    /// write the file then). Once `to` is open, a copy that fails deletes `to`; so does one whose future is
    /// dropped, in the background. A file cannot be copied onto itself (`STATUS_SHARING_VIOLATION`).
    pub async fn copy_file(&self, from: &str, to: &str, replace_if_exists: bool) -> Result<()> {
        self.copy_file_with(from, to, replace_if_exists, |_| {}).await
    }

    /// Like [`Tree::copy_file`], and calls `progress` with the bytes copied so far.
    pub async fn copy_file_with(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        mut progress: impl FnMut(u64),
    ) -> Result<()> {
        let (copied, mut news) = mpsc::unbounded_channel();
        let (tree, from, to) = (self.clone(), from.to_owned(), to.to_owned());
        // On its own, so that it cleans up when the caller leaves, which drops `news`.
        let copying = tokio::spawn(async move { tree.copy_until_left(&from, &to, replace_if_exists, &copied).await });
        while let Some(bytes) = news.recv().await {
            progress(bytes);
        }
        copying
            .await
            .unwrap_or_else(|error| Err(Error::Closed(format!("the copy did not end: {error}"))))
    }

    async fn copy_until_left(
        &self,
        from: &str,
        to: &str,
        replace_if_exists: bool,
        copied: &mpsc::UnboundedSender<u64>,
    ) -> Result<()> {
        let source = self.open(from, &OpenOptions::new().read(true).directory(false)).await?;
        let result = async {
            // Before the target is touched: servers that cannot copy fail here.
            let mut copy = source.server_copy().await?;
            if copied.is_closed() {
                return Err(left());
            }
            let target = self.open(to, &OpenOptions::copy_target(replace_if_exists)).await?;
            let written = async {
                while target.copy_chunks(&mut copy).await? {
                    if copied.send(copy.copied()).is_err() {
                        return Err(left());
                    }
                }
                // Also for an empty file.
                if copied.is_closed() { Err(left()) } else { Ok(()) }
            }
            .await;
            let closed = target.close().await;
            let result = written.and(closed);
            if result.is_err() {
                // When this fails too, it stays.
                let _ = tokio::time::timeout(CLEANUP_TIMEOUT, self.remove_file(to)).await;
            }
            result
        }
        .await;
        let closed = source.close().await;
        // The copy is whole, whatever became of the source.
        if let Err(error) = closed {
            tracing::debug!(%error, "cannot close the source of a copy");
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
        Ok(FileFsFullSizeInformation::decode(&mut ironsmb_core::ReadCursor::new(
            &buffer,
        ))?)
    }

    /// Disconnects from the share.
    ///
    /// Dropped once it was polled, it goes on: the share does not stay connected.
    pub async fn disconnect(self) -> Result<()> {
        to_the_end(async move {
            self.send(RequestBody::TreeDisconnect, 0)
                .await?
                .check(Command::TreeDisconnect)?;
            Ok(())
        })
        .await
    }
}

/// What a copy ends with when its caller is gone, for nobody to see.
fn left() -> Error {
    Error::Closed(String::from("the caller left"))
}

/// A share that this crate connected for a purpose of its own: disconnected also when the caller leaves in the middle.
pub(crate) struct Visit {
    tree: Tree,
    is_over: bool,
}

impl Visit {
    pub(crate) fn new(tree: Tree) -> Self {
        Self { tree, is_over: false }
    }

    /// The share is the caller's from now on.
    pub(crate) fn keep(mut self) -> Tree {
        self.is_over = true;
        self.tree.clone()
    }

    pub(crate) async fn leave(self) {
        if let Err(error) = self.keep().disconnect().await {
            tracing::debug!(%error, "tree disconnect failed");
        }
    }
}

impl std::ops::Deref for Visit {
    type Target = Tree;

    fn deref(&self) -> &Tree {
        &self.tree
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        if !self.is_over
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // Not with a guard of its own: a runtime that ends drops what it is given, and that would go on for ever.
            let tree = self.tree.clone();
            runtime.spawn(async move { tree.disconnect().await });
        }
    }
}

/// A directory being watched for changes ([`Tree::watch`]).
///
/// Its CHANGE_NOTIFY request runs in a task of its own: a [`Watcher::next`] dropped before the changes come
/// (in a `select!` or under a timeout) leaves the request on the server, and the next call takes its answer,
/// so no change is lost between calls.
#[derive(Debug)]
pub struct Watcher {
    directory: Arc<File>,
    filter: CompletionFilter,
    recursive: bool,
    pending: tokio::sync::Mutex<Option<tokio::task::JoinHandle<Result<DirectoryChanges>>>>,
}

impl Watcher {
    /// Waits for the next changes.
    pub async fn next(&self) -> Result<DirectoryChanges> {
        let mut pending = self.pending.lock().await;
        let task = pending.get_or_insert_with(|| self.request(Arc::default()));
        let joined = task.await;
        *pending = None;
        joined.map_err(|e| lost_task(&e))?
    }

    /// Asks for changes in a task; the server says through `accepted` that it has nothing to tell yet.
    fn request(&self, accepted: Arc<Notify>) -> tokio::task::JoinHandle<Result<DirectoryChanges>> {
        let directory = Arc::clone(&self.directory);
        let (filter, recursive) = (self.filter, self.recursive);
        tokio::spawn(async move { directory.request_changes(filter, recursive, accepted).await })
    }

    /// The open directory.
    pub fn directory(&self) -> &File {
        &self.directory
    }

    /// Stops watching: cancels the request in flight and closes the directory.
    pub async fn close(mut self) -> Result<()> {
        if let Some(task) = self.pending.get_mut().take() {
            task.abort();
            let _ = task.await;
        }
        let directory = Arc::clone(&self.directory);
        drop(self);
        match Arc::try_unwrap(directory) {
            Ok(directory) => directory.close().await,
            // Still shared (cannot happen once the task is gone): the last owner closes it when dropped.
            Err(_) => Ok(()),
        }
    }
}

fn lost_task(error: &tokio::task::JoinError) -> Error {
    Error::protocol(format!("change notify task failed: {error}"))
}

impl Drop for Watcher {
    fn drop(&mut self) {
        if let Some(task) = self.pending.get_mut().take() {
            task.abort();
        }
    }
}

/// The oplock or lease a CREATE response grants.
fn granted_caching(response: &CreateResponse) -> Caching {
    match response.oplock_level {
        OplockLevel::NONE => Caching::None,
        OplockLevel::LEASE => find_create_context(&response.contexts, CreateContext::REQUEST_LEASE)
            .and_then(|context| LeaseContext::decode(&context.data).ok())
            .map(|lease| Caching::Lease {
                key: lease.key,
                state: lease.state,
                epoch: lease.epoch,
            })
            .unwrap_or_default(),
        level => Caching::Oplock(level),
    }
}

/// The durability a CREATE response grants: `Some((timeout, persistent))`, the timeout `None` when the server did
/// not say.
fn granted_durability(response: &CreateResponse) -> Option<(Option<Duration>, bool)> {
    if let Some(context) = find_create_context(&response.contexts, CreateContext::DURABLE_HANDLE_REQUEST_V2) {
        let decoded = DurableResponseV2::decode(&context.data).ok();
        let timeout = decoded.map(|r| Duration::from_millis(u64::from(r.timeout_ms)));
        return Some((timeout, decoded.is_some_and(|r| r.persistent)));
    }
    find_create_context(&response.contexts, CreateContext::DURABLE_HANDLE_REQUEST).map(|_| (None, false))
}

/// What it takes to reopen a durable handle after a disconnection ([`File::durable_handle`],
/// [`Tree::reconnect`]).
#[derive(Debug, Clone)]
pub struct DurableHandle {
    path: String,
    options: OpenOptions,
    file_id: FileId,
    /// Version 2 (SMB 3.x).
    create_guid: Option<[u8; 16]>,
    timeout: Option<Duration>,
    persistent: bool,
}

impl DurableHandle {
    /// Path of the file in its share.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn file_id(&self) -> FileId {
        self.file_id
    }

    /// How long the server keeps the handle after a disconnection, when it said.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Version 2 durable handle (SMB 3.x), identified by a create GUID.
    pub fn is_v2(&self) -> bool {
        self.create_guid.is_some()
    }

    /// A persistent handle: the server keeps it whatever happens to its oplock or lease.
    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    fn lease(&self) -> Option<(LeaseKey, LeaseState)> {
        self.options.lease
    }

    fn oplock(&self) -> OplockLevel {
        self.options.oplock
    }

    /// Updates the lease state to ask for on reconnection.
    pub(crate) fn with_caching(mut self, caching: Caching) -> Self {
        if let (Caching::Lease { key, state, .. }, Some(lease)) = (caching, self.options.lease.as_mut()) {
            *lease = (key, state);
        }
        self
    }
}
