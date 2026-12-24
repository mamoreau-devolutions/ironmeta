//! Open files and directories.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use ironsmb_connector::ServerCopy;
pub use ironsmb_connector::{DirectoryChanges, Metadata};
use ironsmb_core::ReadCursor;
pub use ironsmb_pdu::fscc::DirectoryEntry;
use ironsmb_pdu::fscc::{
    FileInformationClass, FileNetworkOpenInformation, FileNotifyInformation, InfoType, SecurityInformation, fsctl,
};
use ironsmb_pdu::{
    ChangeNotifyFlags, ChangeNotifyRequest, CloseFlags, CloseRequest, Command, CompletionFilter, CreateResponse,
    FileId, FlushRequest, IoctlFlags, IoctlRequest, LockElement, LockFlags, LockRequest, NtStatus, QueryDirectoryFlags,
    QueryDirectoryRequest, QueryInfoRequest, ReadRequest, RequestBody, ResponseBody, SetInfoRequest, ShareType,
    WriteFlags, WriteRequest,
};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::client::to_the_end;
use crate::connection::Response;
use crate::oplock::{Caching, OpenRecord};
use crate::tree::{DurableHandle, Tree};
use crate::{Error, Result};

/// Enough for a security descriptor, but those with the longest lists.
const SECURITY_BUFFER: u32 = 65536;

/// Two lists of at most 64 KiB, and two identifiers.
const LARGEST_SECURITY: u32 = 3 * 65536;

/// The most `read_to_end` reserves up front.
const PREALLOCATED: usize = 64 << 20;
/// Concurrent requests used by [`File::read_to_end`] and [`File::write_all_at`].
const PIPELINE_DEPTH: usize = 4;
/// Output buffer of QUERY_DIRECTORY requests.
const DIRECTORY_BUFFER: u32 = 65536;
/// Output buffer of CHANGE_NOTIFY requests.
const NOTIFY_BUFFER: u32 = 65536;
/// The most entries [`File::list`] returns.
const LONGEST_LISTING: usize = 1 << 22;

/// A handle that can be copied into concurrent tasks.
#[derive(Debug, Clone)]
struct Handle(Arc<HandleShared>);

/// What a handle is bound to. A durable handle reclaimed on a new connection ([`Tree::recover`]) gets a new
/// binding, which the [`File`] it belongs to uses from then on.
#[derive(Debug, Clone)]
pub(crate) struct Binding {
    pub(crate) tree: Tree,
    pub(crate) file_id: FileId,
    /// Oplock or lease state, for opens that hold one.
    pub(crate) record: Option<Arc<OpenRecord>>,
    pub(crate) durable: Option<DurableHandle>,
}

impl Binding {
    pub(crate) fn caching(&self) -> Caching {
        self.record.as_ref().map(|r| r.caching()).unwrap_or_default()
    }

    /// The durable handle with the caching the open holds now.
    pub(crate) fn durable_handle(&self) -> Option<DurableHandle> {
        Some(self.durable.clone()?.with_caching(self.caching()))
    }
}

/// The state of an open shared by its [`File`] and the tree that may reclaim it.
#[derive(Debug)]
pub(crate) struct HandleShared {
    binding: RwLock<Binding>,
    pub(crate) closed: AtomicBool,
    /// Somebody else closes the handle ([`Session::lend_file`](crate::Session::lend_file)).
    lent: bool,
}

impl HandleShared {
    pub(crate) fn binding(&self) -> Binding {
        self.binding.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Takes a new binding; `false` when the file is closed, by a caller that knows the old one.
    pub(crate) fn rebind(&self, binding: Binding) -> bool {
        let mut current = self.binding.write().unwrap_or_else(PoisonError::into_inner);
        let open = !self.closed.load(Ordering::SeqCst);
        if open {
            *current = binding;
        }
        open
    }
}

impl Handle {
    fn binding(&self) -> Binding {
        self.0.binding()
    }

    /// Sends a request on the open (`make` builds it for a FileId). When the connection of a durable handle is
    /// lost, the tree reclaims its durable handles on a new connection ([`Tree::recover`]) and the request goes
    /// again, except a LOCK, which may have been granted: its error is returned once the handle is back.
    async fn send(&self, size: usize, make: impl Fn(FileId) -> RequestBody) -> Result<Response> {
        self.send_accepted(size, make, &Arc::default()).await
    }

    /// Like `send`; `accepted` is notified when the server says that the request waits.
    async fn send_accepted(
        &self,
        size: usize,
        make: impl Fn(FileId) -> RequestBody,
        accepted: &Arc<Notify>,
    ) -> Result<Response> {
        let binding = self.binding();
        let body = make(binding.file_id);
        let lock = matches!(body, RequestBody::Lock(_));
        match Self::send_on(&binding.tree, body, size, accepted).await {
            Err(error) if self.reclaims(&binding, &error) => {
                tracing::debug!(%error, "connection lost: reclaiming durable handles");
                binding.tree.recover().await?;
                let binding = self.binding();
                if lock {
                    return Err(error);
                }
                Self::send_on(&binding.tree, make(binding.file_id), size, accepted).await
            }
            result => result,
        }
    }

    /// Sends a request on an open, without a timeout when it may take as long as others please: the other end of the
    /// pipe, or whoever holds the range or changes the directory.
    async fn send_on(tree: &Tree, body: RequestBody, size: usize, accepted: &Arc<Notify>) -> Result<Response> {
        let waits = tree.share_type() == ShareType::PIPE
            || match &body {
                RequestBody::ChangeNotify(_) => true,
                RequestBody::Lock(request) => request
                    .locks
                    .iter()
                    .any(|lock| !lock.flags.intersects(LockFlags::FAIL_IMMEDIATELY | LockFlags::UNLOCK)),
                _ => false,
            };
        if waits {
            tree.send_waiting(body, size, Arc::clone(accepted)).await
        } else {
            tree.send(body, size).await
        }
    }

    /// `true` when `error` lost the last connection of a durable handle still open. A new session would end the one
    /// that goes on over another.
    fn reclaims(&self, binding: &Binding, error: &Error) -> bool {
        matches!(error, Error::Closed(_) | Error::Io(_))
            && binding.durable.is_some()
            && !self.0.closed.load(Ordering::SeqCst)
            && binding.tree.session().channel_count() == 0
            && binding.tree.session().client().can_reconnect()
    }

    async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        let tree = self.binding().tree;
        let mut len = len.min(tree.session().client().limits().max_read);
        let flags = if tree.compresses_data() {
            ReadRequest::FLAG_REQUEST_COMPRESSED
        } else {
            0
        };
        let response = loop {
            let result = self
                .send(len as usize, |file_id| {
                    RequestBody::Read(ReadRequest {
                        length: len,
                        offset,
                        file_id,
                        flags,
                        ..ReadRequest::default()
                    })
                })
                .await;
            match smaller(&result, len as usize) {
                Some(size) => len = size as u32,
                None => break result?,
            }
        };
        match response.body {
            ResponseBody::Read(body) if body.data.len() > len as usize => Err(Error::Protocol(format!(
                "a READ of {len} bytes returned {}",
                body.data.len()
            ))),
            ResponseBody::Read(body) => Ok(body.data),
            ResponseBody::Error(_) if response.header.status == NtStatus::END_OF_FILE => Ok(Vec::new()),
            _ => Err(Error::Status {
                command: Command::Read,
                status: response.header.status,
            }),
        }
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let max = self.binding().tree.session().client().limits().max_write as usize;
        let mut data = &data[..data.len().min(max)];
        let response = loop {
            let result = self
                .send(data.len(), |file_id| {
                    RequestBody::Write(WriteRequest {
                        offset,
                        file_id,
                        remaining_bytes: 0,
                        flags: WriteFlags::empty(),
                        data: data.to_vec(),
                    })
                })
                .await;
            match smaller(&result, data.len()) {
                Some(size) => data = &data[..size],
                None => break result?.check(Command::Write)?,
            }
        };
        match response.body {
            ResponseBody::Write(body) if body.count as usize > data.len() => Err(Error::Protocol(format!(
                "a WRITE of {} bytes wrote {}",
                data.len(),
                body.count
            ))),
            ResponseBody::Write(body) => Ok(body.count as usize),
            _ => Err(Error::protocol("unexpected WRITE response")),
        }
    }

    async fn close(&self) -> Result<()> {
        let binding = self.binding();
        let request = CloseRequest {
            flags: CloseFlags::empty(),
            file_id: binding.file_id,
        };
        let response = binding.tree.send(RequestBody::Close(request), 0).await;
        if let Some(record) = &binding.record {
            binding.tree.session().client().connection().unregister_open(record);
        }
        response?.check(Command::Close)?;
        Ok(())
    }
}

/// An open file, directory or named pipe.
///
/// Close it with [`File::close`]; a file dropped while open is closed by a background task.
#[derive(Debug)]
pub struct File {
    handle: Handle,
    metadata: Metadata,
}

impl File {
    pub(crate) fn new(
        tree: Tree,
        response: &CreateResponse,
        record: Option<Arc<OpenRecord>>,
        durable: Option<DurableHandle>,
    ) -> Self {
        Self::with_owner(tree, response, record, durable, false)
    }

    /// The file of a handle that somebody else closes.
    pub(crate) fn lent(tree: Tree, response: &CreateResponse) -> Self {
        Self::with_owner(tree, response, None, None, true)
    }

    fn with_owner(
        tree: Tree,
        response: &CreateResponse,
        record: Option<Arc<OpenRecord>>,
        durable: Option<DurableHandle>,
        lent: bool,
    ) -> Self {
        Self {
            metadata: Metadata::from(response),
            handle: Handle(Arc::new(HandleShared {
                binding: RwLock::new(Binding {
                    tree,
                    file_id: response.file_id,
                    record,
                    durable,
                }),
                closed: AtomicBool::new(false),
                lent,
            })),
        }
    }

    /// The state the tree keeps to reclaim the handle ([`Tree::recover`]).
    pub(crate) fn shared(&self) -> &Arc<HandleShared> {
        &self.handle.0
    }

    /// Gives the binding of the file to another [`File`] (see [`Tree::recover`]), unless that one is closed: then this
    /// one closes it.
    pub(crate) fn hand_over(self, to: &HandleShared) -> bool {
        let taken = to.rebind(self.handle.binding());
        if taken {
            self.handle.0.closed.store(true, Ordering::SeqCst);
        }
        taken
    }

    /// The FileId of the open (a new one when the handle was reclaimed on a new connection).
    pub fn file_id(&self) -> FileId {
        self.handle.binding().file_id
    }

    /// What [`Tree::reconnect`](crate::Tree::reconnect) needs to reopen the file after its connection broke,
    /// when the server made the handle durable.
    pub fn durable_handle(&self) -> Option<DurableHandle> {
        self.handle.binding().durable_handle()
    }

    /// The oplock or lease the open holds now: what it was granted, lowered by the breaks since.
    pub fn caching(&self) -> Caching {
        self.handle.binding().caching()
    }

    /// The tree of the open (a new one when the handle was reclaimed on a new connection).
    pub fn tree(&self) -> Tree {
        self.handle.binding().tree
    }

    /// Metadata returned when the file was opened.
    pub fn open_metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Reads up to `len` bytes at `offset` in one request (at most the negotiated read size). Returns an empty
    /// vector at the end of the file.
    pub async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        self.handle.read_at(offset, len).await
    }

    /// Reads the file from `offset` to its end, with several requests in flight.
    pub async fn read_to_end_from(&self, mut offset: u64) -> Result<Vec<u8>> {
        let size = self.metadata().await?.end_of_file;
        // The size comes from the server: reserve what is likely, let the vector grow beyond.
        let mut out =
            Vec::with_capacity(usize::try_from(size.saturating_sub(offset)).map_or(0, |n| n.min(PREALLOCATED)));

        // Known size: read chunks concurrently, in order.
        while offset < size {
            let chunk = u64::from(self.tree().session().client().limits().max_read);
            let mut tasks = JoinSet::new();
            let mut starts = Vec::new();
            for i in 0..PIPELINE_DEPTH as u64 {
                let start = offset.saturating_add(i * chunk);
                if start >= size {
                    break;
                }
                let handle = self.handle.clone();
                let len = (size - start).min(chunk) as u32;
                starts.push(start);
                tasks.spawn(async move { (start, handle.read_at(start, len).await) });
            }
            let mut results = Vec::with_capacity(starts.len());
            while let Some(joined) = tasks.join_next().await {
                let (start, data) = joined.map_err(|e| Error::protocol(format!("read task failed: {e}")))?;
                results.push((start, data?));
            }
            results.sort_by_key(|(start, _)| *start);
            for (start, data) in results {
                if start != offset {
                    // A previous chunk was short: read on from its end.
                    break;
                }
                offset += data.len() as u64;
                out.extend_from_slice(&data);
                if data.is_empty() {
                    return Ok(out);
                }
            }
        }
        // The file may have grown since the size was queried.
        loop {
            let data = self.handle.read_at(offset, u32::MAX).await?;
            if data.is_empty() {
                return Ok(out);
            }
            offset += data.len() as u64;
            out.extend_from_slice(&data);
        }
    }

    /// Reads the whole file.
    pub async fn read_to_end(&self) -> Result<Vec<u8>> {
        self.read_to_end_from(0).await
    }

    /// Writes up to the negotiated write size at `offset` in one request; returns the bytes written.
    pub async fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        self.handle.write_at(offset, data).await
    }

    /// Writes all of `data` at `offset`, with several requests in flight.
    pub async fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let chunk = self.tree().session().client().limits().max_write as usize;
        if data.len() > chunk && offset.checked_add(data.len() as u64).is_none() {
            return Err(Error::InvalidInput(
                "the data would end beyond the largest offset".to_owned(),
            ));
        }
        let data: Arc<[u8]> = Arc::from(data);
        let mut tasks = JoinSet::new();
        let mut position = 0usize;
        loop {
            while tasks.len() < PIPELINE_DEPTH && position < data.len() {
                let start = position;
                let end = (start + chunk).min(data.len());
                position = end;
                let handle = self.handle.clone();
                let data = Arc::clone(&data);
                tasks.spawn(async move {
                    let mut done = start;
                    while done < end {
                        let n = handle
                            .write_at(offset.saturating_add(done as u64), &data[done..end])
                            .await?;
                        if n == 0 {
                            return Err(Error::protocol("the server wrote zero bytes"));
                        }
                        done += n;
                    }
                    Ok::<_, Error>(())
                });
            }
            match tasks.join_next().await {
                Some(joined) => joined.map_err(|e| Error::protocol(format!("write task failed: {e}")))??,
                None => return Ok(()),
            }
        }
    }

    /// Flushes cached data to stable storage on the server.
    pub async fn flush(&self) -> Result<()> {
        self.handle
            .send(0, |file_id| RequestBody::Flush(FlushRequest { file_id }))
            .await?
            .check(Command::Flush)?;
        Ok(())
    }

    /// Locks a byte range, waiting until no other open holds a conflicting lock ([MS-SMB2] 3.2.4.19).
    ///
    /// An exclusive lock keeps other opens from reading and writing the range; a shared lock lets every open
    /// read it and none write it. Dropping the future (or a request timeout) cancels the wait on the server.
    pub async fn lock(&self, offset: u64, length: u64, exclusive: bool) -> Result<()> {
        let flags = if exclusive {
            LockFlags::EXCLUSIVE_LOCK
        } else {
            LockFlags::SHARED_LOCK
        };
        self.lock_ranges(&[LockElement { offset, length, flags }]).await
    }

    /// Locks a byte range if no other open holds a conflicting lock; returns `false` if one does.
    pub async fn try_lock(&self, offset: u64, length: u64, exclusive: bool) -> Result<bool> {
        let mut flags = LockFlags::FAIL_IMMEDIATELY;
        flags |= if exclusive {
            LockFlags::EXCLUSIVE_LOCK
        } else {
            LockFlags::SHARED_LOCK
        };
        match self.lock_ranges(&[LockElement { offset, length, flags }]).await {
            Ok(()) => Ok(true),
            Err(Error::Status {
                status: NtStatus::LOCK_NOT_GRANTED | NtStatus::FILE_LOCK_CONFLICT,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Releases a range locked by this handle; `offset` and `length` must match the lock exactly.
    pub async fn unlock(&self, offset: u64, length: u64) -> Result<()> {
        self.lock_ranges(&[LockElement {
            offset,
            length,
            flags: LockFlags::UNLOCK,
        }])
        .await
    }

    /// Sends one LOCK request with these elements: all unlocks, or locks that all have
    /// `FAIL_IMMEDIATELY` when there is more than one (the server takes all of them or none).
    pub async fn lock_ranges(&self, locks: &[LockElement]) -> Result<()> {
        self.handle
            .send(0, |file_id| {
                RequestBody::Lock(LockRequest {
                    lock_sequence: 0,
                    file_id,
                    locks: locks.to_vec(),
                })
            })
            .await?
            .check(Command::Lock)?;
        Ok(())
    }

    /// Sends a QUERY_INFO request and returns the output buffer.
    pub async fn query_info(&self, info_type: InfoType, class: u8, output_buffer_length: u32) -> Result<Vec<u8>> {
        self.query(info_type, class, output_buffer_length, 0).await
    }

    async fn query(
        &self,
        info_type: InfoType,
        class: u8,
        output_buffer_length: u32,
        additional_information: u32,
    ) -> Result<Vec<u8>> {
        let response = self
            .handle
            .send(output_buffer_length as usize, |file_id| {
                RequestBody::QueryInfo(QueryInfoRequest {
                    info_type,
                    file_info_class: class,
                    output_buffer_length,
                    input: Vec::new(),
                    additional_information,
                    flags: 0,
                    file_id,
                })
            })
            .await?;
        match response.body {
            ResponseBody::QueryInfo(body) => limited_output(Command::QueryInfo, body.buffer, output_buffer_length),
            _ => Err(Error::Status {
                command: Command::QueryInfo,
                status: response.header.status,
            }),
        }
    }

    /// Sends a SET_INFO request.
    pub async fn set_info(&self, info_type: InfoType, class: u8, buffer: Vec<u8>) -> Result<()> {
        self.set(info_type, class, buffer, 0).await
    }

    async fn set(&self, info_type: InfoType, class: u8, buffer: Vec<u8>, additional_information: u32) -> Result<()> {
        let size = buffer.len();
        self.handle
            .send(size, |file_id| {
                RequestBody::SetInfo(SetInfoRequest {
                    info_type,
                    file_info_class: class,
                    additional_information,
                    file_id,
                    buffer: buffer.clone(),
                })
            })
            .await?
            .check(Command::SetInfo)?;
        Ok(())
    }

    /// Parts of the security descriptor, in its self-relative form ([MS-DTYP] 2.4.6). The owner, the group and the
    /// access control list need `READ_CONTROL`, which [`OpenOptions::read`](crate::OpenOptions::read) asks for.
    pub async fn security(&self, parts: SecurityInformation) -> Result<Vec<u8>> {
        let limit = self.tree().session().client().limits().max_transact;
        let query = |size| self.query(InfoType::SECURITY, 0, size, parts.bits());
        let size = SECURITY_BUFFER.min(limit);
        match query(size).await {
            Err(Error::Status { status, .. }) if status == NtStatus::BUFFER_TOO_SMALL && size < limit => {
                query(LARGEST_SECURITY.min(limit)).await
            }
            result => result,
        }
    }

    /// Replaces parts of the security descriptor with those of `descriptor`, which is self-relative. The access control
    /// list needs `WRITE_DAC`; the owner and the group need `WRITE_OWNER`
    /// ([`OpenOptions::access`](crate::OpenOptions::access)).
    pub async fn set_security(&self, parts: SecurityInformation, descriptor: Vec<u8>) -> Result<()> {
        self.set(InfoType::SECURITY, 0, descriptor, parts.bits()).await
    }

    /// Current attributes, times and size.
    pub async fn metadata(&self) -> Result<Metadata> {
        let buffer = self
            .query_info(InfoType::FILE, FileInformationClass::NETWORK_OPEN.0, 56)
            .await?;
        Ok(FileNetworkOpenInformation::decode(&mut ReadCursor::new(&buffer))?.into())
    }

    /// Truncates or extends the file.
    pub async fn set_len(&self, len: u64) -> Result<()> {
        self.set_info(
            InfoType::FILE,
            FileInformationClass::END_OF_FILE.0,
            len.to_le_bytes().to_vec(),
        )
        .await
    }

    /// Marks the file for deletion when the last handle closes (needs delete access).
    pub async fn set_delete_on_close(&self, delete: bool) -> Result<()> {
        self.set_info(
            InfoType::FILE,
            FileInformationClass::DISPOSITION.0,
            vec![u8::from(delete)],
        )
        .await
    }

    /// Sends an FSCTL and returns its output.
    pub async fn fsctl(&self, ctl_code: u32, input: Vec<u8>, max_output: u32) -> Result<Vec<u8>> {
        let response = self.ioctl(ctl_code, &input, max_output).await?.check(Command::Ioctl)?;
        match response.body {
            ResponseBody::Ioctl(body) => limited_output(Command::Ioctl, body.output, max_output),
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Sends an FSCTL; the answer may be a failure.
    async fn ioctl(&self, ctl_code: u32, input: &[u8], max_output: u32) -> Result<Response> {
        let size = input.len().max(max_output as usize);
        self.handle
            .send(size, |file_id| {
                RequestBody::Ioctl(IoctlRequest {
                    ctl_code,
                    file_id,
                    input: input.to_vec(),
                    max_input_response: 0,
                    max_output_response: max_output,
                    flags: IoctlFlags::IS_FSCTL,
                })
            })
            .await
    }

    /// Prepares the copy of this file by the server ([`File::copy_chunks`]).
    pub(crate) async fn server_copy(&self) -> Result<ServerCopy> {
        let key = self
            .fsctl(fsctl::SRV_REQUEST_RESUME_KEY, Vec::new(), ServerCopy::KEY_OUTPUT)
            .await?;
        Ok(ServerCopy::new(&key, self.metadata().await?.end_of_file)?)
    }

    /// Has the server write the next part of `copy` to this file; `false` when nothing is left.
    pub(crate) async fn copy_chunks(&self, copy: &mut ServerCopy) -> Result<bool> {
        while let Some(input) = copy.request() {
            let before = copy.copied();
            let response = self
                .ioctl(fsctl::SRV_COPYCHUNK, &input, ServerCopy::COPY_OUTPUT)
                .await?;
            copy.answer(response.header.status, &response.body)?;
            // Nothing was when the server told its limits.
            if copy.copied() > before {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Waits for changes in this directory (and its subdirectories with `watch_tree`) that match `filter`
    /// ([MS-SMB2] 3.2.4.21). The server keeps collecting changes between calls on the same handle, so calling
    /// it again right away misses nothing. Dropping the future cancels the request.
    pub async fn change_notify(&self, filter: CompletionFilter, watch_tree: bool) -> Result<DirectoryChanges> {
        self.request_changes(filter, watch_tree, Arc::default()).await
    }

    /// [`File::change_notify`]; `accepted` is notified when the server says that it has no change yet.
    pub(crate) async fn request_changes(
        &self,
        filter: CompletionFilter,
        watch_tree: bool,
        accepted: Arc<Notify>,
    ) -> Result<DirectoryChanges> {
        let output = NOTIFY_BUFFER.min(self.tree().session().client().limits().max_transact);
        let flags = if watch_tree {
            ChangeNotifyFlags::WATCH_TREE
        } else {
            ChangeNotifyFlags::empty()
        };
        let response = self
            .handle
            .send_accepted(
                output as usize,
                |file_id| {
                    RequestBody::ChangeNotify(ChangeNotifyRequest {
                        flags,
                        output_buffer_length: output,
                        file_id,
                        completion_filter: filter,
                    })
                },
                &accepted,
            )
            .await?;
        match (response.header.status, response.body) {
            (NtStatus::NOTIFY_ENUM_DIR, _) => Ok(DirectoryChanges {
                changes: Vec::new(),
                overflow: true,
            }),
            (NtStatus::SUCCESS, ResponseBody::ChangeNotify(body)) => Ok(DirectoryChanges {
                changes: FileNotifyInformation::decode_list(&limited_output(
                    Command::ChangeNotify,
                    body.buffer,
                    output,
                )?)?,
                overflow: false,
            }),
            (status, _) => Err(Error::Status {
                command: Command::ChangeNotify,
                status,
            }),
        }
    }

    /// Writes `input` to a named pipe and reads the reply (FSCTL_PIPE_TRANSCEIVE).
    pub async fn transceive(&self, input: Vec<u8>, max_output: u32) -> Result<Vec<u8>> {
        self.fsctl(fsctl::PIPE_TRANSCEIVE, input, max_output).await
    }

    /// Lists the entries of an open directory that match `pattern` (such as `*`), `.` and `..` included.
    pub async fn list(&self, pattern: &str) -> Result<Vec<DirectoryEntry>> {
        let class = FileInformationClass::ID_BOTH_DIRECTORY;
        let output = DIRECTORY_BUFFER.min(self.tree().session().client().limits().max_transact);
        let mut entries = Vec::new();
        let mut flags = QueryDirectoryFlags::RESTART_SCANS;
        loop {
            let response = self
                .handle
                .send(output as usize, |file_id| {
                    RequestBody::QueryDirectory(QueryDirectoryRequest {
                        file_information_class: class,
                        flags,
                        file_index: 0,
                        file_id,
                        output_buffer_length: output,
                        pattern: pattern.to_owned(),
                    })
                })
                .await?;
            match response.body {
                ResponseBody::QueryDirectory(body) => {
                    if body.buffer.is_empty() {
                        return Ok(entries);
                    }
                    let part = limited_output(Command::QueryDirectory, body.buffer, output)?;
                    add_entries(&mut entries, class, &part, LONGEST_LISTING)?;
                }
                ResponseBody::Error(_)
                    if matches!(response.header.status, NtStatus::NO_MORE_FILES | NtStatus::NO_SUCH_FILE) =>
                {
                    return Ok(entries);
                }
                _ => {
                    return Err(Error::Status {
                        command: Command::QueryDirectory,
                        status: response.header.status,
                    });
                }
            }
            flags = QueryDirectoryFlags::empty();
        }
    }

    /// Closes the handle.
    ///
    /// Dropped once it was polled, it goes on: the handle does not stay open on the server.
    pub async fn close(self) -> Result<()> {
        self.handle.0.closed.store(true, Ordering::SeqCst);
        if self.handle.0.lent {
            return Ok(());
        }
        let handle = self.handle.clone();
        to_the_end(async move { handle.close().await }).await
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if self.handle.0.closed.swap(true, Ordering::SeqCst) || self.handle.0.lent {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let handle = self.handle.clone();
            runtime.spawn(async move {
                if let Err(e) = handle.close().await {
                    tracing::debug!(error = %e, "background close failed");
                }
            });
        }
    }
}

/// The size that a read or a write of `len` bytes goes again with, when the server took back the credits it costs.
fn smaller(result: &Result<Response>, len: usize) -> Option<usize> {
    match result {
        Err(Error::Credits { granted, .. }) => {
            Some((*granted as usize).saturating_mul(65536)).filter(|size| (1..len).contains(size))
        }
        _ => None,
    }
}

/// The output of a response, which must not be longer than what was asked for: a caller counts on that.
pub(crate) fn limited_output(command: Command, output: Vec<u8>, limit: u32) -> Result<Vec<u8>> {
    if output.len() > limit as usize {
        let length = output.len();
        return Err(Error::protocol(format!(
            "a {command:?} for at most {limit} bytes returned {length}"
        )));
    }
    Ok(output)
}

/// Adds a part of a listing, unless that makes more than `limit` entries: a server could go on for ever.
fn add_entries(
    entries: &mut Vec<DirectoryEntry>,
    class: FileInformationClass,
    part: &[u8],
    limit: usize,
) -> Result<()> {
    entries.extend(DirectoryEntry::decode_list(class, part)?);
    if entries.len() > limit {
        return Err(Error::protocol(format!("a directory of more than {limit} entries")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that never says that a listing is over does not make the client hold any amount of it.
    #[test]
    fn a_listing_has_an_end() {
        let class = FileInformationClass::ID_BOTH_DIRECTORY;
        // One entry without a name: nothing but its fixed part.
        let part = [0u8; 104];
        let mut entries = Vec::new();
        for _ in 0..3 {
            add_entries(&mut entries, class, &part, 3).expect("within the limit");
        }
        assert!(matches!(
            add_entries(&mut entries, class, &part, 3),
            Err(Error::Protocol(_))
        ));
    }
}
