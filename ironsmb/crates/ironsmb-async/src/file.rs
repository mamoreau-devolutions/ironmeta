//! Open files and directories.

use core::sync::atomic::{AtomicBool, Ordering};

use futures_util::future::try_join_all;
use ironsmb_connector::{DirectoryChanges, Metadata, ServerCopy};
use ironsmb_core::ReadCursor;
use ironsmb_pdu::fscc::{
    DirectoryEntry, FileInformationClass, FileNetworkOpenInformation, FileNotifyInformation, InfoType,
    SecurityInformation, fsctl,
};
use ironsmb_pdu::{
    ChangeNotifyFlags, ChangeNotifyRequest, CloseFlags, CloseRequest, Command, CompletionFilter, CreateResponse,
    FileId, FlushRequest, IoctlFlags, IoctlRequest, LockElement, LockFlags, LockRequest, NtStatus, QueryDirectoryFlags,
    QueryDirectoryRequest, QueryInfoRequest, ReadRequest, RequestBody, ResponseBody, SetInfoRequest, WriteFlags,
    WriteRequest,
};

use crate::connection::Response;
use crate::tree::Tree;
use crate::{Error, Result};

/// The most `read_to_end` reserves up front.
const PREALLOCATED: usize = 64 << 20;

/// Enough for a security descriptor, but those with the longest lists.
const SECURITY_BUFFER: u32 = 65536;

/// Two lists of at most 64 KiB, and two identifiers.
const LARGEST_SECURITY: u32 = 3 * 65536;

/// Concurrent requests used by [`File::read_to_end`] and [`File::write_all_at`].
const PIPELINE_DEPTH: usize = 4;
/// Output buffer of QUERY_DIRECTORY requests.
const DIRECTORY_BUFFER: u32 = 65536;
/// Output buffer of CHANGE_NOTIFY requests.
const NOTIFY_BUFFER: u32 = 65536;
/// The most entries [`File::list`] returns.
const LONGEST_LISTING: usize = 1 << 22;

/// An open file, directory or named pipe.
///
/// Close it with [`File::close`]; a file dropped while open is closed without waiting for the answer.
#[derive(Debug)]
pub struct File {
    tree: Tree,
    file_id: FileId,
    metadata: Metadata,
    closed: AtomicBool,
}

/// A READ result: the data, and whether a message-mode pipe has more of the same message
/// (`STATUS_BUFFER_OVERFLOW`).
#[derive(Debug)]
pub(crate) struct ReadResult {
    pub(crate) data: Vec<u8>,
    pub(crate) more: bool,
}

impl File {
    pub(crate) fn new(tree: Tree, response: &CreateResponse) -> Self {
        Self {
            tree,
            file_id: response.file_id,
            metadata: Metadata::from(response),
            closed: AtomicBool::new(false),
        }
    }

    pub fn file_id(&self) -> FileId {
        self.file_id
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Metadata returned when the file was opened.
    pub fn open_metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub(crate) async fn read_raw(&self, offset: u64, len: u32) -> Result<ReadResult> {
        let mut len = len.clamp(1, self.tree.session().client().limits().max_read);
        let response = loop {
            let request = RequestBody::Read(ReadRequest {
                length: len,
                offset,
                file_id: self.file_id,
                flags: if self.tree.compresses_data() {
                    ReadRequest::FLAG_REQUEST_COMPRESSED
                } else {
                    0
                },
                ..ReadRequest::default()
            });
            let result = self.tree.send(&request, len as usize).await;
            match smaller(&result, len as usize) {
                Some(size) => len = size as u32,
                None => break result?,
            }
        };
        match response.body {
            ResponseBody::Read(body) if body.data.len() > len as usize => Err(Error::protocol(format!(
                "a READ of {len} bytes returned {}",
                body.data.len()
            ))),
            ResponseBody::Read(body) => Ok(ReadResult {
                data: body.data,
                more: response.header.status == NtStatus::BUFFER_OVERFLOW,
            }),
            ResponseBody::Error(_)
                if matches!(response.header.status, NtStatus::END_OF_FILE | NtStatus::PIPE_BROKEN) =>
            {
                Ok(ReadResult {
                    data: Vec::new(),
                    more: false,
                })
            }
            _ => Err(Error::Status {
                command: Command::Read,
                status: response.header.status,
            }),
        }
    }

    /// Reads up to `len` bytes at `offset` in one request (at most the negotiated read size). Returns an empty
    /// vector at the end of the file.
    pub async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        Ok(self.read_raw(offset, len).await?.data)
    }

    /// Reads the file from `offset` to its end, with several requests in flight.
    pub async fn read_to_end_from(&self, mut offset: u64) -> Result<Vec<u8>> {
        let size = self.metadata().await?.end_of_file;
        // The size comes from the server: reserve what is likely, let the vector grow beyond.
        let mut out =
            Vec::with_capacity(usize::try_from(size.saturating_sub(offset)).map_or(0, |n| n.min(PREALLOCATED)));
        while offset < size {
            let chunk = u64::from(self.tree.session().client().limits().max_read);
            let starts: Vec<u64> = (0..PIPELINE_DEPTH as u64)
                .map(|i| offset.saturating_add(i * chunk))
                .take_while(|start| *start < size)
                .collect();
            let reads = starts.iter().map(|&start| {
                let len = u32::try_from((size - start).min(chunk)).unwrap_or(u32::MAX);
                self.read_at(start, len)
            });
            let results = try_join_all(reads).await?;
            for (start, data) in starts.into_iter().zip(results) {
                if start != offset {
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
            let data = self.read_at(offset, u32::MAX).await?;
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
        let max = self.tree.session().client().limits().max_write as usize;
        let mut data = data.get(..data.len().min(max)).unwrap_or(data);
        let response = loop {
            let request = RequestBody::Write(WriteRequest {
                offset,
                file_id: self.file_id,
                remaining_bytes: 0,
                flags: WriteFlags::empty(),
                data: data.to_vec(),
            });
            let result = self.tree.send(&request, data.len()).await;
            match smaller(&result, data.len()).and_then(|size| data.get(..size)) {
                Some(less) => data = less,
                None => break result?.check(Command::Write)?,
            }
        };
        match response.body {
            ResponseBody::Write(body) if body.count as usize > data.len() => Err(Error::protocol(format!(
                "a WRITE of {} bytes wrote {}",
                data.len(),
                body.count
            ))),
            ResponseBody::Write(body) => Ok(body.count as usize),
            _ => Err(Error::protocol("unexpected WRITE response")),
        }
    }

    /// Writes all of `data` at `offset`, with several requests in flight.
    pub async fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        let chunk = self.tree.session().client().limits().max_write as usize;
        if data.len() > chunk && offset.checked_add(data.len() as u64).is_none() {
            return Err(Error::InvalidInput(
                "the data would end beyond the largest offset".to_owned(),
            ));
        }
        let pieces: Vec<(usize, &[u8])> = data.chunks(chunk).enumerate().map(|(i, c)| (i * chunk, c)).collect();
        for window in pieces.chunks(PIPELINE_DEPTH) {
            let writes = window.iter().map(|&(start, piece)| async move {
                let mut done = 0;
                while done < piece.len() {
                    let rest = piece.get(done..).unwrap_or_default();
                    let n = self
                        .write_at(offset.saturating_add((start + done) as u64), rest)
                        .await?;
                    if n == 0 {
                        return Err(Error::protocol("the server wrote zero bytes"));
                    }
                    done += n;
                }
                Ok(())
            });
            try_join_all(writes).await?;
        }
        Ok(())
    }

    /// Flushes cached data to stable storage on the server.
    pub async fn flush(&self) -> Result<()> {
        let request = RequestBody::Flush(FlushRequest { file_id: self.file_id });
        self.tree.send(&request, 0).await?.check(Command::Flush)?;
        Ok(())
    }

    /// Sends one LOCK request ([MS-SMB2] 3.2.4.19).
    pub async fn lock_ranges(&self, locks: &[LockElement]) -> Result<()> {
        let request = RequestBody::Lock(LockRequest {
            lock_sequence: 0,
            file_id: self.file_id,
            locks: locks.to_vec(),
        });
        self.tree.send(&request, 0).await?.check(Command::Lock)?;
        Ok(())
    }

    /// Locks a byte range, waiting for conflicting locks to go; dropping the future cancels the wait.
    pub async fn lock(&self, offset: u64, length: u64, exclusive: bool) -> Result<()> {
        let flags = if exclusive {
            LockFlags::EXCLUSIVE_LOCK
        } else {
            LockFlags::SHARED_LOCK
        };
        self.lock_ranges(&[LockElement { offset, length, flags }]).await
    }

    /// Releases a range locked by this handle.
    pub async fn unlock(&self, offset: u64, length: u64) -> Result<()> {
        self.lock_ranges(&[LockElement {
            offset,
            length,
            flags: LockFlags::UNLOCK,
        }])
        .await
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
        let request = RequestBody::QueryInfo(QueryInfoRequest {
            info_type,
            file_info_class: class,
            output_buffer_length,
            input: Vec::new(),
            additional_information,
            flags: 0,
            file_id: self.file_id,
        });
        let response = self.tree.send(&request, output_buffer_length as usize).await?;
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
        let request = RequestBody::SetInfo(SetInfoRequest {
            info_type,
            file_info_class: class,
            additional_information,
            file_id: self.file_id,
            buffer,
        });
        self.tree.send(&request, size).await?.check(Command::SetInfo)?;
        Ok(())
    }

    /// Parts of the security descriptor, in its self-relative form ([MS-DTYP] 2.4.6). The owner, the group and the
    /// access control list need `READ_CONTROL`, which [`OpenOptions::read`](crate::OpenOptions::read) asks for.
    pub async fn security(&self, parts: SecurityInformation) -> Result<Vec<u8>> {
        let limit = self.tree.session().client().limits().max_transact;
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
        Ok(self.ioctl(ctl_code, input, max_output).await?.data)
    }

    /// Sends an FSCTL; the answer may be a failure.
    async fn send_ioctl(&self, ctl_code: u32, input: Vec<u8>, max_output: u32) -> Result<Response> {
        let size = input.len().max(max_output as usize);
        let request = RequestBody::Ioctl(IoctlRequest {
            ctl_code,
            file_id: self.file_id,
            input,
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        });
        self.tree.send(&request, size).await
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
                .send_ioctl(fsctl::SRV_COPYCHUNK, input, ServerCopy::COPY_OUTPUT)
                .await?;
            copy.answer(response.header.status, &response.body)?;
            // Nothing was when the server told its limits.
            if copy.copied() > before {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) async fn ioctl(&self, ctl_code: u32, input: Vec<u8>, max_output: u32) -> Result<ReadResult> {
        let response = self
            .send_ioctl(ctl_code, input, max_output)
            .await?
            .check(Command::Ioctl)?;
        match response.body {
            ResponseBody::Ioctl(body) => Ok(ReadResult {
                data: limited_output(Command::Ioctl, body.output, max_output)?,
                more: response.header.status == NtStatus::BUFFER_OVERFLOW,
            }),
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Waits for changes in this directory that match `filter` ([MS-SMB2] 3.2.4.21). Dropping the future cancels
    /// the request.
    pub async fn change_notify(&self, filter: CompletionFilter, watch_tree: bool) -> Result<DirectoryChanges> {
        let output = NOTIFY_BUFFER.min(self.tree.session().client().limits().max_transact);
        let request = RequestBody::ChangeNotify(ChangeNotifyRequest {
            flags: if watch_tree {
                ChangeNotifyFlags::WATCH_TREE
            } else {
                ChangeNotifyFlags::empty()
            },
            output_buffer_length: output,
            file_id: self.file_id,
            completion_filter: filter,
        });
        let response = self.tree.send(&request, output as usize).await?;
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

    /// Lists the entries of an open directory that match `pattern` (such as `*`), `.` and `..` included.
    pub async fn list(&self, pattern: &str) -> Result<Vec<DirectoryEntry>> {
        let class = FileInformationClass::ID_BOTH_DIRECTORY;
        let output = DIRECTORY_BUFFER.min(self.tree.session().client().limits().max_transact);
        let mut entries = Vec::new();
        let mut flags = QueryDirectoryFlags::RESTART_SCANS;
        loop {
            let request = RequestBody::QueryDirectory(QueryDirectoryRequest {
                file_information_class: class,
                flags,
                file_index: 0,
                file_id: self.file_id,
                output_buffer_length: output,
                pattern: pattern.to_owned(),
            });
            let response = self.tree.send(&request, output as usize).await?;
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

    fn close_request(&self) -> RequestBody {
        RequestBody::Close(CloseRequest {
            flags: CloseFlags::empty(),
            file_id: self.file_id,
        })
    }

    /// Closes the handle.
    pub async fn close(self) -> Result<()> {
        self.close_shared().await
    }

    /// Closes the handle, unless it was closed already.
    pub(crate) async fn close_shared(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.tree.send(&self.close_request(), 0).await?.check(Command::Close)?;
        Ok(())
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.tree.send_detached(&self.close_request());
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
fn limited_output(command: Command, output: Vec<u8>, limit: u32) -> Result<Vec<u8>> {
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
