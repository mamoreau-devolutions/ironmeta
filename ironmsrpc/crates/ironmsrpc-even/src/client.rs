//! The eventlog calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    EVENTLOG, EventLogRecord, MAX_READ, NewEvent, OPNUM_CLEAR_ELFW, OPNUM_CLOSE_EL, OPNUM_DEREGISTER_EVENT_SOURCE,
    OPNUM_GET_LOG_INFORMATION, OPNUM_NUMBER_OF_RECORDS, OPNUM_OLDEST_RECORD, OPNUM_OPEN_ELW, OPNUM_READ_ELW,
    OPNUM_REGISTER_EVENT_SOURCE_W, OPNUM_REPORT_EVENT_W, ReadResponse, clear_elfw_stub, get_log_information_response,
    get_log_information_stub, handle_response, handle_stub, number_response, open_elw_stub, read_elw_stub,
    register_event_source_stub, report_event_response, report_event_stub, status, status_response,
};

/// The first room for records; reads grow it to fit a record that does not.
const FIRST_READ: u32 = 0x1_0000;

/// How many sizes a call is made with. A server that always wants a byte more would be asked for ever; one whose data
/// grows between two calls is asked again.
const MAX_ATTEMPTS: u32 = 8;

/// An event log client on a connection bound to [`EVENTLOG`].
#[derive(Debug)]
pub struct EventLogClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == status::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> EventLogClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&EVENTLOG)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&EVENTLOG, opnum, None, &stub).await?))
    }

    /// `ElfrOpenELW`: opens the log `name` (`Application`, `System`, ...). Each handle has its own read
    /// position.
    pub async fn open(&self, name: &str) -> Result<ContextHandle> {
        let (syntax, stub) = self.call(OPNUM_OPEN_ELW, |s| open_elw_stub(s, name)).await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("ElfrOpenELW", status)?;
        Ok(handle)
    }

    /// `ElfrCloseEL`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CLOSE_EL, |s| handle_stub(s, handle)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("ElfrCloseEL", status)
    }

    /// `ElfrClearELFW`: deletes all the events of the log. With `backup`, the server first saves them in that file of
    /// its own, given by its full path (`C:\Logs\old.evtx`); it does not clear the log when it cannot, for example when
    /// the file exists.
    ///
    /// Windows writes an event about it to the System log, and for the Security log to that one, which is then not
    /// empty.
    pub async fn clear(&self, handle: &ContextHandle, backup: Option<&str>) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_CLEAR_ELFW, |s| clear_elfw_stub(s, handle, backup))
            .await?;
        check("ElfrClearELFW", status_response(syntax, &stub)?)
    }

    async fn number(&self, operation: &'static str, opnum: u16, handle: &ContextHandle) -> Result<u32> {
        let (syntax, stub) = self.call(opnum, |s| handle_stub(s, handle)).await?;
        let (n, status) = number_response(syntax, &stub)?;
        check(operation, status)?;
        Ok(n)
    }

    /// `ElfrNumberOfRecords`.
    pub async fn record_count(&self, handle: &ContextHandle) -> Result<u32> {
        self.number("ElfrNumberOfRecords", OPNUM_NUMBER_OF_RECORDS, handle)
            .await
    }

    /// `ElfrOldestRecord`: the number of the oldest record.
    pub async fn oldest_record(&self, handle: &ContextHandle) -> Result<u32> {
        self.number("ElfrOldestRecord", OPNUM_OLDEST_RECORD, handle).await
    }

    /// `ElfrReadELW`: the next records as [`read_flags`](crate::read_flags) say (with `SEEK`, from
    /// `record_number`); empty at the end of the log.
    pub async fn read(&self, handle: &ContextHandle, flags: u32, record_number: u32) -> Result<Vec<EventLogRecord>> {
        let mut size = FIRST_READ;
        let mut attempt = 1;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_READ_ELW, |s| read_elw_stub(s, handle, flags, record_number, size))
                .await?;
            let response = ReadResponse::from_stub(syntax, &stub)?;
            match response.status {
                status::END_OF_FILE => return Ok(Vec::new()),
                status::BUFFER_TOO_SMALL
                    if attempt < MAX_ATTEMPTS
                        && response.min_bytes_needed > size
                        && response.min_bytes_needed <= MAX_READ =>
                {
                    size = response.min_bytes_needed;
                    attempt += 1;
                }
                status => {
                    check("ElfrReadELW", status)?;
                    return Ok(response.records);
                }
            }
        }
    }

    /// `ElfrRegisterEventSourceW`: a handle to write events of `source` (to the Application log when no log
    /// registers the source).
    pub async fn register_event_source(&self, source: &str) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_REGISTER_EVENT_SOURCE_W, |s| register_event_source_stub(s, source))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("ElfrRegisterEventSourceW", status)?;
        Ok(handle)
    }

    /// `ElfrDeregisterEventSource`.
    pub async fn deregister_event_source(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_DEREGISTER_EVENT_SOURCE, |s| handle_stub(s, handle))
            .await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("ElfrDeregisterEventSource", status)
    }

    /// `ElfrReportEventW` on a handle from [`register_event_source`](Self::register_event_source). Windows
    /// does not report the new record's number (it returns 0): find the event by reading the log.
    pub async fn report_event(&self, handle: &ContextHandle, event: &NewEvent<'_>) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_REPORT_EVENT_W, |s| report_event_stub(s, handle, event))
            .await?;
        let (_, _, status) = report_event_response(syntax, &stub)?;
        check("ElfrReportEventW", status)
    }

    /// `ElfrGetLogInformation`: whether the log is full (`EVENTLOG_FULL_INFORMATION`).
    pub async fn is_full(&self, handle: &ContextHandle) -> Result<bool> {
        let (syntax, stub) = self
            .call(OPNUM_GET_LOG_INFORMATION, |s| get_log_information_stub(s, handle))
            .await?;
        let (full, status) = get_log_information_response(syntax, &stub)?;
        check("ElfrGetLogInformation", status)?;
        Ok(full)
    }
}
