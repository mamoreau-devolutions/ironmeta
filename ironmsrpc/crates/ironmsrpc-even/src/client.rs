//! The read-only eventlog calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    EVENTLOG, EventLogRecord, MAX_READ, OPNUM_CLOSE_EL, OPNUM_NUMBER_OF_RECORDS, OPNUM_OLDEST_RECORD, OPNUM_OPEN_ELW,
    OPNUM_READ_ELW, ReadResponse, handle_response, handle_stub, number_response, open_elw_stub, read_elw_stub, status,
};

/// The first room for records; reads grow it to fit a record that does not.
const FIRST_READ: u32 = 0x1_0000;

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
        loop {
            let (syntax, stub) = self
                .call(OPNUM_READ_ELW, |s| read_elw_stub(s, handle, flags, record_number, size))
                .await?;
            let response = ReadResponse::from_stub(syntax, &stub)?;
            match response.status {
                status::END_OF_FILE => return Ok(Vec::new()),
                status::BUFFER_TOO_SMALL
                    if response.min_bytes_needed > size && response.min_bytes_needed <= MAX_READ =>
                {
                    size = response.min_bytes_needed;
                }
                status => {
                    check("ElfrReadELW", status)?;
                    return Ok(response.records);
                }
            }
        }
    }
}
