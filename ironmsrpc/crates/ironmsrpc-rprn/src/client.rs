//! The spoolss calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    DocInfo1, DriverInfo2, JobInfo1, OPNUM_ABORT_PRINTER, OPNUM_CLOSE_PRINTER, OPNUM_ENUM_JOBS, OPNUM_ENUM_PORTS,
    OPNUM_ENUM_PRINTER_DRIVERS, OPNUM_ENUM_PRINTERS, OPNUM_GET_PRINTER, OPNUM_OPEN_PRINTER, OPNUM_START_DOC_PRINTER,
    PrinterInfo1, PrinterInfo2, SPOOLSS, close_printer_stub, enum_jobs_stub, enum_ports_stub,
    enum_printer_drivers_stub, enum_printers_stub, enum_response, error, error_response, get_printer_response,
    get_printer_stub, handle_response, open_printer_stub, parse_driver_info_2, parse_job_info_1, parse_port_info_1,
    parse_printer_info_1, parse_printer_info_2, start_doc_printer_response, start_doc_printer_stub,
};

/// A print system client on a connection bound to [`SPOOLSS`].
#[derive(Debug)]
pub struct PrintClient<T: Transport> {
    rpc: RpcClient<T>,
}

/// The largest buffer a server may ask for: the request carries one of that size.
const MAX_BUFFER: u32 = 64 * 1024 * 1024;

/// How many sizes a call is made with. A server that always wants a byte more would be asked for ever; one whose data
/// grows between two calls is asked again.
const MAX_ATTEMPTS: u32 = 8;

fn buffer_size(operation: &str, needed: u32) -> Result<u32> {
    if needed > MAX_BUFFER {
        return Err(Error::Protocol(format!(
            "{operation} asks for a buffer of {needed} bytes"
        )));
    }
    Ok(needed)
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> PrintClient<T> {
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
        stub: impl FnOnce(ironmsrpc_ndr::NdrSyntax) -> ironmsrpc_core::EncodeResult<Vec<u8>>,
    ) -> Result<(ironmsrpc_ndr::NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&SPOOLSS)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&SPOOLSS, opnum, None, &stub).await?))
    }

    /// Runs an enumeration: asks the size, then fetches; the buffer and the number of structures.
    async fn enumerate(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl Fn(ironmsrpc_ndr::NdrSyntax, u32) -> ironmsrpc_core::EncodeResult<Vec<u8>>,
    ) -> Result<(Vec<u8>, u32)> {
        let mut size = 0;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (syntax, bytes) = self.call(opnum, |s| stub(s, size)).await?;
            let (buffer, needed, count, status) = enum_response(syntax, &bytes)?;
            match status {
                error::INSUFFICIENT_BUFFER if needed > size && attempt < MAX_ATTEMPTS => {
                    size = buffer_size(operation, needed)?
                }
                _ => {
                    check(operation, status)?;
                    return Ok((buffer, count));
                }
            }
        }
    }

    /// `RpcEnumPrinters` at any level: the buffer and the number of structures.
    pub async fn enum_printers_raw(&self, flags: u32, name: Option<&str>, level: u32) -> Result<(Vec<u8>, u32)> {
        self.enumerate("RpcEnumPrinters", OPNUM_ENUM_PRINTERS, |s, size| {
            enum_printers_stub(s, flags, name, level, size)
        })
        .await
    }

    /// `RpcEnumPrinterDrivers` at level 2: the drivers installed for `environment` (such as
    /// [`ENVIRONMENT_X64`](crate::ENVIRONMENT_X64)), or for the server's own when `None`.
    pub async fn enum_printer_drivers(&self, environment: Option<&str>) -> Result<Vec<DriverInfo2>> {
        let (buffer, count) = self
            .enumerate("RpcEnumPrinterDrivers", OPNUM_ENUM_PRINTER_DRIVERS, |s, size| {
                enum_printer_drivers_stub(s, environment, 2, size)
            })
            .await?;
        Ok(parse_driver_info_2(&buffer, count)?)
    }

    /// `RpcEnumPorts` at level 1: the port names.
    pub async fn enum_ports(&self) -> Result<Vec<String>> {
        let (buffer, count) = self
            .enumerate("RpcEnumPorts", OPNUM_ENUM_PORTS, |s, size| enum_ports_stub(s, 1, size))
            .await?;
        Ok(parse_port_info_1(&buffer, count)?)
    }

    /// `RpcEnumPrinters` at level 1: names, descriptions and comments.
    pub async fn enum_printers(&self, flags: u32, name: Option<&str>) -> Result<Vec<PrinterInfo1>> {
        let (buffer, count) = self.enum_printers_raw(flags, name, 1).await?;
        Ok(parse_printer_info_1(&buffer, count)?)
    }

    /// `RpcEnumPrinters` at level 2: drivers, ports, shares, status and queued jobs.
    pub async fn enum_printers_detailed(&self, flags: u32, name: Option<&str>) -> Result<Vec<PrinterInfo2>> {
        let (buffer, count) = self.enum_printers_raw(flags, name, 2).await?;
        Ok(parse_printer_info_2(&buffer, count)?)
    }

    /// `RpcOpenPrinter`: a printer (`\\server\printer`) or, with `\\server` or `None`, the print server.
    pub async fn open_printer(&self, printer_name: Option<&str>, access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_PRINTER, |s| open_printer_stub(s, printer_name, access))
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("RpcOpenPrinter", status)?;
        Ok(handle)
    }

    /// `RpcGetPrinter`: asks the size, then fetches the buffer of a level.
    pub async fn get_printer_raw(&self, handle: &ContextHandle, level: u32) -> Result<Vec<u8>> {
        let mut size = 0;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (syntax, stub) = self
                .call(OPNUM_GET_PRINTER, |s| get_printer_stub(s, handle, level, size))
                .await?;
            let (buffer, needed, status) = get_printer_response(syntax, &stub)?;
            match status {
                error::INSUFFICIENT_BUFFER if needed > size && attempt < MAX_ATTEMPTS => {
                    size = buffer_size("RpcGetPrinter", needed)?
                }
                _ => {
                    check("RpcGetPrinter", status)?;
                    return Ok(buffer);
                }
            }
        }
    }

    /// `RpcGetPrinter` at level 2.
    pub async fn get_printer(&self, handle: &ContextHandle) -> Result<PrinterInfo2> {
        let buffer = self.get_printer_raw(handle, 2).await?;
        parse_printer_info_2(&buffer, 1)?
            .pop()
            .ok_or_else(|| Error::Protocol(String::from("RpcGetPrinter returned nothing")))
    }

    /// `RpcClosePrinter`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_CLOSE_PRINTER, |s| close_printer_stub(s, handle))
            .await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("RpcClosePrinter", status)
    }

    /// `RpcEnumJobs` at level 1: up to `count` jobs of a printer, from the `first` (0-based).
    pub async fn enum_jobs(&self, handle: &ContextHandle, first: u32, count: u32) -> Result<Vec<JobInfo1>> {
        let (buffer, returned) = self
            .enumerate("RpcEnumJobs", OPNUM_ENUM_JOBS, |s, size| {
                enum_jobs_stub(s, handle, first, count, 1, size)
            })
            .await?;
        Ok(parse_job_info_1(&buffer, returned)?)
    }

    /// `RpcStartDocPrinter` at level 1 on a printer opened with
    /// [`PRINTER_ACCESS_USE`](crate::access::PRINTER_ACCESS_USE): the ID of the new job.
    pub async fn start_doc(&self, handle: &ContextHandle, doc: &DocInfo1) -> Result<u32> {
        let (syntax, stub) = self
            .call(OPNUM_START_DOC_PRINTER, |s| start_doc_printer_stub(s, handle, doc))
            .await?;
        let (job_id, status) = start_doc_printer_response(syntax, &stub)?;
        check("RpcStartDocPrinter", status)?;
        Ok(job_id)
    }

    /// `RpcAbortPrinter`: deletes the job [`start_doc`](Self::start_doc) started on this handle.
    pub async fn abort(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_ABORT_PRINTER, |s| close_printer_stub(s, handle))
            .await?;
        check("RpcAbortPrinter", error_response(syntax, &stub)?)
    }
}
