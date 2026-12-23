//! The spoolss calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    DocInfo1, DriverInfo2, DriverInfo6, JobInfo1, JobInfo4, OPNUM_ABORT_PRINTER, OPNUM_CLOSE_PRINTER, OPNUM_ENUM_JOBS,
    OPNUM_ENUM_PORTS, OPNUM_ENUM_PRINTER_DRIVERS, OPNUM_ENUM_PRINTERS, OPNUM_GET_JOB, OPNUM_GET_PRINTER,
    OPNUM_OPEN_PRINTER, OPNUM_SET_JOB, OPNUM_SET_PRINTER, OPNUM_START_DOC_PRINTER, PortInfo2, PrinterInfo1,
    PrinterInfo2, SPOOLSS, close_printer_stub, enum_jobs_stub, enum_ports_stub, enum_printer_drivers_stub,
    enum_printers_stub, enum_response, error, error_response, get_job_stub, get_printer_response, get_printer_stub,
    handle_response, open_printer_stub, parse_driver_info_2, parse_driver_info_6, parse_job_info_1, parse_job_info_4,
    parse_port_info_1, parse_port_info_2, parse_printer_info_1, parse_printer_info_2, set_job_stub, set_printer_stub,
    start_doc_printer_response, start_doc_printer_stub,
};

/// A print system client on a connection bound to [`SPOOLSS`].
#[derive(Debug)]
pub struct PrintClient<T: Transport> {
    rpc: RpcClient<T>,
}

/// The largest buffer a server may ask for: the request carries one of that size.
const MAX_BUFFER: u32 = 64 * 1024 * 1024;

/// The level of [`JobInfo4`].
const JOB_INFO_4: u32 = 4;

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

    /// Runs a query for one structure: asks the size, then fetches the buffer.
    async fn query(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl Fn(ironmsrpc_ndr::NdrSyntax, u32) -> ironmsrpc_core::EncodeResult<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let mut size = 0;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (syntax, bytes) = self.call(opnum, |s| stub(s, size)).await?;
            let (buffer, needed, status) = get_printer_response(syntax, &bytes)?;
            match status {
                error::INSUFFICIENT_BUFFER if needed > size && attempt < MAX_ATTEMPTS => {
                    size = buffer_size(operation, needed)?
                }
                _ => {
                    check(operation, status)?;
                    return Ok(buffer);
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

    async fn enum_printer_drivers_raw(&self, environment: Option<&str>, level: u32) -> Result<(Vec<u8>, u32)> {
        self.enumerate("RpcEnumPrinterDrivers", OPNUM_ENUM_PRINTER_DRIVERS, |s, size| {
            enum_printer_drivers_stub(s, environment, level, size)
        })
        .await
    }

    /// `RpcEnumPrinterDrivers` at level 2: the drivers installed for `environment` (such as
    /// [`ENVIRONMENT_X64`](crate::ENVIRONMENT_X64)), or for the server's own when `None`. Windows takes `All` for the
    /// drivers of every environment.
    pub async fn enum_printer_drivers(&self, environment: Option<&str>) -> Result<Vec<DriverInfo2>> {
        let (buffer, count) = self.enum_printer_drivers_raw(environment, 2).await?;
        Ok(parse_driver_info_2(&buffer, count)?)
    }

    /// `RpcEnumPrinterDrivers` at level 6: the drivers of [`enum_printer_drivers`](Self::enum_printer_drivers), with
    /// their versions, dates and publishers.
    pub async fn enum_printer_driver_details(&self, environment: Option<&str>) -> Result<Vec<DriverInfo6>> {
        let (buffer, count) = self.enum_printer_drivers_raw(environment, 6).await?;
        Ok(parse_driver_info_6(&buffer, count)?)
    }

    async fn enum_ports_raw(&self, level: u32) -> Result<(Vec<u8>, u32)> {
        self.enumerate("RpcEnumPorts", OPNUM_ENUM_PORTS, |s, size| {
            enum_ports_stub(s, level, size)
        })
        .await
    }

    /// `RpcEnumPorts` at level 1: the port names.
    pub async fn enum_ports(&self) -> Result<Vec<String>> {
        let (buffer, count) = self.enum_ports_raw(1).await?;
        Ok(parse_port_info_1(&buffer, count)?)
    }

    /// `RpcEnumPorts` at level 2: the ports with their monitors and descriptions.
    pub async fn enum_port_details(&self) -> Result<Vec<PortInfo2>> {
        let (buffer, count) = self.enum_ports_raw(2).await?;
        Ok(parse_port_info_2(&buffer, count)?)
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
        self.query("RpcGetPrinter", OPNUM_GET_PRINTER, |s, size| {
            get_printer_stub(s, handle, level, size)
        })
        .await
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

    async fn enum_jobs_raw(
        &self,
        handle: &ContextHandle,
        first: u32,
        count: u32,
        level: u32,
    ) -> Result<(Vec<u8>, u32)> {
        self.enumerate("RpcEnumJobs", OPNUM_ENUM_JOBS, |s, size| {
            enum_jobs_stub(s, handle, first, count, level, size)
        })
        .await
    }

    /// `RpcEnumJobs` at level 1: up to `count` jobs of a printer, from the `first` (0-based).
    pub async fn enum_jobs(&self, handle: &ContextHandle, first: u32, count: u32) -> Result<Vec<JobInfo1>> {
        let (buffer, returned) = self.enum_jobs_raw(handle, first, count, 1).await?;
        Ok(parse_job_info_1(&buffer, returned)?)
    }

    /// `RpcEnumJobs` at level 4: the jobs of [`enum_jobs`](Self::enum_jobs), with their sizes and how they are printed.
    pub async fn enum_job_details(&self, handle: &ContextHandle, first: u32, count: u32) -> Result<Vec<JobInfo4>> {
        let (buffer, returned) = self.enum_jobs_raw(handle, first, count, JOB_INFO_4).await?;
        Ok(parse_job_info_4(&buffer, returned)?)
    }

    /// `RpcGetJob` at level 4. It fails with [`error::INVALID_PARAMETER`] when the job is no longer in the queue.
    pub async fn get_job(&self, handle: &ContextHandle, job_id: u32) -> Result<JobInfo4> {
        let buffer = self
            .query("RpcGetJob", OPNUM_GET_JOB, |s, size| {
                get_job_stub(s, handle, job_id, JOB_INFO_4, size)
            })
            .await?;
        parse_job_info_4(&buffer, 1)?
            .pop()
            .ok_or_else(|| Error::Protocol(String::from("RpcGetJob returned nothing")))
    }

    /// `RpcSetJob`: pauses, resumes, deletes or restarts a job, with a [`job_control`](crate::job_control) command.
    /// Users may do it with their own jobs; with those of others, only who manages the documents of the printer.
    pub async fn control_job(&self, handle: &ContextHandle, job_id: u32, command: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_JOB, |s| set_job_stub(s, handle, job_id, command))
            .await?;
        check("RpcSetJob", error_response(syntax, &stub)?)
    }

    /// `RpcSetPrinter`: pauses or resumes a printer, or deletes all its jobs, with a
    /// [`printer_control`](crate::printer_control) command. The printer must be open with
    /// [`PRINTER_ACCESS_ADMINISTER`](crate::access::PRINTER_ACCESS_ADMINISTER).
    pub async fn control(&self, handle: &ContextHandle, command: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_PRINTER, |s| set_printer_stub(s, handle, command))
            .await?;
        check("RpcSetPrinter", error_response(syntax, &stub)?)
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
