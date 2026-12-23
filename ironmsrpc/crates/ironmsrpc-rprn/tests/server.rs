//! The print client against an in-memory spooler on the test server of ironmsrpc-server, with NTLM packet privacy in
//! NDR20 and NDR64. The server answers every enumeration and `RpcGetPrinter` with `ERROR_INSUFFICIENT_BUFFER` first,
//! as Windows does for an empty buffer, and builds the flat `_*_INFO_*` buffers with offsets from each structure.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_rprn::{
    DevModeContainer, DocInfo1, ENVIRONMENT_X64, OPNUM_ABORT_PRINTER, OPNUM_CLOSE_PRINTER, OPNUM_ENUM_JOBS,
    OPNUM_ENUM_PORTS, OPNUM_ENUM_PRINTER_DRIVERS, OPNUM_ENUM_PRINTERS, OPNUM_GET_JOB, OPNUM_GET_PRINTER,
    OPNUM_OPEN_PRINTER, OPNUM_SET_JOB, OPNUM_SET_PRINTER, OPNUM_START_DOC_PRINTER, PortInfo2, PrintClient, SPOOLSS,
    SystemTime, access, attributes, enum_flags, error, job_control, job_status, port_type, printer_control,
    printer_status,
};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};
use tokio::io::DuplexStream;

const SERVER: &str = "\\\\TESTSERVER";
/// `ERROR_INVALID_HANDLE`.
const INVALID_HANDLE: u32 = 6;
/// `ERROR_INVALID_LEVEL`.
const INVALID_LEVEL: u32 = 124;
/// `ERROR_INVALID_NAME`.
const INVALID_NAME: u32 = 123;
/// `ERROR_INVALID_ENVIRONMENT`.
const INVALID_ENVIRONMENT: u32 = 1805;
/// `ERROR_SPL_NO_STARTDOC`.
const NO_STARTDOC: u32 = 3005;
/// `PRINTER_ENUM_ICON8`, the flag of a printer in a `_PRINTER_INFO_1`.
const ICON8: u32 = 0x0080_0000;
const SUBMITTED: SystemTime = SystemTime {
    year: 2026,
    month: 12,
    day_of_week: 0,
    day: 20,
    hour: 23,
    minute: 5,
    second: 9,
    milliseconds: 250,
};

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct DocInfoContainer {
        level: u32,
        doc_info: DocInfo,
    }
}

ndr_union! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum DocInfo: u32 {
        1 => Level1(Option<DocInfo1>),
    }
}

impl Default for DocInfo {
    fn default() -> Self {
        Self::Level1(None)
    }
}

struct Job {
    id: u32,
    user: String,
    document: String,
    datatype: String,
    status: u32,
    pages: u32,
}

struct Printer {
    name: &'static str,
    share: Option<&'static str>,
    port: &'static str,
    driver: &'static str,
    location: &'static str,
    comment: &'static str,
    attributes: u32,
    /// [`printer_status`] bits.
    status: u32,
    jobs: Vec<Job>,
}

struct Driver {
    name: &'static str,
    environment: &'static str,
    version: u32,
}

const DRIVERS: &[Driver] = &[
    Driver {
        name: "Microsoft Print To PDF",
        environment: ENVIRONMENT_X64,
        version: 4,
    },
    Driver {
        name: "HP Universal Printing PCL 6",
        environment: ENVIRONMENT_X64,
        version: 3,
    },
    Driver {
        name: "HP Universal Printing PCL 6",
        environment: "Windows NT x86",
        version: 3,
    },
];
const PORTS: &[&str] = &["LPT1:", "COM1:", "PORTPROMPT:", "10.0.0.50"];

struct Open {
    printer: Option<usize>,
    access: u32,
    job: Option<u32>,
}

struct State {
    printers: Vec<Printer>,
    handles: HashMap<Uuid, Open>,
    next_job: u32,
}

struct Spooler {
    state: Mutex<State>,
    next_handle: AtomicU32,
    /// `RpcEnumPorts` asks for a buffer of 4 GiB.
    greedy: AtomicBool,
}

/// A flat buffer of fixed-size structures whose strings follow them, at offsets from their structure.
struct Flat {
    buffer: Vec<u8>,
    size: usize,
}

impl Flat {
    fn new(count: usize, size: usize) -> Self {
        Self {
            buffer: vec![0; count * size],
            size,
        }
    }

    fn string(&mut self, index: usize, field: usize, value: Option<&str>) {
        let Some(value) = value else { return };
        let structure = index * self.size;
        let offset = u32::try_from(self.buffer.len() - structure).unwrap();
        self.u32(index, field, offset);
        self.buffer
            .extend(value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn u32(&mut self, index: usize, field: usize, value: u32) {
        let at = index * self.size + field;
        self.buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn u16(&mut self, index: usize, field: usize, value: u16) {
        let at = index * self.size + field;
        self.buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
}

/// The `[out, size_is(cbBuf)]` buffer and the needed size: the data when it fits in what the client offered (padded
/// to it), else the error.
fn sized(e: &mut NdrEncoder, data: Vec<u8>, offered: u32) -> bool {
    let needed = u32::try_from(data.len()).unwrap();
    let fits = needed <= offered;
    let buffer = if fits {
        let mut data = data;
        data.resize(offered as usize, 0);
        Some(data)
    } else {
        (offered > 0).then(|| vec![0; offered as usize])
    };
    e.write_value(&buffer).unwrap();
    e.write_value(&needed).unwrap();
    fits
}

/// An enumeration response: buffer, needed, returned and the Win32 error.
fn enumeration(e: &mut NdrEncoder, flat: Flat, count: usize, offered: u32) {
    let fits = sized(e, flat.buffer, offered);
    e.write_value(&if fits { u32::try_from(count).unwrap() } else { 0 })
        .unwrap();
    e.write_value(&if fits {
        error::SUCCESS
    } else {
        error::INSUFFICIENT_BUFFER
    })
    .unwrap();
}

/// The response of a query for one structure: buffer, needed and the Win32 error.
fn structure(e: &mut NdrEncoder, flat: Result<Flat, u32>, offered: u32) {
    let status = match flat {
        Ok(flat) => {
            if sized(e, flat.buffer, offered) {
                error::SUCCESS
            } else {
                error::INSUFFICIENT_BUFFER
            }
        }
        Err(status) => {
            e.write_value(&(offered > 0).then(|| vec![0u8; offered as usize]))
                .unwrap();
            e.write_value(&0u32).unwrap();
            status
        }
    };
    e.write_value(&status).unwrap();
}

/// An enumeration that fails before building anything.
fn enumeration_error(e: &mut NdrEncoder, offered: u32, status: u32) {
    e.write_value(&(offered > 0).then(|| vec![0u8; offered as usize]))
        .unwrap();
    e.write_value(&0u32).unwrap();
    e.write_value(&0u32).unwrap();
    e.write_value(&status).unwrap();
}

fn printer(name: &'static str, share: Option<&'static str>, port: &'static str, driver: &'static str) -> Printer {
    Printer {
        name,
        share,
        port,
        driver,
        location: "Floor 2",
        comment: "",
        attributes: attributes::QUEUED | attributes::LOCAL,
        status: 0,
        jobs: Vec::new(),
    }
}

impl Spooler {
    fn new() -> Self {
        let mut office = printer("Office", Some("office"), "10.0.0.50", "HP Universal Printing PCL 6");
        office.attributes |= attributes::SHARED | attributes::DEFAULT;
        office.comment = "Color laser, second floor";
        office.status = printer_status::TONER_LOW;
        office.jobs = vec![
            job(2, "alice", "Quarterly report.docx", job_status::PRINTING, 12),
            job(3, "bob", "Boarding pass.pdf", job_status::PAUSED, 1),
            job(5, "alice", "Slides.pptx", job_status::SPOOLING, 40),
        ];
        Self {
            state: Mutex::new(State {
                printers: vec![
                    printer("Microsoft Print to PDF", None, "PORTPROMPT:", "Microsoft Print To PDF"),
                    office,
                ],
                handles: HashMap::new(),
                next_job: 6,
            }),
            next_handle: AtomicU32::new(1),
            greedy: AtomicBool::new(false),
        }
    }

    fn open_handles(&self) -> usize {
        self.state.lock().unwrap().handles.len()
    }

    fn printer_info(state: &State, level: u32, indices: &[usize]) -> Option<Flat> {
        match level {
            1 => {
                let mut flat = Flat::new(indices.len(), 16);
                for (i, &p) in indices.iter().enumerate() {
                    let p = &state.printers[p];
                    flat.u32(i, 0, ICON8);
                    let description = format!("{},{},{}", p.name, p.driver, p.location);
                    flat.string(i, 4, Some(&description));
                    flat.string(i, 8, Some(p.name));
                    flat.string(i, 12, Some(p.comment));
                }
                Some(flat)
            }
            2 => {
                let mut flat = Flat::new(indices.len(), 84);
                for (i, &p) in indices.iter().enumerate() {
                    let p = &state.printers[p];
                    flat.string(i, 0, Some(SERVER));
                    flat.string(i, 4, Some(p.name));
                    flat.string(i, 8, p.share);
                    flat.string(i, 12, Some(p.port));
                    flat.string(i, 16, Some(p.driver));
                    flat.string(i, 20, Some(p.comment));
                    flat.string(i, 24, Some(p.location));
                    flat.string(i, 36, Some("winprint"));
                    flat.string(i, 40, Some("RAW"));
                    flat.u32(i, 52, p.attributes);
                    flat.u32(i, 56, 1);
                    flat.u32(i, 72, p.status);
                    flat.u32(i, 76, u32::try_from(p.jobs.len()).unwrap());
                }
                Some(flat)
            }
            _ => None,
        }
    }

    /// Jobs, with their positions in the queue from 0.
    fn job_info(printer: &Printer, level: u32, jobs: &[(usize, &Job)]) -> Flat {
        let is_detailed = level == 4;
        let mut flat = Flat::new(jobs.len(), if is_detailed { 108 } else { 64 });
        for (i, &(position, job)) in jobs.iter().enumerate() {
            let position = u32::try_from(position + 1).unwrap();
            flat.u32(i, 0, job.id);
            flat.string(i, 4, Some(printer.name));
            flat.string(i, 8, Some("\\\\LAPTOP-7"));
            flat.string(i, 12, Some(&job.user));
            flat.string(i, 16, Some(&job.document));
            let submitted = if is_detailed {
                flat.string(i, 24, Some(&job.datatype));
                flat.string(i, 36, Some(printer.driver));
                flat.u32(i, 52, job.status);
                flat.u32(i, 60, position);
                flat.u32(i, 76, job.id);
                flat.u32(i, 104, 1);
                80
            } else {
                flat.string(i, 20, Some(&job.datatype));
                flat.u32(i, 28, job.status);
                flat.u32(i, 32, 1);
                flat.u32(i, 36, position);
                flat.u32(i, 40, job.pages);
                48
            };
            let time = [
                SUBMITTED.year,
                SUBMITTED.month,
                SUBMITTED.day_of_week,
                SUBMITTED.day,
                SUBMITTED.hour,
                SUBMITTED.minute,
                SUBMITTED.second,
                SUBMITTED.milliseconds,
            ];
            for (n, word) in time.into_iter().enumerate() {
                flat.u16(i, submitted + 2 * n, word);
            }
        }
        flat
    }

    /// `RpcSetJob`: the Win32 error.
    fn set_job(state: &mut State, handle: &ContextHandle, id: u32, command: u32) -> u32 {
        let Some(printer) = state.handles.get(&handle.uuid).and_then(|open| open.printer) else {
            return INVALID_HANDLE;
        };
        let jobs = &mut state.printers[printer].jobs;
        let Some(index) = jobs.iter().position(|j| j.id == id) else {
            return error::INVALID_PARAMETER;
        };
        match command {
            job_control::CANCEL | job_control::DELETE => {
                jobs.remove(index);
            }
            job_control::PAUSE => jobs[index].status = job_status::PAUSED,
            _ => jobs[index].status = 0,
        }
        error::SUCCESS
    }

    /// `RpcSetPrinter`: the Win32 error.
    fn set_printer(state: &mut State, handle: &ContextHandle, command: u32) -> u32 {
        let Some(open) = state.handles.get(&handle.uuid) else {
            return INVALID_HANDLE;
        };
        let Some(printer) = open.printer else {
            return INVALID_HANDLE;
        };
        if open.access & access::PRINTER_ACCESS_ADMINISTER == 0 {
            return error::ACCESS_DENIED;
        }
        let printer = &mut state.printers[printer];
        match command {
            printer_control::PAUSE => printer.status |= printer_status::PAUSED,
            printer_control::RESUME => printer.status &= !printer_status::PAUSED,
            printer_control::PURGE => printer.jobs.clear(),
            _ => return error::INVALID_PARAMETER,
        }
        error::SUCCESS
    }

    fn open(&self, state: &mut State, printer: Option<usize>, access: u32) -> ContextHandle {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let uuid = Uuid::new(n, 0x5350, 0x4F4C, [0x80, 0, 0, 0, 0, 0, 0, 4]);
        state.handles.insert(
            uuid,
            Open {
                printer,
                access,
                job: None,
            },
        );
        ContextHandle { attributes: 0, uuid }
    }

    #[expect(clippy::too_many_lines, reason = "one arm per method")]
    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let mut state = self.state.lock().unwrap();
        match opnum {
            OPNUM_ENUM_PRINTERS => {
                let _flags: u32 = d.read_value()?;
                let name: Option<WideString> = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                if name.is_some_and(|n| !n.0.eq_ignore_ascii_case(SERVER)) {
                    enumeration_error(&mut e, offered, INVALID_NAME);
                } else {
                    let all: Vec<usize> = (0..state.printers.len()).collect();
                    match Self::printer_info(&state, level, &all) {
                        Some(flat) => enumeration(&mut e, flat, all.len(), offered),
                        None => enumeration_error(&mut e, offered, INVALID_LEVEL),
                    }
                }
            }
            OPNUM_ENUM_PRINTER_DRIVERS => {
                let _name: Option<WideString> = d.read_value()?;
                let environment: Option<WideString> = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                let environment = environment.map_or_else(|| ENVIRONMENT_X64.to_owned(), |s| s.0);
                let drivers: Vec<&Driver> = DRIVERS
                    .iter()
                    .filter(|d| d.environment.eq_ignore_ascii_case(&environment))
                    .collect();
                if level != 2 && level != 6 {
                    enumeration_error(&mut e, offered, INVALID_LEVEL);
                } else if drivers.is_empty() {
                    enumeration_error(&mut e, offered, INVALID_ENVIRONMENT);
                } else {
                    let mut flat = Flat::new(drivers.len(), if level == 6 { 80 } else { 24 });
                    for (i, driver) in drivers.iter().enumerate() {
                        let directory = format!("C:\\Windows\\System32\\spool\\DRIVERS\\{}\\3\\", driver.environment);
                        flat.u32(i, 0, driver.version);
                        flat.string(i, 4, Some(driver.name));
                        flat.string(i, 8, Some(driver.environment));
                        flat.string(i, 12, Some(&format!("{directory}unidrv.dll")));
                        flat.string(i, 16, Some(&format!("{directory}{}.gpd", driver.name.len())));
                        flat.string(i, 20, Some(&format!("{directory}unidrvui.dll")));
                        if level == 6 {
                            flat.u32(i, 56, 0x0003_0004);
                            flat.u32(i, 60, 0x0001_0002);
                            flat.string(i, 76, Some("Contoso"));
                        }
                    }
                    enumeration(&mut e, flat, drivers.len(), offered);
                }
            }
            OPNUM_ENUM_PORTS => {
                let _name: Option<WideString> = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                if self.greedy.load(Ordering::Relaxed) {
                    assert_eq!(offered, 0, "the client sent the buffer");
                    e.write_value(&None::<Vec<u8>>).unwrap();
                    e.write_value(&u32::MAX).unwrap();
                    e.write_value(&0u32).unwrap();
                    e.write_value(&error::INSUFFICIENT_BUFFER).unwrap();
                } else if level == 1 || level == 2 {
                    let mut flat = Flat::new(PORTS.len(), if level == 2 { 20 } else { 4 });
                    for (i, port) in PORTS.iter().enumerate() {
                        flat.string(i, 0, Some(port));
                    }
                    if level == 2 {
                        flat.string(3, 4, Some("Standard TCP/IP Port"));
                        flat.string(3, 8, Some("Office floor 2"));
                        flat.u32(3, 12, port_type::WRITE | port_type::NET_ATTACHED);
                    }
                    enumeration(&mut e, flat, PORTS.len(), offered);
                } else {
                    enumeration_error(&mut e, offered, INVALID_LEVEL);
                }
            }
            OPNUM_OPEN_PRINTER => {
                let name: Option<WideString> = d.read_value()?;
                let _datatype: Option<WideString> = d.read_value()?;
                let _dev_mode: DevModeContainer = d.read_value()?;
                let access: u32 = d.read_value()?;
                let name = name.map(|n| n.0).unwrap_or_default();
                let local = name
                    .get(..SERVER.len())
                    .filter(|prefix| prefix.eq_ignore_ascii_case(SERVER))
                    .and_then(|_| name.get(SERVER.len()..))
                    .unwrap_or(&name);
                let target = match local.strip_prefix('\\') {
                    _ if local.is_empty() => Some(None),
                    Some(printer) => state
                        .printers
                        .iter()
                        .position(|p| p.name.eq_ignore_ascii_case(printer))
                        .map(Some),
                    None => None,
                };
                match target {
                    Some(printer) => {
                        let handle = self.open(&mut state, printer, access);
                        e.write_value(&handle).unwrap();
                        e.write_value(&error::SUCCESS).unwrap();
                    }
                    None => {
                        e.write_value(&ContextHandle::default()).unwrap();
                        e.write_value(&error::INVALID_PRINTER_NAME).unwrap();
                    }
                }
            }
            OPNUM_GET_PRINTER => {
                let handle: ContextHandle = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                let printer = state.handles.get(&handle.uuid).map(|open| open.printer);
                let flat = match printer {
                    Some(Some(p)) => Self::printer_info(&state, level, &[p]).ok_or(INVALID_LEVEL),
                    _ => Err(INVALID_HANDLE),
                };
                structure(&mut e, flat, offered);
            }
            OPNUM_GET_JOB => {
                let handle: ContextHandle = d.read_value()?;
                let id: u32 = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                let printer = state.handles.get(&handle.uuid).and_then(|open| open.printer);
                let flat = printer.ok_or(INVALID_HANDLE).and_then(|p| {
                    let printer = &state.printers[p];
                    let job = printer.jobs.iter().enumerate().find(|(_, j)| j.id == id);
                    let job = job.ok_or(error::INVALID_PARAMETER)?;
                    Ok(Self::job_info(printer, level, &[job]))
                });
                structure(&mut e, flat, offered);
            }
            // A command is what a request ends with, after settings that are all null here.
            OPNUM_SET_JOB => {
                let handle: ContextHandle = d.read_value()?;
                let id: u32 = d.read_value()?;
                let settings: Option<u32> = d.read_value()?;
                assert_eq!(settings, None);
                let status = Self::set_job(&mut state, &handle, id, d.read_value()?);
                e.write_value(&status).unwrap();
            }
            OPNUM_SET_PRINTER => {
                let handle: ContextHandle = d.read_value()?;
                let (settings, command) = stub[20..].split_last_chunk::<4>().unwrap();
                assert!(settings.iter().all(|b| *b == 0));
                let status = Self::set_printer(&mut state, &handle, u32::from_le_bytes(*command));
                e.write_value(&status).unwrap();
            }
            OPNUM_CLOSE_PRINTER => {
                let handle: ContextHandle = d.read_value()?;
                let closed = state.handles.remove(&handle.uuid).is_some();
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if closed { error::SUCCESS } else { INVALID_HANDLE })
                    .unwrap();
            }
            OPNUM_ENUM_JOBS => {
                let handle: ContextHandle = d.read_value()?;
                let first: u32 = d.read_value()?;
                let count: u32 = d.read_value()?;
                let level: u32 = d.read_value()?;
                let _buffer: Option<Vec<u8>> = d.read_value()?;
                let offered: u32 = d.read_value()?;
                let printer = state.handles.get(&handle.uuid).and_then(|open| open.printer);
                match (printer, level) {
                    (None, _) => enumeration_error(&mut e, offered, INVALID_HANDLE),
                    (Some(_), level) if level != 1 && level != 4 => enumeration_error(&mut e, offered, INVALID_LEVEL),
                    (Some(p), _) => {
                        let printer = &state.printers[p];
                        let jobs: Vec<(usize, &Job)> = printer
                            .jobs
                            .iter()
                            .enumerate()
                            .skip(first as usize)
                            .take(count as usize)
                            .collect();
                        let flat = Self::job_info(printer, level, &jobs);
                        let returned = jobs.len();
                        enumeration(&mut e, flat, returned, offered);
                    }
                }
            }
            OPNUM_START_DOC_PRINTER => {
                let handle: ContextHandle = d.read_value()?;
                let container: DocInfoContainer = d.read_value()?;
                let DocInfo::Level1(doc) = container.doc_info;
                let next_job = state.next_job;
                let result = match state.handles.get_mut(&handle.uuid) {
                    None => Err(INVALID_HANDLE),
                    Some(Open { printer: None, .. }) => Err(INVALID_HANDLE),
                    Some(open) if open.access & access::PRINTER_ACCESS_USE == 0 => Err(error::ACCESS_DENIED),
                    Some(open) => {
                        open.job = Some(next_job);
                        Ok(open.printer)
                    }
                };
                match (result, doc) {
                    (Ok(Some(p)), Some(doc)) => {
                        state.next_job += 1;
                        state.printers[p].jobs.push(Job {
                            id: next_job,
                            user: "alice".into(),
                            document: doc.doc_name.map(|s| s.0).unwrap_or_default(),
                            datatype: doc.datatype.map_or_else(|| "RAW".into(), |s| s.0),
                            status: job_status::SPOOLING,
                            pages: 0,
                        });
                        e.write_value(&next_job).unwrap();
                        e.write_value(&error::SUCCESS).unwrap();
                    }
                    (Err(status), _) => {
                        e.write_value(&0u32).unwrap();
                        e.write_value(&status).unwrap();
                    }
                    (Ok(_), _) => return Err(DecodeError::not_enough_bytes("DOC_INFO_1", 0, 1)),
                }
            }
            OPNUM_ABORT_PRINTER => {
                let handle: ContextHandle = d.read_value()?;
                let status = match state.handles.get_mut(&handle.uuid) {
                    None => INVALID_HANDLE,
                    Some(open) => match (open.printer, open.job.take()) {
                        (Some(p), Some(job)) => {
                            state.printers[p].jobs.retain(|j| j.id != job);
                            error::SUCCESS
                        }
                        _ => NO_STARTDOC,
                    },
                };
                e.write_value(&status).unwrap();
            }
            _ => return Ok(Vec::new()),
        }
        Ok(e.into_inner())
    }
}

fn job(id: u32, user: &str, document: &str, status: u32, pages: u32) -> Job {
    Job {
        id,
        user: user.into(),
        document: document.into(),
        datatype: "RAW".into(),
        status,
        pages,
    }
}

const KNOWN: &[u16] = &[
    OPNUM_ENUM_PRINTERS,
    OPNUM_ENUM_PRINTER_DRIVERS,
    OPNUM_ENUM_PORTS,
    OPNUM_OPEN_PRINTER,
    OPNUM_GET_PRINTER,
    OPNUM_CLOSE_PRINTER,
    OPNUM_ENUM_JOBS,
    OPNUM_GET_JOB,
    OPNUM_SET_JOB,
    OPNUM_SET_PRINTER,
    OPNUM_START_DOC_PRINTER,
    OPNUM_ABORT_PRINTER,
];

impl Service for Spooler {
    fn interface(&self) -> SyntaxId {
        SPOOLSS
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if !KNOWN.contains(&opnum) {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        self.dispatch(call.syntax, opnum, stub)
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn exercise<T: Transport>(client: &PrintClient<T>, spooler: &Spooler) {
    let printers = client.enum_printers(enum_flags::LOCAL, None).await.unwrap();
    let names: Vec<_> = printers.iter().map(|p| p.name.as_deref().unwrap()).collect();
    assert_eq!(names, ["Microsoft Print to PDF", "Office"]);
    assert_eq!(printers[1].flags, ICON8);
    assert_eq!(
        printers[1].description.as_deref(),
        Some("Office,HP Universal Printing PCL 6,Floor 2")
    );
    assert_eq!(printers[1].comment.as_deref(), Some("Color laser, second floor"));
    let wrong = client
        .enum_printers(enum_flags::NAME, Some("\\\\ELSEWHERE"))
        .await
        .unwrap_err();
    assert_eq!(status_of(wrong), INVALID_NAME);
    let wrong = client
        .enum_printers_raw(enum_flags::LOCAL, Some(SERVER), 7)
        .await
        .unwrap_err();
    assert_eq!(status_of(wrong), INVALID_LEVEL);

    let detailed = client
        .enum_printers_detailed(enum_flags::LOCAL, Some(SERVER))
        .await
        .unwrap();
    let office = &detailed[1];
    assert_eq!(office.server_name.as_deref(), Some(SERVER));
    assert_eq!(office.share_name.as_deref(), Some("office"));
    assert_eq!(office.port_name.as_deref(), Some("10.0.0.50"));
    assert_eq!(office.print_processor.as_deref(), Some("winprint"));
    assert_eq!(office.sep_file, None);
    assert_eq!(office.jobs, 3);
    assert_ne!(office.attributes & attributes::SHARED, 0);
    assert_eq!(detailed[0].share_name, None);

    let drivers = client.enum_printer_drivers(None).await.unwrap();
    let drivers: Vec<_> = drivers
        .iter()
        .map(|d| (d.name.as_deref().unwrap(), d.version))
        .collect();
    assert_eq!(
        drivers,
        [("Microsoft Print To PDF", 4), ("HP Universal Printing PCL 6", 3)]
    );
    let x86 = client.enum_printer_drivers(Some("Windows NT x86")).await.unwrap();
    assert_eq!(x86.len(), 1);
    assert!(x86[0].driver_path.as_deref().unwrap().ends_with("unidrv.dll"));
    let arm = client.enum_printer_drivers(Some("Windows ARM64")).await;
    assert_eq!(status_of(arm.unwrap_err()), INVALID_ENVIRONMENT);

    // With more about each.
    let details = client.enum_printer_driver_details(None).await.unwrap();
    let names: Vec<_> = details
        .iter()
        .map(|d| (d.name.as_deref().unwrap(), d.version))
        .collect();
    assert_eq!(names, drivers);
    for driver in &details {
        assert_eq!(
            (driver.provider.as_deref(), driver.driver_version),
            (Some("Contoso"), [1, 2, 3, 4])
        );
    }
    let arm = client.enum_printer_driver_details(Some("Windows ARM64")).await;
    assert_eq!(status_of(arm.unwrap_err()), INVALID_ENVIRONMENT);

    assert_eq!(client.enum_ports().await.unwrap(), PORTS);
    let ports = client.enum_port_details().await.unwrap();
    let names: Vec<_> = ports.iter().map(|p| p.name.as_deref().unwrap()).collect();
    assert_eq!(names, PORTS);
    let office_port = PortInfo2 {
        name: Some("10.0.0.50".into()),
        monitor_name: Some("Standard TCP/IP Port".into()),
        description: Some("Office floor 2".into()),
        types: port_type::WRITE | port_type::NET_ATTACHED,
    };
    assert_eq!(ports.last(), Some(&office_port));
    // The client would send a buffer of the size a server asks for: 4 GiB here.
    spooler.greedy.store(true, Ordering::Relaxed);
    assert!(matches!(client.enum_ports().await, Err(Error::Protocol(_))));
    spooler.greedy.store(false, Ordering::Relaxed);

    // The print server, then printers by full and short names.
    let server = client
        .open_printer(Some(SERVER), access::SERVER_ACCESS_ENUMERATE)
        .await
        .unwrap();
    assert_eq!(
        status_of(client.get_printer(&server).await.unwrap_err()),
        INVALID_HANDLE
    );
    client.close(&server).await.unwrap();
    let missing = client
        .open_printer(Some("\\\\TESTSERVER\\Nope"), access::PRINTER_ACCESS_USE)
        .await
        .unwrap_err();
    assert_eq!(status_of(missing), error::INVALID_PRINTER_NAME);

    let office = client
        .open_printer(Some("\\\\TESTSERVER\\Office"), access::PRINTER_ACCESS_USE)
        .await
        .unwrap();
    let info = client.get_printer(&office).await.unwrap();
    assert_eq!(info.printer_name.as_deref(), Some("Office"));
    assert_eq!(info.driver_name.as_deref(), Some("HP Universal Printing PCL 6"));

    let jobs = client.enum_jobs(&office, 0, 10).await.unwrap();
    let ids: Vec<_> = jobs.iter().map(|j| j.job_id).collect();
    assert_eq!(ids, [2, 3, 5]);
    assert_eq!(jobs[1].user_name.as_deref(), Some("bob"));
    assert_eq!(jobs[1].status, job_status::PAUSED);
    assert_eq!(jobs[2].total_pages, 40);
    assert_eq!(jobs[0].submitted, SUBMITTED);
    assert_eq!(jobs[0].machine_name.as_deref(), Some("\\\\LAPTOP-7"));
    let page: Vec<_> = client
        .enum_jobs(&office, 1, 1)
        .await
        .unwrap()
        .iter()
        .map(|j| (j.job_id, j.position))
        .collect();
    assert_eq!(page, [(3, 2)]);
    assert!(client.enum_jobs(&office, 9, 5).await.unwrap().is_empty());

    // A job started then aborted.
    assert_eq!(status_of(client.abort(&office).await.unwrap_err()), NO_STARTDOC);
    let doc = DocInfo1 {
        doc_name: Some(WideString::from("Test page")),
        output_file: None,
        datatype: Some(WideString::from("XPS_PASS")),
    };
    let job = client.start_doc(&office, &doc).await.unwrap();
    let queued = client.enum_jobs(&office, 0, 10).await.unwrap();
    let last = queued.last().unwrap();
    assert_eq!(
        (last.job_id, last.document.as_deref(), last.datatype.as_deref()),
        (job, Some("Test page"), Some("XPS_PASS"))
    );
    assert_eq!(last.status, job_status::SPOOLING);
    client.abort(&office).await.unwrap();
    assert_eq!(client.enum_jobs(&office, 0, 10).await.unwrap().len(), 3);
    client.close(&office).await.unwrap();
    assert_eq!(status_of(client.close(&office).await.unwrap_err()), INVALID_HANDLE);

    // Printing needs PRINTER_ACCESS_USE.
    let pdf = client
        .open_printer(Some("\\\\TESTSERVER\\Microsoft Print to PDF"), 0)
        .await
        .unwrap();
    assert_eq!(
        status_of(client.start_doc(&pdf, &doc).await.unwrap_err()),
        error::ACCESS_DENIED
    );
    client.close(&pdf).await.unwrap();
    assert_eq!(spooler.open_handles(), 0);

    match client.rpc().call(&SPOOLSS, 200, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::NCA_S_OP_RNG_ERROR),
        other => panic!("expected a fault, got {other:?}"),
    }
}

/// The jobs of the printer, by ID.
async fn job_ids<T: Transport>(client: &PrintClient<T>, printer: &ContextHandle) -> Vec<u32> {
    let jobs = client.enum_jobs(printer, 0, u32::MAX).await.unwrap();
    jobs.iter().map(|j| j.job_id).collect()
}

async fn exercise_control<T: Transport>(client: &PrintClient<T>, spooler: &Spooler) {
    let office = client
        .open_printer(Some("\\\\TESTSERVER\\Office"), access::PRINTER_ACCESS_ADMINISTER)
        .await
        .unwrap();
    let jobs = client.enum_job_details(&office, 0, u32::MAX).await.unwrap();
    assert_eq!(jobs.iter().map(|j| j.job_id).collect::<Vec<_>>(), [2, 3, 5]);
    let bob = &jobs[1];
    assert_eq!(client.enum_job_details(&office, 1, 1).await.unwrap(), jobs[1..2]);
    assert_eq!(client.get_job(&office, 3).await.unwrap(), *bob);
    assert_eq!(
        (bob.user_name.as_deref(), bob.driver_name.as_deref()),
        (Some("bob"), Some("HP Universal Printing PCL 6"))
    );
    assert_eq!((bob.size, bob.submitted), (0x1_0000_0003, SUBMITTED));
    let missing = client.get_job(&office, 99).await.unwrap_err();
    assert_eq!(status_of(missing), error::INVALID_PARAMETER);

    // A job.
    for (command, status) in [(job_control::RESUME, 0), (job_control::PAUSE, job_status::PAUSED)] {
        client.control_job(&office, 3, command).await.unwrap();
        assert_eq!(client.get_job(&office, 3).await.unwrap().status, status);
    }
    client.control_job(&office, 3, job_control::DELETE).await.unwrap();
    let gone = client.control_job(&office, 3, job_control::RESTART).await;
    assert_eq!(status_of(gone.unwrap_err()), error::INVALID_PARAMETER);
    assert_eq!(job_ids(client, &office).await, [2, 5]);

    // The printer.
    client.control(&office, printer_control::PAUSE).await.unwrap();
    assert_eq!(
        client.get_printer(&office).await.unwrap().status,
        printer_status::PAUSED | printer_status::TONER_LOW
    );
    client.control(&office, printer_control::RESUME).await.unwrap();
    assert_eq!(
        client.get_printer(&office).await.unwrap().status,
        printer_status::TONER_LOW
    );
    client.control(&office, printer_control::PURGE).await.unwrap();
    assert!(job_ids(client, &office).await.is_empty());
    client.close(&office).await.unwrap();

    let user = client
        .open_printer(Some("\\\\TESTSERVER\\Office"), access::PRINTER_ACCESS_USE)
        .await
        .unwrap();
    let denied = client.control(&user, printer_control::PAUSE).await;
    assert_eq!(status_of(denied.unwrap_err()), error::ACCESS_DENIED);
    client.close(&user).await.unwrap();
    assert_eq!(spooler.open_handles(), 0);
}

/// With NTLM and packet privacy, as Windows wants.
async fn connect(spooler: &Arc<Spooler>, ndr64: bool) -> PrintClient<StreamTransport<DuplexStream>> {
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(spooler) as Arc<dyn Service>]);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let bind = BindConfig::new(vec![SPOOLSS])
        .with_ndr64(ndr64)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(bind, &credentials, "host/testserver").unwrap();
    let transport = Server::new(services, config).connect_in_memory();
    PrintClient::new(RpcClient::bind(transport, binder).await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn printers_drivers_ports_and_jobs() {
    let spooler = Arc::new(Spooler::new());
    for ndr64 in [false, true] {
        let client = connect(&spooler, ndr64).await;
        exercise(&client, &spooler).await;
        client.into_rpc().close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn controls_printers_and_jobs() {
    for ndr64 in [false, true] {
        let spooler = Arc::new(Spooler::new());
        let client = connect(&spooler, ndr64).await;
        exercise_control(&client, &spooler).await;
        client.into_rpc().close().await.unwrap();
    }
}

/// Answers every call with the stub that a function makes of the request, and counts them.
struct Scripted {
    calls: AtomicU32,
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
}

impl Service for Scripted {
    fn interface(&self) -> SyntaxId {
        SPOOLSS
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut e = NdrEncoder::new(call.syntax);
        (self.answer)(&mut NdrDecoder::new(call.syntax, stub), &mut e);
        Ok(e.into_inner())
    }
}

async fn scripted(
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
) -> (PrintClient<StreamTransport<DuplexStream>>, Arc<Scripted>) {
    let service = Arc::new(Scripted {
        calls: AtomicU32::new(0),
        answer,
    });
    let services = Services::new(vec![Arc::clone(&service) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![SPOOLSS])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (PrintClient::new(rpc), service)
}

/// A server that always wants one byte more: the client followed it for thousands of calls, or millions.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_always_wants_more() {
    let (client, service) = scripted(|d, e| {
        let _printer: ContextHandle = d.read_value().unwrap();
        let _level: u32 = d.read_value().unwrap();
        let _buffer: Option<Vec<u8>> = d.read_value().unwrap();
        let size: u32 = d.read_value().unwrap();
        e.write_value(&None::<Vec<u8>>).unwrap();
        e.write_value(&(size + 1)).unwrap();
        e.write_value(&error::INSUFFICIENT_BUFFER).unwrap();
    })
    .await;
    let handle = ContextHandle::default();
    let asking = client.get_printer_raw(&handle, 2);
    let error = tokio::time::timeout(std::time::Duration::from_secs(20), asking)
        .await
        .expect("the client gives up");
    assert_eq!(status_of(error.unwrap_err()), error::INSUFFICIENT_BUFFER);
    assert!(service.calls.load(Ordering::Relaxed) < 30);
}

/// A server that succeeds without a structure.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_without_its_structure() {
    let (client, _) = scripted(|_, e| {
        e.write_value(&None::<Vec<u8>>).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
    })
    .await;
    let job = client.get_job(&ContextHandle::default(), 1).await;
    assert!(matches!(job, Err(Error::Decode(_))), "{job:?}");
}
