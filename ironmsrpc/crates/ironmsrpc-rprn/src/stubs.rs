//! The stubs of the spoolss methods this crate implements ([MS-RPRN] 3.1.4.2), and the custom-marshaled
//! `PRINTER_INFO` buffers they return ([MS-RPRN] 2.2.2).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `winspool` (spoolss) v1.0.
pub const SPOOLSS: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1234_5678,
        0x1234,
        0xABCD,
        [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
    ),
    1,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "spoolss";

pub const OPNUM_ENUM_PRINTERS: u16 = 0;
pub const OPNUM_OPEN_PRINTER: u16 = 1;
pub const OPNUM_SET_JOB: u16 = 2;
pub const OPNUM_GET_JOB: u16 = 3;
pub const OPNUM_SET_PRINTER: u16 = 7;
pub const OPNUM_GET_PRINTER: u16 = 8;
pub const OPNUM_CLOSE_PRINTER: u16 = 29;
pub const OPNUM_ENUM_PRINTER_DRIVERS: u16 = 10;
pub const OPNUM_ENUM_PORTS: u16 = 35;
pub const OPNUM_ENUM_JOBS: u16 = 4;
pub const OPNUM_START_DOC_PRINTER: u16 = 17;
pub const OPNUM_ABORT_PRINTER: u16 = 21;

/// The `pEnvironment` of 64-bit Windows drivers.
pub const ENVIRONMENT_X64: &str = "Windows x64";

/// Printer enumeration flags ([MS-RPRN] 2.2.3.7).
pub mod enum_flags {
    pub const DEFAULT: u32 = 0x0000_0001;
    pub const LOCAL: u32 = 0x0000_0002;
    pub const CONNECTIONS: u32 = 0x0000_0004;
    pub const NAME: u32 = 0x0000_0008;
    pub const REMOTE: u32 = 0x0000_0010;
    pub const SHARED: u32 = 0x0000_0020;
    pub const NETWORK: u32 = 0x0000_0040;
}

/// Access rights ([MS-RPRN] 2.2.3.1).
pub mod access {
    pub const SERVER_ACCESS_ENUMERATE: u32 = 0x0000_0002;
    /// Pause, resume and purge a printer, and change it.
    pub const PRINTER_ACCESS_ADMINISTER: u32 = 0x0000_0004;
    pub const PRINTER_ACCESS_USE: u32 = 0x0000_0008;
}

/// `PRINTER_INFO` `Attributes` bits.
pub mod attributes {
    pub const QUEUED: u32 = 0x0000_0001;
    pub const DIRECT: u32 = 0x0000_0002;
    pub const DEFAULT: u32 = 0x0000_0004;
    pub const SHARED: u32 = 0x0000_0008;
    pub const NETWORK: u32 = 0x0000_0010;
    pub const HIDDEN: u32 = 0x0000_0020;
    pub const LOCAL: u32 = 0x0000_0040;
}

/// `PRINTER_STATUS` bits ([MS-RPRN] 2.2.3.12): none for a printer that is ready.
pub mod printer_status {
    pub const PAUSED: u32 = 0x0000_0001;
    pub const ERROR: u32 = 0x0000_0002;
    pub const PENDING_DELETION: u32 = 0x0000_0004;
    pub const PAPER_JAM: u32 = 0x0000_0008;
    pub const PAPER_OUT: u32 = 0x0000_0010;
    pub const MANUAL_FEED: u32 = 0x0000_0020;
    pub const PAPER_PROBLEM: u32 = 0x0000_0040;
    pub const OFFLINE: u32 = 0x0000_0080;
    pub const IO_ACTIVE: u32 = 0x0000_0100;
    pub const BUSY: u32 = 0x0000_0200;
    pub const PRINTING: u32 = 0x0000_0400;
    pub const OUTPUT_BIN_FULL: u32 = 0x0000_0800;
    pub const NOT_AVAILABLE: u32 = 0x0000_1000;
    pub const WAITING: u32 = 0x0000_2000;
    pub const PROCESSING: u32 = 0x0000_4000;
    pub const INITIALIZING: u32 = 0x0000_8000;
    pub const WARMING_UP: u32 = 0x0001_0000;
    pub const TONER_LOW: u32 = 0x0002_0000;
    pub const NO_TONER: u32 = 0x0004_0000;
    pub const PAGE_PUNT: u32 = 0x0008_0000;
    pub const USER_INTERVENTION: u32 = 0x0010_0000;
    pub const OUT_OF_MEMORY: u32 = 0x0020_0000;
    pub const DOOR_OPEN: u32 = 0x0040_0000;
    pub const SERVER_UNKNOWN: u32 = 0x0080_0000;
    pub const POWER_SAVE: u32 = 0x0100_0000;
    pub const SERVER_OFFLINE: u32 = 0x0200_0000;
}

/// What to do with a job: the `JOB_CONTROL` commands ([MS-RPRN] 2.2.4.6).
pub mod job_control {
    pub const PAUSE: u32 = 1;
    pub const RESUME: u32 = 2;
    /// The older name of [`DELETE`], which does the same.
    pub const CANCEL: u32 = 3;
    /// Print it again from the start.
    pub const RESTART: u32 = 4;
    pub const DELETE: u32 = 5;
    /// Keep it in the queue once printed.
    pub const RETAIN: u32 = 8;
    /// End what [`RETAIN`] did.
    pub const RELEASE: u32 = 9;
}

/// What to do with a printer: the `PRINTER_CONTROL` commands ([MS-RPRN] 3.1.4.2.5).
pub mod printer_control {
    /// Print no more. The queue still takes jobs.
    pub const PAUSE: u32 = 1;
    pub const RESUME: u32 = 2;
    /// Delete all the jobs.
    pub const PURGE: u32 = 3;
}

/// `PORT_TYPE` bits ([MS-RPRN] 2.2.1.9.2).
pub mod port_type {
    pub const WRITE: u32 = 0x0000_0001;
    pub const READ: u32 = 0x0000_0002;
    /// Redirected by a remote desktop session.
    pub const REDIRECTED: u32 = 0x0000_0004;
    /// A TCP/IP port.
    pub const NET_ATTACHED: u32 = 0x0000_0008;
}

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    /// Also for a job that is not in the queue.
    pub const INVALID_PARAMETER: u32 = 87;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    pub const INVALID_PRINTER_NAME: u32 = 1801;
}

/// The size of a `_JOB_INFO_1` fixed portion: 13 `DWORD`s and offsets, then a `SYSTEMTIME`.
const JOB_INFO_1_SIZE: usize = 64;

/// The size of a `_JOB_INFO_4` fixed portion.
const JOB_INFO_4_SIZE: usize = 108;

/// The size of a `_PRINTER_INFO_1` fixed portion.
const PRINTER_INFO_1_SIZE: usize = 16;
/// The size of a `_PRINTER_INFO_2` fixed portion.
const PRINTER_INFO_2_SIZE: usize = 84;
/// The size of a `_DRIVER_INFO_2` fixed portion.
const DRIVER_INFO_2_SIZE: usize = 24;
/// The size of a `_DRIVER_INFO_6` fixed portion.
const DRIVER_INFO_6_SIZE: usize = 80;
/// The size of a `_PORT_INFO_1` fixed portion.
const PORT_INFO_1_SIZE: usize = 4;
/// The size of a `_PORT_INFO_2` fixed portion.
const PORT_INFO_2_SIZE: usize = 20;

/// A `_PRINTER_INFO_1` ([MS-RPRN] 2.2.2.9.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrinterInfo1 {
    /// [`enum_flags`] bits.
    pub flags: u32,
    pub description: Option<String>,
    pub name: Option<String>,
    pub comment: Option<String>,
}

/// A `_PRINTER_INFO_2` ([MS-RPRN] 2.2.2.9.3), without its device mode and security descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrinterInfo2 {
    pub server_name: Option<String>,
    pub printer_name: Option<String>,
    pub share_name: Option<String>,
    pub port_name: Option<String>,
    pub driver_name: Option<String>,
    pub comment: Option<String>,
    pub location: Option<String>,
    pub sep_file: Option<String>,
    pub print_processor: Option<String>,
    pub datatype: Option<String>,
    pub parameters: Option<String>,
    /// [`attributes`] bits.
    pub attributes: u32,
    pub priority: u32,
    pub default_priority: u32,
    pub start_time: u32,
    pub until_time: u32,
    /// [`printer_status`] bits.
    pub status: u32,
    /// The number of queued jobs.
    pub jobs: u32,
    pub average_ppm: u32,
}

fn u32_at(buffer: &[u8], at: usize, what: &'static str) -> DecodeResult<u32> {
    buffer
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| DecodeError::not_enough_bytes(what, buffer.len(), at + 4))
}

/// Reads the strings of a buffer's structures.
struct Strings<'a> {
    buffer: &'a [u8],
    /// The bytes they may still hold: several may share one, but not so that a small buffer makes gigabytes.
    left: usize,
}

impl<'a> Strings<'a> {
    fn new(buffer: &'a [u8]) -> Self {
        Self {
            buffer,
            left: buffer.len().saturating_mul(4),
        }
    }

    /// The string at the offset stored at `buffer[field]`, counted from `structure` (`None` for a zero offset).
    fn at(&mut self, structure: usize, field: usize, what: &'static str) -> DecodeResult<Option<String>> {
        let offset = u32_at(self.buffer, structure + field, what)? as usize;
        if offset == 0 {
            return Ok(None);
        }
        let start = structure + offset;
        let bytes = self
            .buffer
            .get(start..)
            .ok_or_else(|| DecodeError::not_enough_bytes(what, self.buffer.len(), start))?;
        let (units, _) = bytes.as_chunks::<2>();
        let len = units.iter().position(|u| *u == [0, 0]).unwrap_or(units.len());
        self.left = self
            .left
            .checked_sub(2 * len)
            .ok_or_else(|| DecodeError::invalid_field(what, "string offset", "strings larger than their buffer"))?;
        let units: Vec<u16> = units.iter().take(len).map(|&u| u16::from_le_bytes(u)).collect();
        Ok(Some(String::from_utf16_lossy(&units)))
    }
}

/// Parses `count` `_PRINTER_INFO_1` structures.
pub fn parse_printer_info_1(buffer: &[u8], count: u32) -> DecodeResult<Vec<PrinterInfo1>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * PRINTER_INFO_1_SIZE;
            Ok(PrinterInfo1 {
                flags: u32_at(buffer, s, "PRINTER_INFO_1")?,
                description: strings.at(s, 4, "PRINTER_INFO_1 description")?,
                name: strings.at(s, 8, "PRINTER_INFO_1 name")?,
                comment: strings.at(s, 12, "PRINTER_INFO_1 comment")?,
            })
        })
        .collect()
}

/// Parses `count` `_PRINTER_INFO_2` structures.
pub fn parse_printer_info_2(buffer: &[u8], count: u32) -> DecodeResult<Vec<PrinterInfo2>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * PRINTER_INFO_2_SIZE;
            let mut string = |field| strings.at(s, field, "PRINTER_INFO_2");
            let value = |field| u32_at(buffer, s + field, "PRINTER_INFO_2");
            Ok(PrinterInfo2 {
                server_name: string(0)?,
                printer_name: string(4)?,
                share_name: string(8)?,
                port_name: string(12)?,
                driver_name: string(16)?,
                comment: string(20)?,
                location: string(24)?,
                sep_file: string(32)?,
                print_processor: string(36)?,
                datatype: string(40)?,
                parameters: string(44)?,
                attributes: value(52)?,
                priority: value(56)?,
                default_priority: value(60)?,
                start_time: value(64)?,
                until_time: value(68)?,
                status: value(72)?,
                jobs: value(76)?,
                average_ppm: value(80)?,
            })
        })
        .collect()
}

/// A `_DRIVER_INFO_2` ([MS-RPRN] 2.2.2.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriverInfo2 {
    /// The driver version (3 for user-mode drivers, 4 for class drivers).
    pub version: u32,
    pub name: Option<String>,
    pub environment: Option<String>,
    pub driver_path: Option<String>,
    pub data_file: Option<String>,
    pub config_file: Option<String>,
}

/// Parses `count` `_DRIVER_INFO_2` structures.
pub fn parse_driver_info_2(buffer: &[u8], count: u32) -> DecodeResult<Vec<DriverInfo2>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * DRIVER_INFO_2_SIZE;
            let mut string = |field| strings.at(s, field, "DRIVER_INFO_2");
            Ok(DriverInfo2 {
                version: u32_at(buffer, s, "DRIVER_INFO_2")?,
                name: string(4)?,
                environment: string(8)?,
                driver_path: string(12)?,
                data_file: string(16)?,
                config_file: string(20)?,
            })
        })
        .collect()
}

/// Parses `count` `_PORT_INFO_1` structures: the port names.
pub fn parse_port_info_1(buffer: &[u8], count: u32) -> DecodeResult<Vec<String>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| Ok(strings.at(i * PORT_INFO_1_SIZE, 0, "PORT_INFO_1")?.unwrap_or_default()))
        .collect()
}

/// A `_DRIVER_INFO_6` ([MS-RPRN] 2.2.2.4.6): a driver with its version and its publisher, without its other files and
/// the names of those it replaces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriverInfo6 {
    /// 3 for user-mode drivers, 4 for class drivers.
    pub version: u32,
    pub name: Option<String>,
    pub environment: Option<String>,
    pub driver_path: Option<String>,
    pub data_file: Option<String>,
    pub config_file: Option<String>,
    pub help_file: Option<String>,
    /// The language monitor.
    pub monitor_name: Option<String>,
    /// The default type of data of its jobs, such as `RAW`.
    pub datatype: Option<String>,
    /// When it was published, as a `FILETIME`; 0 without a date.
    pub date: u64,
    /// The version of the driver itself, as in `DriverVer` of its INF file, from the major one.
    pub driver_version: [u16; 4],
    pub manufacturer: Option<String>,
    pub manufacturer_url: Option<String>,
    pub hardware_id: Option<String>,
    /// The publisher.
    pub provider: Option<String>,
}

fn u64_at(buffer: &[u8], at: usize, what: &'static str) -> DecodeResult<u64> {
    let (low, high) = (u32_at(buffer, at, what)?, u32_at(buffer, at + 4, what)?);
    Ok(u64::from(high) << 32 | u64::from(low))
}

/// Parses `count` `_DRIVER_INFO_6` structures.
pub fn parse_driver_info_6(buffer: &[u8], count: u32) -> DecodeResult<Vec<DriverInfo6>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * DRIVER_INFO_6_SIZE;
            let mut string = |field| strings.at(s, field, "DRIVER_INFO_6");
            let version = u64_at(buffer, s + 56, "DRIVER_INFO_6 DriverVersion")?;
            let part = |shift: u32| (version >> shift) as u16;
            Ok(DriverInfo6 {
                version: u32_at(buffer, s, "DRIVER_INFO_6")?,
                name: string(4)?,
                environment: string(8)?,
                driver_path: string(12)?,
                data_file: string(16)?,
                config_file: string(20)?,
                help_file: string(24)?,
                monitor_name: string(32)?,
                datatype: string(36)?,
                date: u64_at(buffer, s + 44, "DRIVER_INFO_6 DriverDate")?,
                driver_version: [part(48), part(32), part(16), part(0)],
                manufacturer: string(64)?,
                manufacturer_url: string(68)?,
                hardware_id: string(72)?,
                provider: string(76)?,
            })
        })
        .collect()
}

/// A `_PORT_INFO_2` ([MS-RPRN] 2.2.2.8.2): a port with the monitor that serves it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortInfo2 {
    pub name: Option<String>,
    /// The port monitor, such as `Standard TCP/IP Port`.
    pub monitor_name: Option<String>,
    pub description: Option<String>,
    /// [`port_type`] bits.
    pub types: u32,
}

/// Parses `count` `_PORT_INFO_2` structures.
pub fn parse_port_info_2(buffer: &[u8], count: u32) -> DecodeResult<Vec<PortInfo2>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * PORT_INFO_2_SIZE;
            // The last field is reserved.
            u32_at(buffer, s + 16, "PORT_INFO_2")?;
            Ok(PortInfo2 {
                name: strings.at(s, 0, "PORT_INFO_2 name")?,
                monitor_name: strings.at(s, 4, "PORT_INFO_2 monitor")?,
                description: strings.at(s, 8, "PORT_INFO_2 description")?,
                types: u32_at(buffer, s + 12, "PORT_INFO_2 fPortType")?,
            })
        })
        .collect()
}

/// `RpcEnumPrinters` request; `buffer_size` 0 asks for the size needed.
pub fn enum_printers_stub(
    syntax: NdrSyntax,
    flags: u32,
    name: Option<&str>,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&flags)?;
    e.write_value(&name.map(WideString::from))?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

/// The response of an enumeration (`RpcEnumPrinters`, `RpcEnumPrinterDrivers`, `RpcEnumPorts`): the buffer,
/// the size needed, the number of structures and the Win32 error.
pub fn enum_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<u8>, u32, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<Vec<u8>> = d.read_value()?;
    Ok((
        buffer.unwrap_or_default(),
        d.read_value()?,
        d.read_value()?,
        d.read_value()?,
    ))
}

ndr_struct! {
    /// `DEVMODE_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DevModeContainer {
        pub cb_buf: u32,
        pub dev_mode: Option<Vec<u8>>,
    }
}

/// `RpcOpenPrinter` request, without a data type or device mode.
pub fn open_printer_stub(syntax: NdrSyntax, printer_name: Option<&str>, access: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&printer_name.map(WideString::from))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&DevModeContainer::default())?;
    e.write_value(&access)?;
    Ok(e.into_inner())
}

/// The response of a method that returns a printer handle and a Win32 error (`RpcOpenPrinter`,
/// `RpcClosePrinter`).
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `RpcClosePrinter` and `RpcAbortPrinter` request: the printer handle alone.
pub fn close_printer_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// `RpcGetPrinter` request; `buffer_size` 0 asks for the size needed.
pub fn get_printer_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

/// `RpcGetPrinter` response: the buffer, the size needed and the Win32 error.
pub fn get_printer_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<u8>, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<Vec<u8>> = d.read_value()?;
    Ok((buffer.unwrap_or_default(), d.read_value()?, d.read_value()?))
}

/// `RpcEnumPrinterDrivers` request; `buffer_size` 0 asks for the size needed.
pub fn enum_printer_drivers_stub(
    syntax: NdrSyntax,
    environment: Option<&str>,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&environment.map(WideString::from))?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

/// `RpcEnumPorts` request; `buffer_size` 0 asks for the size needed.
pub fn enum_ports_stub(syntax: NdrSyntax, level: u32, buffer_size: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

/// A `SYSTEMTIME` ([MS-DTYP] 2.3.13), in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

impl SystemTime {
    fn at(buffer: &[u8], at: usize, what: &'static str) -> DecodeResult<Self> {
        let (low, high) = (u64_at(buffer, at, what)?, u64_at(buffer, at + 8, what)?);
        let word = |of: u64, n: u32| (of >> (16 * n)) as u16;
        Ok(Self {
            year: word(low, 0),
            month: word(low, 1),
            day_of_week: word(low, 2),
            day: word(low, 3),
            hour: word(high, 0),
            minute: word(high, 1),
            second: word(high, 2),
            milliseconds: word(high, 3),
        })
    }
}

/// A `_JOB_INFO_1` ([MS-RPRN] 2.2.2.6.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JobInfo1 {
    pub job_id: u32,
    pub printer_name: Option<String>,
    pub machine_name: Option<String>,
    pub user_name: Option<String>,
    pub document: Option<String>,
    pub datatype: Option<String>,
    /// A status the print processor reports in text, if any.
    pub status_text: Option<String>,
    /// [`job_status`] bits.
    pub status: u32,
    pub priority: u32,
    pub position: u32,
    pub total_pages: u32,
    pub pages_printed: u32,
    pub submitted: SystemTime,
}

/// `JOB_STATUS` bits.
pub mod job_status {
    pub const PAUSED: u32 = 0x0000_0001;
    pub const ERROR: u32 = 0x0000_0002;
    pub const DELETING: u32 = 0x0000_0004;
    pub const SPOOLING: u32 = 0x0000_0008;
    pub const PRINTING: u32 = 0x0000_0010;
    pub const OFFLINE: u32 = 0x0000_0020;
    pub const PAPEROUT: u32 = 0x0000_0040;
    pub const PRINTED: u32 = 0x0000_0080;
    pub const DELETED: u32 = 0x0000_0100;
    pub const BLOCKED_DEVQ: u32 = 0x0000_0200;
    pub const USER_INTERVENTION: u32 = 0x0000_0400;
    pub const RESTART: u32 = 0x0000_0800;
    /// Delivered to the printer.
    pub const COMPLETE: u32 = 0x0000_1000;
}

/// Parses `count` `_JOB_INFO_1` structures.
pub fn parse_job_info_1(buffer: &[u8], count: u32) -> DecodeResult<Vec<JobInfo1>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * JOB_INFO_1_SIZE;
            Ok(JobInfo1 {
                job_id: u32_at(buffer, s, "JOB_INFO_1")?,
                printer_name: strings.at(s, 4, "JOB_INFO_1 printer")?,
                machine_name: strings.at(s, 8, "JOB_INFO_1 machine")?,
                user_name: strings.at(s, 12, "JOB_INFO_1 user")?,
                document: strings.at(s, 16, "JOB_INFO_1 document")?,
                datatype: strings.at(s, 20, "JOB_INFO_1 datatype")?,
                status_text: strings.at(s, 24, "JOB_INFO_1 status")?,
                status: u32_at(buffer, s + 28, "JOB_INFO_1 Status")?,
                priority: u32_at(buffer, s + 32, "JOB_INFO_1 Priority")?,
                position: u32_at(buffer, s + 36, "JOB_INFO_1 Position")?,
                total_pages: u32_at(buffer, s + 40, "JOB_INFO_1 TotalPages")?,
                pages_printed: u32_at(buffer, s + 44, "JOB_INFO_1 PagesPrinted")?,
                submitted: SystemTime::at(buffer, s + 48, "JOB_INFO_1 Submitted")?,
            })
        })
        .collect()
}

/// A `_JOB_INFO_4` ([MS-RPRN] 2.2.2.6.4): a job with its size and how it is printed, without its device mode and its
/// security descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JobInfo4 {
    pub job_id: u32,
    pub printer_name: Option<String>,
    /// The computer that the job comes from.
    pub machine_name: Option<String>,
    pub user_name: Option<String>,
    pub document: Option<String>,
    /// The user to tell when the job is printed, or fails.
    pub notify_name: Option<String>,
    pub datatype: Option<String>,
    pub print_processor: Option<String>,
    /// The parameters of the print processor.
    pub parameters: Option<String>,
    pub driver_name: Option<String>,
    /// A status the print processor reports in text, if any.
    pub status_text: Option<String>,
    /// [`job_status`] bits.
    pub status: u32,
    pub priority: u32,
    /// The position in the queue, from 1.
    pub position: u32,
    /// When the job may start to print, in minutes after midnight UTC.
    pub start_time: u32,
    /// Until when the job may print, in minutes after midnight UTC.
    pub until_time: u32,
    pub total_pages: u32,
    /// In bytes.
    pub size: u64,
    pub submitted: SystemTime,
    /// For how many milliseconds it has been printing.
    pub printing_time_ms: u32,
    pub pages_printed: u32,
}

/// Parses `count` `_JOB_INFO_4` structures.
pub fn parse_job_info_4(buffer: &[u8], count: u32) -> DecodeResult<Vec<JobInfo4>> {
    let mut strings = Strings::new(buffer);
    (0..count as usize)
        .map(|i| {
            let s = i * JOB_INFO_4_SIZE;
            let mut string = |field| strings.at(s, field, "JOB_INFO_4");
            let value = |field| u32_at(buffer, s + field, "JOB_INFO_4");
            Ok(JobInfo4 {
                job_id: value(0)?,
                printer_name: string(4)?,
                machine_name: string(8)?,
                user_name: string(12)?,
                document: string(16)?,
                notify_name: string(20)?,
                datatype: string(24)?,
                print_processor: string(28)?,
                parameters: string(32)?,
                driver_name: string(36)?,
                status_text: string(44)?,
                status: value(52)?,
                priority: value(56)?,
                position: value(60)?,
                start_time: value(64)?,
                until_time: value(68)?,
                total_pages: value(72)?,
                size: u64::from(value(104)?) << 32 | u64::from(value(76)?),
                submitted: SystemTime::at(buffer, s + 80, "JOB_INFO_4 Submitted")?,
                printing_time_ms: value(96)?,
                pages_printed: value(100)?,
            })
        })
        .collect()
}

/// `RpcGetJob` request; `buffer_size` 0 asks for the size needed. [`get_printer_response`] reads its response.
pub fn get_job_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    job_id: u32,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&job_id)?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

/// `RpcSetJob` request that gives a [`job_control`] command and changes no settings of the job. [`error_response`] reads
/// its response.
pub fn set_job_stub(syntax: NdrSyntax, handle: &ContextHandle, job_id: u32, command: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&job_id)?;
    // A null `JOB_CONTAINER`.
    e.write_value(&None::<u32>)?;
    e.write_value(&command)?;
    Ok(e.into_inner())
}

ndr_union! {
    /// The `PrinterInfo` union of `PRINTER_CONTAINER`, with the only level that a command goes with. Its pointer, to a
    /// `PRINTER_INFO_STRESS`, is always null.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum PrinterSettings: u32 {
        0 => None(Option<u32>),
    }
}

impl Default for PrinterSettings {
    fn default() -> Self {
        Self::None(None)
    }
}

ndr_struct! {
    /// `PRINTER_CONTAINER`: the level, then the union that it selects.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct PrinterContainer {
        level: u32,
        settings: PrinterSettings,
    }
}

/// `RpcSetPrinter` request that gives a [`printer_control`] command and changes no settings of the printer.
/// [`error_response`] reads its response.
pub fn set_printer_stub(syntax: NdrSyntax, handle: &ContextHandle, command: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&PrinterContainer::default())?;
    e.write_value(&DevModeContainer::default())?;
    // `SECURITY_CONTAINER` has the layout of `DEVMODE_CONTAINER`.
    e.write_value(&DevModeContainer::default())?;
    e.write_value(&command)?;
    Ok(e.into_inner())
}

/// `RpcEnumJobs` request: `count` jobs from the `first` (0-based) at `level`; `buffer_size` 0 asks for the size.
pub fn enum_jobs_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    first: u32,
    count: u32,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&first)?;
    e.write_value(&count)?;
    e.write_value(&level)?;
    e.write_value(&(buffer_size > 0).then(|| vec![0u8; buffer_size as usize]))?;
    e.write_value(&buffer_size)?;
    Ok(e.into_inner())
}

ndr_struct! {
    /// `DOC_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DocInfo1 {
        pub doc_name: Option<WideString>,
        pub output_file: Option<WideString>,
        pub datatype: Option<WideString>,
    }
}

ndr_union! {
    /// The `DocInfo` union of `DOC_INFO_CONTAINER`.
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

ndr_struct! {
    /// `DOC_INFO_CONTAINER`: a non-encapsulated union, so NDR64 aligns its discriminant and arm to 8.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct DocInfoContainer {
        level: u32,
        doc_info: DocInfo,
    }
}

/// `RpcStartDocPrinter` request at level 1.
pub fn start_doc_printer_stub(syntax: NdrSyntax, handle: &ContextHandle, doc: &DocInfo1) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&DocInfoContainer {
        level: 1,
        doc_info: DocInfo::Level1(Some(doc.clone())),
    })?;
    Ok(e.into_inner())
}

/// `RpcStartDocPrinter` response: the job ID and the Win32 error.
pub fn start_doc_printer_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// The response of a method that returns only a Win32 error (`RpcAbortPrinter`, `RpcSetJob`,
/// `RpcSetPrinter`).
pub fn error_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}
