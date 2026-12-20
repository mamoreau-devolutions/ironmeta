//! The stubs of the spoolss methods this crate implements ([MS-RPRN] 3.1.4.2), and the custom-marshaled
//! `PRINTER_INFO` buffers they return ([MS-RPRN] 2.2.2).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};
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
pub const OPNUM_GET_PRINTER: u16 = 8;
pub const OPNUM_CLOSE_PRINTER: u16 = 29;
pub const OPNUM_ENUM_PRINTER_DRIVERS: u16 = 10;
pub const OPNUM_ENUM_PORTS: u16 = 35;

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

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    pub const INVALID_PRINTER_NAME: u32 = 1801;
}

/// The size of a `_PRINTER_INFO_1` fixed portion.
const PRINTER_INFO_1_SIZE: usize = 16;
/// The size of a `_PRINTER_INFO_2` fixed portion.
const PRINTER_INFO_2_SIZE: usize = 84;
/// The size of a `_DRIVER_INFO_2` fixed portion.
const DRIVER_INFO_2_SIZE: usize = 24;
/// The size of a `_PORT_INFO_1` fixed portion.
const PORT_INFO_1_SIZE: usize = 4;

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

/// The string at the offset stored at `buffer[field]`, counted from `structure` (`None` for a zero offset).
fn string_at(buffer: &[u8], structure: usize, field: usize, what: &'static str) -> DecodeResult<Option<String>> {
    let offset = u32_at(buffer, structure + field, what)? as usize;
    if offset == 0 {
        return Ok(None);
    }
    let start = structure + offset;
    let bytes = buffer
        .get(start..)
        .ok_or_else(|| DecodeError::not_enough_bytes(what, buffer.len(), start))?;
    let (units, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units
        .iter()
        .map(|&u| u16::from_le_bytes(u))
        .take_while(|&u| u != 0)
        .collect();
    Ok(Some(String::from_utf16_lossy(&units)))
}

/// Parses `count` `_PRINTER_INFO_1` structures.
pub fn parse_printer_info_1(buffer: &[u8], count: u32) -> DecodeResult<Vec<PrinterInfo1>> {
    (0..count as usize)
        .map(|i| {
            let s = i * PRINTER_INFO_1_SIZE;
            Ok(PrinterInfo1 {
                flags: u32_at(buffer, s, "PRINTER_INFO_1")?,
                description: string_at(buffer, s, 4, "PRINTER_INFO_1 description")?,
                name: string_at(buffer, s, 8, "PRINTER_INFO_1 name")?,
                comment: string_at(buffer, s, 12, "PRINTER_INFO_1 comment")?,
            })
        })
        .collect()
}

/// Parses `count` `_PRINTER_INFO_2` structures.
pub fn parse_printer_info_2(buffer: &[u8], count: u32) -> DecodeResult<Vec<PrinterInfo2>> {
    (0..count as usize)
        .map(|i| {
            let s = i * PRINTER_INFO_2_SIZE;
            let string = |field| string_at(buffer, s, field, "PRINTER_INFO_2");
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
    (0..count as usize)
        .map(|i| {
            let s = i * DRIVER_INFO_2_SIZE;
            let string = |field| string_at(buffer, s, field, "DRIVER_INFO_2");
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
    (0..count as usize)
        .map(|i| Ok(string_at(buffer, i * PORT_INFO_1_SIZE, 0, "PORT_INFO_1")?.unwrap_or_default()))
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

/// `RpcClosePrinter` request.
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
