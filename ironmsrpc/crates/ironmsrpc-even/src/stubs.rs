//! The stubs of the eventlog methods this crate implements ([MS-EVEN] 3.1.4).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, RpcSid, RpcUnicodeString, ndr_struct,
};
use ironmsrpc_pdu::SyntaxId;

/// `eventlog` v0.0.
pub const EVENTLOG: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x8227_3FDC,
        0xE32A,
        0x18C3,
        [0x3F, 0x78, 0x82, 0x79, 0x29, 0xDC, 0x23, 0xEA],
    ),
    0,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "eventlog";

pub const OPNUM_CLEAR_ELFW: u16 = 0;
pub const OPNUM_CLOSE_EL: u16 = 2;
pub const OPNUM_NUMBER_OF_RECORDS: u16 = 4;
pub const OPNUM_OLDEST_RECORD: u16 = 5;
pub const OPNUM_OPEN_ELW: u16 = 7;
pub const OPNUM_READ_ELW: u16 = 10;
pub const OPNUM_DEREGISTER_EVENT_SOURCE: u16 = 3;
pub const OPNUM_REGISTER_EVENT_SOURCE_W: u16 = 8;
pub const OPNUM_REPORT_EVENT_W: u16 = 11;
pub const OPNUM_GET_LOG_INFORMATION: u16 = 22;

/// `ReadFlags` of `ElfrReadELW`: one of the first two, with one of the last two.
pub mod read_flags {
    pub const SEQUENTIAL: u32 = 0x0001;
    pub const SEEK: u32 = 0x0002;
    pub const FORWARDS: u32 = 0x0004;
    pub const BACKWARDS: u32 = 0x0008;
}

/// `EventType` values.
pub mod event_type {
    pub const SUCCESS: u16 = 0x0000;
    pub const ERROR: u16 = 0x0001;
    pub const WARNING: u16 = 0x0002;
    pub const INFORMATION: u16 = 0x0004;
    pub const AUDIT_SUCCESS: u16 = 0x0008;
    pub const AUDIT_FAILURE: u16 = 0x0010;
}

/// NTSTATUS values the methods return.
pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const END_OF_FILE: u32 = 0xC000_0011;
    pub const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
}

/// The most bytes one read asks for.
pub const MAX_READ: u32 = 0x7_FFFF;

ndr_struct! {
    /// An `RPC_UNICODE_STRING` with room for a terminator: Windows answers `STATUS_INVALID_PARAMETER` to a log
    /// name whose `MaximumLength` equals its `Length`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct LogName {
        length: u16,
        maximum_length: u16,
        buffer: Option<ConformantVaryingArray<u16>>,
    }
}

impl LogName {
    fn new(name: &str) -> EncodeResult<Self> {
        let units: Vec<u16> = name.encode_utf16().collect();
        // With its terminator, a counted string takes 65534 bytes at most.
        let maximum_length = u16::try_from((units.len() + 1) * 2)
            .map_err(|_| EncodeError::invalid_field("RPC_UNICODE_STRING", "Length", "longer than 32766 characters"))?;
        Ok(Self {
            length: maximum_length - 2,
            maximum_length,
            buffer: Some(ConformantVaryingArray {
                max_count: units.len() + 1,
                offset: 0,
                items: units,
            }),
        })
    }
}

/// `ElfrOpenELW` request for the log `name` (`Application`, `System`, `Security`, ...).
pub fn open_elw_stub(syntax: NdrSyntax, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<u16>)?;
    e.write_value(&LogName::new(name)?)?;
    e.write_value(&RpcUnicodeString(None))?;
    e.write_value(&1u32)?;
    e.write_value(&1u32)?;
    Ok(e.into_inner())
}

/// The NT object path of a file of the server that has a full path: `C:\x` is `\??\C:\x`, and `\\server\share\x`
/// is `\??\UNC\server\share\x`. One that begins with `\??\` stays as it is.
fn object_path(path: &str) -> EncodeResult<String> {
    let refused = |reason: &str| {
        Err(EncodeError::invalid_field(
            "ElfrClearELFW",
            "BackupFileName",
            reason.to_owned(),
        ))
    };
    if path.contains('\0') {
        return refused("has a null character");
    }
    let has_drive = matches!(path.as_bytes(), [drive, b':', b'\\', _, ..] if drive.is_ascii_alphabetic());
    if has_drive {
        return Ok(format!(r"\??\{path}"));
    }
    match path.strip_prefix(r"\??\").or_else(|| path.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.is_empty() => return Ok(format!(r"\??\{rest}")),
        Some(_) => {}
        None => {
            if let Some(rest) = path
                .strip_prefix(r"\\")
                .filter(|r| !r.is_empty() && !r.starts_with(['.', '\\']))
            {
                return Ok(format!(r"\??\UNC\{rest}"));
            }
        }
    }
    refused("is not the full path of a file")
}

/// `ElfrClearELFW` request. `backup` is the full path of a file that the server makes of the log first, and which must
/// not exist. An empty one, which the server would take for none, is refused here.
pub fn clear_elfw_stub(syntax: NdrSyntax, handle: &ContextHandle, backup: Option<&str>) -> EncodeResult<Vec<u8>> {
    let backup = backup.map(|path| LogName::new(&object_path(path)?)).transpose()?;
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&backup)?;
    Ok(e.into_inner())
}

/// The response of `ElfrClearELFW`: the NTSTATUS.
pub fn status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    NdrDecoder::new(syntax, stub).read_value()
}

/// A request whose only parameter is the log handle (`ElfrCloseEL`, `ElfrNumberOfRecords`,
/// `ElfrOldestRecord`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// The response of `ElfrOpenELW` and `ElfrCloseEL`: a handle and the NTSTATUS.
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// The response of `ElfrNumberOfRecords` and `ElfrOldestRecord`: a number and the NTSTATUS.
pub fn number_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `ElfrReadELW` request.
pub fn read_elw_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    flags: u32,
    record_offset: u32,
    bytes_to_read: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&flags)?;
    e.write_value(&record_offset)?;
    e.write_value(&bytes_to_read.min(MAX_READ))?;
    Ok(e.into_inner())
}

/// `ElfrReadELW` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResponse {
    pub records: Vec<EventLogRecord>,
    /// With `STATUS_BUFFER_TOO_SMALL`, the size of the next record.
    pub min_bytes_needed: u32,
    pub status: u32,
}

impl ReadResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let buffer: Vec<u8> = d.read_value()?;
        let read: u32 = d.read_value()?;
        let min_bytes_needed = d.read_value()?;
        let status = d.read_value()?;
        let records = if status == status::SUCCESS {
            parse_records(buffer.get(..read as usize).unwrap_or(&buffer))?
        } else {
            Vec::new()
        };
        Ok(Self {
            records,
            min_bytes_needed,
            status,
        })
    }
}

/// An `EVENTLOGRECORD` ([MS-EVEN] 2.2.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventLogRecord {
    pub record_number: u32,
    /// Seconds since 1970-01-01 UTC.
    pub time_generated: u32,
    pub time_written: u32,
    /// The full event ID: the event code is its low 16 bits.
    pub event_id: u32,
    /// An [`event_type`].
    pub event_type: u16,
    pub event_category: u16,
    pub source_name: String,
    pub computer_name: String,
    pub user_sid: Option<RpcSid>,
    /// The insertion strings of the message.
    pub strings: Vec<String>,
    pub data: Vec<u8>,
}

impl EventLogRecord {
    /// The event code, as Event Viewer shows it.
    pub fn event_code(&self) -> u16 {
        (self.event_id & 0xFFFF) as u16
    }
}

const SIGNATURE: u32 = 0x654C_664C;
const HEADER: usize = 56;
const CTX: &str = "EVENTLOGRECORD";

fn u16_at(b: &[u8], at: usize) -> DecodeResult<u16> {
    b.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| DecodeError::not_enough_bytes(CTX, b.len(), at + 2))
}

fn u32_at(b: &[u8], at: usize) -> DecodeResult<u32> {
    b.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| DecodeError::not_enough_bytes(CTX, b.len(), at + 4))
}

fn slice(b: &[u8], offset: u32, len: u32) -> DecodeResult<&[u8]> {
    if len == 0 {
        // The offset of nothing means nothing.
        return Ok(&[]);
    }
    let (start, len) = (offset as usize, len as usize);
    let end = start.saturating_add(len);
    b.get(start..end)
        .ok_or_else(|| DecodeError::not_enough_bytes(CTX, b.len(), end))
}

/// Reads null-terminated UTF-16 strings from `b`: `count` of them, or all when `None`, and where they end.
fn strings(b: &[u8], count: Option<usize>) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    let mut units = Vec::new();
    let mut at = 0;
    while count.is_none_or(|n| out.len() < n) {
        let Some(pair) = b.get(at..at + 2) else { break };
        at += 2;
        match u16::from_le_bytes([pair[0], pair[1]]) {
            0 => out.push(String::from_utf16_lossy(&core::mem::take(&mut units))),
            u => units.push(u),
        }
    }
    (out, at)
}

/// Parses one record at the start of `b`.
pub fn parse_record(b: &[u8]) -> DecodeResult<EventLogRecord> {
    if u32_at(b, 4)? != SIGNATURE {
        return Err(DecodeError::invalid_field(
            CTX,
            "Reserved",
            String::from("not the eLfL signature"),
        ));
    }
    let length = u32_at(b, 0)? as usize;
    let b = b
        .get(..length)
        .ok_or_else(|| DecodeError::not_enough_bytes(CTX, b.len(), length))?;
    let names = b.get(HEADER..).unwrap_or_default();
    let (names, _) = strings(names, Some(2));
    let num_strings = u16_at(b, 26)?;
    let string_offset = u32_at(b, 36)? as usize;
    let (insertions, _) = strings(
        b.get(string_offset..).unwrap_or_default(),
        Some(usize::from(num_strings)),
    );
    let sid_length = u32_at(b, 40)?;
    let user_sid = if sid_length == 0 {
        None
    } else {
        RpcSid::from_bytes(slice(b, u32_at(b, 44)?, sid_length)?)
    };
    let data = slice(b, u32_at(b, 52)?, u32_at(b, 48)?)?.to_vec();
    let mut names = names.into_iter();
    Ok(EventLogRecord {
        record_number: u32_at(b, 8)?,
        time_generated: u32_at(b, 12)?,
        time_written: u32_at(b, 16)?,
        event_id: u32_at(b, 20)?,
        event_type: u16_at(b, 24)?,
        event_category: u16_at(b, 28)?,
        source_name: names.next().unwrap_or_default(),
        computer_name: names.next().unwrap_or_default(),
        user_sid,
        strings: insertions,
        data,
    })
}

/// Parses the records of an `ElfrReadELW` buffer.
pub fn parse_records(mut b: &[u8]) -> DecodeResult<Vec<EventLogRecord>> {
    let mut records = Vec::new();
    while b.len() >= HEADER {
        let length = u32_at(b, 0)? as usize;
        if length < HEADER {
            return Err(DecodeError::invalid_field(CTX, "Length", format!("{length}")));
        }
        records.push(parse_record(b)?);
        b = b.get(length..).unwrap_or_default();
    }
    Ok(records)
}

/// Builds a record's bytes, for tests and servers.
pub fn encode_record(record: &EventLogRecord) -> Vec<u8> {
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let mut tail = utf16z(&record.source_name);
    tail.extend(utf16z(&record.computer_name));
    while !(HEADER + tail.len()).is_multiple_of(4) {
        tail.push(0);
    }
    let sid: Vec<u8> = record.user_sid.as_ref().map_or_else(Vec::new, |s| {
        let mut b = vec![s.revision, s.sub_authority_count];
        b.extend(s.identifier_authority);
        b.extend(s.sub_authority.iter().flat_map(|a| a.to_le_bytes()));
        b
    });
    let sid_offset = HEADER + tail.len();
    tail.extend(&sid);
    let string_offset = HEADER + tail.len();
    for s in &record.strings {
        tail.extend(utf16z(s));
    }
    let data_offset = HEADER + tail.len();
    tail.extend(&record.data);
    while !(HEADER + tail.len()).is_multiple_of(4) {
        tail.push(0);
    }
    let length = HEADER + tail.len() + 4;
    let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
    let mut b = Vec::with_capacity(length);
    for v in [
        n(length),
        SIGNATURE,
        record.record_number,
        record.time_generated,
        record.time_written,
        record.event_id,
    ] {
        b.extend(v.to_le_bytes());
    }
    let strings = u16::try_from(record.strings.len()).unwrap_or(u16::MAX);
    for v in [record.event_type, strings, record.event_category, 0] {
        b.extend(v.to_le_bytes());
    }
    for v in [
        0,
        n(string_offset),
        n(sid.len()),
        n(sid_offset),
        n(record.data.len()),
        n(data_offset),
    ] {
        b.extend(v.to_le_bytes());
    }
    b.extend(tail);
    b.extend(n(length).to_le_bytes());
    b
}

/// `ElfrRegisterEventSourceW` request: `source` picks the log (the Application log for a source no log
/// registers).
pub fn register_event_source_stub(syntax: NdrSyntax, source: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<u16>)?;
    e.write_value(&LogName::new(source)?)?;
    e.write_value(&RpcUnicodeString(None))?;
    e.write_value(&1u32)?;
    e.write_value(&1u32)?;
    Ok(e.into_inner())
}

ndr_struct! {
    /// A `PRPC_UNICODE_STRING` element of the `ElfrReportEventW` strings.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct InsertionString {
        string: Option<LogName>,
    }
}

/// An event to write with `ElfrReportEventW`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NewEvent<'a> {
    /// Seconds since 1970-01-01 UTC.
    pub time: u32,
    /// An [`event_type`].
    pub event_type: u16,
    pub event_category: u16,
    pub event_id: u32,
    /// The computer the event comes from.
    pub computer_name: &'a str,
    /// The insertion strings (256 at most).
    pub strings: &'a [&'a str],
    /// Binary data (61440 bytes at most).
    pub data: &'a [u8],
}

/// `ElfrReportEventW` request, without a user SID; asks for the record number and time written.
pub fn report_event_stub(syntax: NdrSyntax, handle: &ContextHandle, event: &NewEvent<'_>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&event.time)?;
    e.write_value(&event.event_type)?;
    e.write_value(&event.event_category)?;
    e.write_value(&event.event_id)?;
    e.write_value(&u16::try_from(event.strings.len()).unwrap_or(u16::MAX))?;
    e.write_value(&u32::try_from(event.data.len()).unwrap_or(u32::MAX))?;
    e.write_value(&LogName::new(event.computer_name)?)?;
    e.write_value(&None::<RpcSid>)?;
    let strings = event
        .strings
        .iter()
        .map(|s| {
            Ok(InsertionString {
                string: Some(LogName::new(s)?),
            })
        })
        .collect::<EncodeResult<Vec<InsertionString>>>()?;
    e.write_value(&(!strings.is_empty()).then_some(strings))?;
    e.write_value(&(!event.data.is_empty()).then(|| event.data.to_vec()))?;
    e.write_value(&0u16)?;
    e.write_value(&Some(0u32))?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// `ElfrReportEventW` response: the record number, the time written and the NTSTATUS.
pub fn report_event_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<u32>, Option<u32>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// `ElfrGetLogInformation` request at level 0 (`EVENTLOG_FULL_INFORMATION`, 4 bytes).
pub fn get_log_information_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&0u32)?;
    e.write_value(&4u32)?;
    Ok(e.into_inner())
}

/// `ElfrGetLogInformation` response: whether the log is full, and the NTSTATUS.
pub fn get_log_information_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(bool, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Vec<u8> = d.read_value()?;
    let _needed: u32 = d.read_value()?;
    let status: u32 = d.read_value()?;
    let full = buffer
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or_default();
    Ok((full != 0, status))
}
