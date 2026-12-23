//! The stubs of the `IEventService` calls ([MS-EVEN6] 3.1.4).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

use crate::event::EventDescriptor;
use crate::variant::{EvtRpcVariantList, Variant};

/// `IEventService` v1.0, on a dynamic TCP endpoint.
pub const EVENT_SERVICE: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xF6BE_AFF7,
        0x1E19,
        0x4FBB,
        [0x9F, 0x8F, 0xB8, 0x9E, 0x20, 0x18, 0x33, 0x7C],
    ),
    1,
    0,
);

pub const OPNUM_REGISTER_REMOTE_SUBSCRIPTION: u16 = 0;
pub const OPNUM_REMOTE_SUBSCRIPTION_NEXT: u16 = 2;
pub const OPNUM_REGISTER_CONTROLLABLE_OPERATION: u16 = 4;
pub const OPNUM_REGISTER_LOG_QUERY: u16 = 5;
pub const OPNUM_CLEAR_LOG: u16 = 6;
pub const OPNUM_EXPORT_LOG: u16 = 7;
pub const OPNUM_MESSAGE_RENDER: u16 = 9;
pub const OPNUM_MESSAGE_RENDER_DEFAULT: u16 = 10;
pub const OPNUM_QUERY_NEXT: u16 = 11;
pub const OPNUM_QUERY_SEEK: u16 = 12;
pub const OPNUM_CLOSE: u16 = 13;
pub const OPNUM_CANCEL: u16 = 14;
pub const OPNUM_OPEN_LOG_HANDLE: u16 = 17;
pub const OPNUM_GET_LOG_FILE_INFO: u16 = 18;
pub const OPNUM_GET_CHANNEL_LIST: u16 = 19;
pub const OPNUM_GET_CHANNEL_CONFIG: u16 = 20;
pub const OPNUM_GET_PUBLISHER_LIST: u16 = 22;
pub const OPNUM_GET_PUBLISHER_METADATA: u16 = 24;
pub const OPNUM_GET_PUBLISHER_RESOURCE_METADATA: u16 = 25;
pub const OPNUM_GET_CLASSIC_LOG_DISPLAY_NAME: u16 = 28;

/// The most records that a call returns.
pub const MAX_RECORDS: u32 = 1024;
/// The largest message, in bytes.
pub const MAX_MESSAGE: u32 = 2 * 1024 * 1024;

/// How a query or an export reads its log, and from which end.
pub mod query_flags {
    /// The path is the name of a channel.
    pub const CHANNEL_PATH: u32 = 0x0001;
    /// The path is that of an exported log, on the server.
    pub const FILE_PATH: u32 = 0x0002;
    pub const OLDEST_FIRST: u32 = 0x0100;
    pub const NEWEST_FIRST: u32 = 0x0200;
    /// A structured query works when some of its channels cannot be read.
    pub const TOLERATE_QUERY_ERRORS: u32 = 0x1000;
}

/// Where a subscription starts.
pub mod subscribe_flags {
    pub const FUTURE_EVENTS: u32 = 0x0001;
    pub const OLDEST_RECORD: u32 = 0x0002;
    pub const AFTER_BOOKMARK: u32 = 0x0003;
    pub const TOLERATE_QUERY_ERRORS: u32 = 0x1000;
    /// A bookmark that is not found is an error.
    pub const STRICT: u32 = 0x0001_0000;
    /// The client asks for the events. [`register_subscription_stub`](super::register_subscription_stub) adds it.
    pub const PULL: u32 = 0x1000_0000;
}

/// What the position of a seek is relative to.
pub mod seek_flags {
    pub const FIRST: u32 = 1;
    pub const LAST: u32 = 2;
    pub const CURRENT: u32 = 3;
    pub const BOOKMARK: u32 = 4;
    /// A position outside of the results is an error.
    pub const STRICT: u32 = 0x0001_0000;
}

/// The properties of a log, for `EvtRpcGetLogFileInfo`.
pub mod log_property {
    pub const CREATION_TIME: u32 = 0;
    pub const LAST_ACCESS_TIME: u32 = 1;
    pub const LAST_WRITE_TIME: u32 = 2;
    pub const FILE_SIZE: u32 = 3;
    pub const ATTRIBUTES: u32 = 4;
    pub const RECORD_COUNT: u32 = 5;
    pub const OLDEST_RECORD_NUMBER: u32 = 6;
    pub const FULL: u32 = 7;
}

/// The kinds of properties of a publisher, for `EvtRpcGetPublisherResourceMetadata`.
pub mod publisher_property {
    pub const HELP_LINK: u32 = 0x04;
    pub const MESSAGE_ID: u32 = 0x05;
    pub const LEVELS: u32 = 0x0C;
    pub const TASKS: u32 = 0x10;
    pub const OPCODES: u32 = 0x15;
    pub const KEYWORDS: u32 = 0x19;
}

/// What `EvtRpcMessageRender` returns.
pub mod message_flags {
    /// The message of the event, with its values.
    pub const EVENT: u32 = 1;
    pub const LEVEL: u32 = 2;
    pub const TASK: u32 = 3;
    pub const OPCODE: u32 = 4;
    pub const KEYWORD: u32 = 5;
    pub const CHANNEL: u32 = 6;
    pub const PROVIDER: u32 = 7;
    /// The message of a number, not of an event.
    pub const ID: u32 = 8;
}

/// The Win32 errors of the methods.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const FILE_NOT_FOUND: u32 = 2;
    pub const ACCESS_DENIED: u32 = 5;
    pub const FILE_EXISTS: u32 = 80;
    pub const INVALID_PARAMETER: u32 = 87;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    /// The end of the results.
    pub const NO_MORE_ITEMS: u32 = 259;
    pub const NOT_FOUND: u32 = 1168;
    pub const TIMEOUT: u32 = 1460;
    pub const INVALID_CHANNEL_PATH: u32 = 15000;
    pub const INVALID_QUERY: u32 = 15001;
    pub const PUBLISHER_METADATA_NOT_FOUND: u32 = 15002;
    pub const CHANNEL_NOT_FOUND: u32 = 15007;
    pub const MESSAGE_NOT_FOUND: u32 = 15027;
    pub const MESSAGE_ID_NOT_FOUND: u32 = 15028;
}

ndr_struct! {
    /// `RpcInfo`: more about an error, such as where a query is wrong.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RpcInfo {
        pub error: u32,
        pub sub_error: u32,
        pub sub_error_param: u32,
    }
}

ndr_struct! {
    /// `EvtRpcQueryChannelInfo`: whether a channel of a query can be read.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct QueryChannelInfo {
        pub name: Option<WideString>,
        pub status: u32,
    }
}

/// `EvtRpcRegisterLogQuery` request: `query` is an XPath of `path`, or a structured query (`path` may then be `None`).
pub fn register_log_query_stub(
    syntax: NdrSyntax,
    path: Option<&str>,
    query: &str,
    flags: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&path.map(WideString::from))?;
    e.write_value(&WideString::from(query))?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// `EvtRpcRegisterRemoteSubscription` request, for a subscription that the client pulls the events of.
pub fn register_subscription_stub(
    syntax: NdrSyntax,
    channel: Option<&str>,
    query: &str,
    bookmark: Option<&str>,
    flags: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&channel.map(WideString::from))?;
    e.write_value(&WideString::from(query))?;
    e.write_value(&bookmark.map(WideString::from))?;
    e.write_value(&(flags | subscribe_flags::PULL))?;
    Ok(e.into_inner())
}

/// `EvtRpcRegisterLogQuery` and `EvtRpcRegisterRemoteSubscription` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterResponse {
    /// The query or subscription.
    pub handle: ContextHandle,
    /// What cancels it.
    pub control: ContextHandle,
    pub channels: Vec<QueryChannelInfo>,
    pub info: RpcInfo,
    pub status: u32,
}

impl RegisterResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let handle = d.read_value()?;
        let control = d.read_value()?;
        let _count: u32 = d.read_value()?;
        let channels: Option<Vec<QueryChannelInfo>> = d.read_value()?;
        Ok(Self {
            handle,
            control,
            channels: channels.unwrap_or_default(),
            info: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// `EvtRpcQueryNext` and `EvtRpcRemoteSubscriptionNext` request: at most `count` records ([`MAX_RECORDS`]), waited for
/// during `timeout` milliseconds.
pub fn next_stub(syntax: NdrSyntax, handle: &ContextHandle, count: u32, timeout: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&count)?;
    e.write_value(&timeout)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// An event of a result set ([MS-EVEN6] 2.2.17).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventRecord {
    /// The event, for [`parse_binxml`](crate::parse_binxml).
    pub binxml: Vec<u8>,
    /// The subqueries of a structured query that select the event; one without an identifier is 0xFFFFFFFF.
    pub subquery_ids: Vec<u32>,
    /// The channel of the event, among those of the query.
    pub channel: u32,
    /// Where the query is in each of its channels, after this event.
    pub record_numbers: Vec<u64>,
}

impl EventRecord {
    /// Reads one event of a result buffer.
    pub fn parse(bytes: &[u8]) -> DecodeResult<Self> {
        const CTX: &str = "EventRecord";
        let at = |offset: u32| {
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            let bytes = bytes.get(offset..);
            bytes.map(ReadCursor::new).ok_or_else(|| {
                DecodeError::invalid_field(
                    CTX,
                    "offset",
                    format!("{offset} in {} bytes", bytes.map_or(0, <[u8]>::len)),
                )
            })
        };
        let mut header = at(0)?;
        let _total_size = header.read_u32()?;
        let _header_size = header.read_u32()?;
        let mut event = at(header.read_u32()?)?;
        let bookmark_offset = header.read_u32()?;
        let binxml_size = usize::try_from(event.read_u32()?).unwrap_or(usize::MAX);
        let binxml = event.read_slice(binxml_size)?.to_vec();
        let subqueries = usize::try_from(event.read_u32()?).unwrap_or(usize::MAX);
        let mut ids = ReadCursor::new(event.read_slice(subqueries.saturating_mul(4))?);
        let mut subquery_ids = Vec::with_capacity(subqueries);
        while !ids.is_empty() {
            subquery_ids.push(ids.read_u32()?);
        }

        let mut bookmark = at(bookmark_offset)?;
        let _bookmark_size = bookmark.read_u32()?;
        let _header_size = bookmark.read_u32()?;
        let channels = usize::try_from(bookmark.read_u32()?).unwrap_or(usize::MAX);
        let channel = bookmark.read_u32()?;
        let _backwards = bookmark.read_u32()?;
        let numbers_offset = bookmark.read_u32()?;
        let mut numbers = at(bookmark_offset.saturating_add(numbers_offset))?;
        let mut numbers = ReadCursor::new(numbers.read_slice(channels.saturating_mul(8))?);
        let mut record_numbers = Vec::with_capacity(channels);
        while !numbers.is_empty() {
            record_numbers.push(numbers.read_u64()?);
        }
        Ok(Self {
            binxml,
            subquery_ids,
            channel,
            record_numbers,
        })
    }
}

/// `EvtRpcQueryNext` and `EvtRpcRemoteSubscriptionNext` response: the events and the status. A failed call has none.
pub fn next_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<EventRecord>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let count: u32 = d.read_value()?;
    let offsets: Option<Vec<u32>> = d.read_value()?;
    let sizes: Option<Vec<u32>> = d.read_value()?;
    let _size: u32 = d.read_value()?;
    let buffer: Option<Vec<u8>> = d.read_value()?;
    let status = d.read_value()?;
    let mut records = Vec::new();
    if status == error::SUCCESS {
        let (offsets, sizes, buffer) = (
            offsets.unwrap_or_default(),
            sizes.unwrap_or_default(),
            buffer.unwrap_or_default(),
        );
        if usize::try_from(count).ok() != Some(offsets.len()) || offsets.len() != sizes.len() {
            let reason = format!("{count} records, {} offsets and {} sizes", offsets.len(), sizes.len());
            return Err(DecodeError::invalid_field("ResultSet", "count", reason));
        }
        let mut total = 0;
        for (&offset, &size) in offsets.iter().zip(&sizes) {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let len = usize::try_from(size).unwrap_or(usize::MAX);
            let record = buffer.get(start..start.saturating_add(len)).ok_or_else(|| {
                DecodeError::invalid_field("ResultSet", "offset", format!("{offset} and {size} bytes"))
            })?;
            // Records that overlap would copy the buffer many times.
            total += len;
            if total > buffer.len() {
                return Err(DecodeError::invalid_field("ResultSet", "size", "more than the buffer"));
            }
            records.push(EventRecord::parse(record)?);
        }
    }
    Ok((records, status))
}

/// `EvtRpcQuerySeek` request.
pub fn query_seek_stub(
    syntax: NdrSyntax,
    query: &ContextHandle,
    position: i64,
    bookmark: Option<&str>,
    flags: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(query)?;
    e.write_value(&position)?;
    e.write_value(&bookmark.map(WideString::from))?;
    e.write_value(&0u32)?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// The response of `EvtRpcQuerySeek`, `EvtRpcClearLog` and `EvtRpcExportLog`.
pub fn info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(RpcInfo, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `EvtRpcRegisterControllableOperation` response: the control handle that `EvtRpcClearLog` and `EvtRpcExportLog` need,
/// and the Win32 error. The request is empty.
pub fn control_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// The path of a file that the server makes: it would take an empty one for none, and stop reading at a null character.
fn new_file(path: &str) -> EncodeResult<WideString> {
    if path.is_empty() || path.contains('\0') {
        return Err(EncodeError::invalid_field(
            "BackupPath",
            "path",
            "is empty or has a null character".to_owned(),
        ));
    }
    Ok(WideString::from(path))
}

/// `EvtRpcClearLog` request. `backup` is the path of a file that the server makes of the channel first, and which must
/// not exist. An empty one, which the server would take for none, is refused here.
pub fn clear_log_stub(
    syntax: NdrSyntax,
    control: &ContextHandle,
    channel: &str,
    backup: Option<&str>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(control)?;
    e.write_value(&WideString::from(channel))?;
    e.write_value(&backup.map(new_file).transpose()?)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `EvtRpcExportLog` request: the events of `path` that `query` selects, for the new file `backup` of the server.
/// `flags` are [`query_flags`] without an order; `path` may be `None` when a structured query names the logs.
pub fn export_log_stub(
    syntax: NdrSyntax,
    control: &ContextHandle,
    path: Option<&str>,
    query: &str,
    backup: &str,
    flags: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(control)?;
    e.write_value(&path.map(WideString::from))?;
    e.write_value(&WideString::from(query))?;
    e.write_value(&new_file(backup)?)?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// The request of a method that takes a handle (`EvtRpcClose`, `EvtRpcCancel`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// `EvtRpcClose` response.
pub fn close_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `EvtRpcCancel` response.
pub fn status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    NdrDecoder::new(syntax, stub).read_value()
}

/// `EvtRpcOpenLogHandle` request: `flags` is [`query_flags::CHANNEL_PATH`] or [`query_flags::FILE_PATH`].
pub fn open_log_stub(syntax: NdrSyntax, path: &str, flags: u32) -> EncodeResult<Vec<u8>> {
    name_stub(syntax, path, flags)
}

/// `EvtRpcOpenLogHandle` response.
pub fn open_log_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, RpcInfo, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// The buffer that a property of a log takes.
const LOG_PROPERTY_SIZE: u32 = 16;

/// `EvtRpcGetLogFileInfo` request for a [`log_property`].
pub fn log_info_stub(syntax: NdrSyntax, log: &ContextHandle, property: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(log)?;
    e.write_value(&property)?;
    e.write_value(&LOG_PROPERTY_SIZE)?;
    Ok(e.into_inner())
}

/// `EvtRpcGetLogFileInfo` response: the value (`None` when the call failed) and the status.
pub fn log_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<u64>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Vec<u8> = d.read_value()?;
    let _size: u32 = d.read_value()?;
    let status = d.read_value()?;
    if status != error::SUCCESS {
        return Ok((None, status));
    }
    let mut value = ReadCursor::new(&buffer);
    let bits = value.read_u64()?;
    let _count = value.read_u32()?;
    let bits = match value.read_u32()? {
        // The rest is not set.
        0x08 | 0x0D => bits & 0xFFFF_FFFF,
        0x0A | 0x11 => bits,
        kind => {
            let reason = format!("unknown type {kind:#x}");
            return Err(DecodeError::invalid_field("BinXmlVariant", "type", reason));
        }
    };
    Ok((Some(bits), status))
}

/// `EvtRpcGetChannelList` and `EvtRpcGetPublisherList` request.
pub fn list_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `EvtRpcGetChannelList` and `EvtRpcGetPublisherList` response: the names and the status.
pub fn list_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _count: u32 = d.read_value()?;
    let names: Option<Vec<Option<WideString>>> = d.read_value()?;
    let names = names.unwrap_or_default().into_iter().flatten().map(|n| n.0);
    Ok((names.collect(), d.read_value()?))
}

fn name_stub(syntax: NdrSyntax, name: &str, flags: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(name))?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// `EvtRpcGetChannelConfig` request.
pub fn channel_config_stub(syntax: NdrSyntax, channel: &str) -> EncodeResult<Vec<u8>> {
    name_stub(syntax, channel, 0)
}

/// `EvtRpcGetChannelConfig` and `EvtRpcGetPublisherResourceMetadata` response: the properties, by their index in
/// [MS-EVEN6], and the status.
pub fn properties_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<Variant>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let properties: EvtRpcVariantList = d.read_value()?;
    Ok((properties.into(), d.read_value()?))
}

/// `EvtRpcGetPublisherMetadata` request: `locale` is the language of the messages. With 0, Windows
/// does not render any.
pub fn publisher_metadata_stub(syntax: NdrSyntax, publisher: &str, locale: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&Some(WideString::from(publisher)))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&locale)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `EvtRpcGetPublisherMetadata` response: the properties, the publisher and the status.
pub fn publisher_metadata_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<Variant>, ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let properties: EvtRpcVariantList = d.read_value()?;
    Ok((properties.into(), d.read_value()?, d.read_value()?))
}

/// `EvtRpcGetPublisherResourceMetadata` request for a [`publisher_property`].
pub fn publisher_resource_stub(syntax: NdrSyntax, publisher: &ContextHandle, property: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(publisher)?;
    e.write_value(&property)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// What a message is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageRequest<'a> {
    pub event: EventDescriptor,
    /// Only with [`message_flags::ID`].
    pub message_id: Option<u32>,
    /// What replaces `%1`, `%2`...
    pub values: &'a [Variant],
    /// One of [`message_flags`].
    pub flags: u32,
}

/// `EvtRpcMessageRender` request, or `EvtRpcMessageRenderDefault` without a publisher, for a message of at most
/// `max_size` bytes ([`MAX_MESSAGE`]).
pub fn message_render_stub(
    syntax: NdrSyntax,
    publisher: Option<&ContextHandle>,
    request: &MessageRequest<'_>,
    max_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    if let Some(publisher) = publisher {
        e.write_value(publisher)?;
    }
    let event = request.event.to_bytes();
    e.write_value(&16u32)?;
    e.write_value(&event.to_vec())?;
    // As Windows does. It refuses 0 here: a request has an event or a message, not both.
    e.write_value(&request.message_id.unwrap_or(u32::MAX))?;
    e.write_value(&EvtRpcVariantList::from(request.values))?;
    e.write_value(&request.flags)?;
    e.write_value(&max_size)?;
    Ok(e.into_inner())
}

/// `EvtRpcMessageRender` and `EvtRpcMessageRenderDefault` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageResponse {
    pub message: String,
    /// The bytes that the message takes, when the request allowed too few
    /// ([`INSUFFICIENT_BUFFER`](error::INSUFFICIENT_BUFFER)).
    pub needed: u32,
    pub info: RpcInfo,
    pub status: u32,
}

impl MessageResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _size: u32 = d.read_value()?;
        let needed = d.read_value()?;
        let bytes: Option<Vec<u8>> = d.read_value()?;
        let bytes = bytes.unwrap_or_default();
        let units: Vec<u16> = bytes.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        Ok(Self {
            message: String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned(),
            needed,
            info: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// `EvtRpcGetClassicLogDisplayName` request.
pub fn display_name_stub(syntax: NdrSyntax, log: &str, locale: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(log))?;
    e.write_value(&locale)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `EvtRpcGetClassicLogDisplayName` response.
pub fn display_name_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let name: Option<WideString> = d.read_value()?;
    Ok((name.map(|n| n.0), d.read_value()?))
}
