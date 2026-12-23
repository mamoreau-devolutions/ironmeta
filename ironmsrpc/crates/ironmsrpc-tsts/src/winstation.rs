//! The stubs of the legacy interface `IcaApi` ([MS-TSTS] 3.7.4.1): the sessions and processes of a server, and its
//! shutdown. The methods return a `BOOLEAN`, and an NTSTATUS in front.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType,
    RpcUnicodeString, ndr_struct,
};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{Response, message, ntstatus_response, request};
use crate::session::SessionCounter;
use crate::text::{Characters, FileTime, RoomyText, utf16z};

/// `IcaApi` (`winstation_v1_0`).
pub const WINSTATION: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x5CA4_A760,
        0xEBB1,
        0x11CF,
        [0x86, 0x11, 0x00, 0xA0, 0x24, 0x54, 0x20, 0xED],
    ),
    1,
    0,
);
/// The named pipe of [`WINSTATION`].
pub const WINSTATION_PIPE: &str = "Ctx_WinStation_API_service";

/// `IcaApi` opnums.
pub const OPNUM_OPEN_SERVER: u16 = 0;
pub const OPNUM_CLOSE_SERVER: u16 = 1;
pub const OPNUM_SHUTDOWN_SYSTEM: u16 = 15;
pub const OPNUM_TERMINATE_PROCESS: u16 = 37;
pub const OPNUM_GET_ALL_PROCESSES: u16 = 70;

/// The most processes that `RpcWinStationGetAllProcesses_NT6` allows to ask for.
pub const MAX_PROCESSES: u32 = 0x8000;

/// What `RpcWinStationShutdownSystem` does (`WSD_*`).
pub mod shutdown {
    /// Logs off all the sessions.
    pub const LOGOFF: u32 = 0x0000_0001;
    pub const SHUTDOWN: u32 = 0x0000_0002;
    pub const REBOOT: u32 = 0x0000_0004;
    pub const POWER_OFF: u32 = 0x0000_0008;
}

/// `SIZE_T`: 4 bytes in NDR20, 8 in NDR64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SizeT(pub u64);

impl NdrType for SizeT {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for SizeT {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        match e.syntax() {
            // What does not fit is as large as can be: a 32-bit client cannot see more.
            NdrSyntax::Ndr20 => e.write_u32(u32::try_from(self.0).unwrap_or(u32::MAX)),
            NdrSyntax::Ndr64 => e.write_u64(self.0),
        }
        Ok(())
    }
}

impl NdrDecode for SizeT {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self(match d.syntax() {
            NdrSyntax::Ndr20 => d.read_u32()?.into(),
            NdrSyntax::Ndr64 => d.read_u64()?,
        }))
    }
}

/// Declares `TS_SYS_PROCESS_INFORMATION`, which has another string type in each version of the method.
macro_rules! process_information {
    ($(#[$meta:meta])* $name:ident($text:ty)) => {
        ndr_struct! {
            $(#[$meta])*
            ///
            /// The sizes are in bytes, the times in units of 100 ns.
            #[derive(Debug, Clone, PartialEq, Eq, Default)]
            pub struct $name {
                pub next_entry_offset: u32,
                pub number_of_threads: u32,
                pub spare: [i64; 3],
                /// A FILETIME.
                pub create_time: i64,
                pub user_time: i64,
                pub kernel_time: i64,
                /// Windows counts the NUL that ends it: see [`name`](ProcessInformation::name).
                pub image_name: $text,
                pub base_priority: i32,
                pub process_id: u32,
                pub parent_process_id: u32,
                pub handle_count: u32,
                pub session_id: i32,
                pub spare_ul3: u32,
                pub peak_virtual_size: SizeT,
                pub virtual_size: SizeT,
                pub page_fault_count: u32,
                pub peak_working_set_size: u32,
                pub working_set_size: u32,
                pub quota_peak_paged_pool_usage: SizeT,
                pub quota_paged_pool_usage: SizeT,
                pub quota_peak_non_paged_pool_usage: SizeT,
                pub quota_non_paged_pool_usage: SizeT,
                pub pagefile_usage: SizeT,
                pub peak_pagefile_usage: SizeT,
                pub private_page_count: SizeT,
            }
        }
    };
}

process_information! {
    /// `TS_SYS_PROCESS_INFORMATION_NT6`: what a process is and uses.
    ProcessInformation(RpcUnicodeString)
}

process_information! {
    /// `TS_SYS_PROCESS_INFORMATION`, of the older `RpcWinStationGetAllProcesses`.
    LegacyProcessInformation(LegacyName)
}

/// Copies the members of the one form to the other, but for the name.
macro_rules! convert_process {
    ($from:ident => $to:ident, $name:expr) => {
        impl From<$from> for $to {
            fn from(process: $from) -> Self {
                Self {
                    image_name: $name(process.image_name),
                    next_entry_offset: process.next_entry_offset,
                    number_of_threads: process.number_of_threads,
                    spare: process.spare,
                    create_time: process.create_time,
                    user_time: process.user_time,
                    kernel_time: process.kernel_time,
                    base_priority: process.base_priority,
                    process_id: process.process_id,
                    parent_process_id: process.parent_process_id,
                    handle_count: process.handle_count,
                    session_id: process.session_id,
                    spare_ul3: process.spare_ul3,
                    peak_virtual_size: process.peak_virtual_size,
                    virtual_size: process.virtual_size,
                    page_fault_count: process.page_fault_count,
                    peak_working_set_size: process.peak_working_set_size,
                    working_set_size: process.working_set_size,
                    quota_peak_paged_pool_usage: process.quota_peak_paged_pool_usage,
                    quota_paged_pool_usage: process.quota_paged_pool_usage,
                    quota_peak_non_paged_pool_usage: process.quota_peak_non_paged_pool_usage,
                    quota_non_paged_pool_usage: process.quota_non_paged_pool_usage,
                    pagefile_usage: process.pagefile_usage,
                    peak_pagefile_usage: process.peak_pagefile_usage,
                    private_page_count: process.private_page_count,
                }
            }
        }
    };
}

convert_process!(LegacyProcessInformation => ProcessInformation, |name: LegacyName| RpcUnicodeString(name.text));
convert_process!(ProcessInformation => LegacyProcessInformation, |name: RpcUnicodeString| LegacyName::new(
    name.0.as_deref()
));

/// `TS_UNICODE_STRING`: its lengths are in bytes, but its IDL takes them as numbers of characters
/// (`size_is(MaximumLength), length_is(Length)`, where `NT6_TS_UNICODE_STRING` divides by 2). The array thus has
/// twice the characters of the text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LegacyName {
    length: u16,
    maximum_length: u16,
    text: Option<String>,
}

impl LegacyName {
    pub fn new(text: Option<&str>) -> Self {
        // One that is too long is cut when it is written.
        let length = text.map_or(0, |text| {
            u16::try_from(text.trim_end_matches('\0').encode_utf16().count() * 2 + 2).unwrap_or(u16::MAX - 1)
        });
        Self {
            length,
            maximum_length: length,
            text: text.map(|text| text.trim_end_matches('\0').to_owned()),
        }
    }

    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }
}

impl NdrType for LegacyName {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for LegacyName {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.align(e.syntax().pointer_size());
        e.write_u16(self.length);
        e.write_u16(self.maximum_length);
        e.write_pointer(self.text.is_some());
        Ok(())
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let Some(text) = &self.text else {
            return Ok(());
        };
        let mut items: Vec<u16> = text.encode_utf16().collect();
        items.resize(self.length.into(), 0);
        e.write_value(&ConformantVaryingArray {
            max_count: self.maximum_length.into(),
            offset: 0,
            items,
        })
    }
}

impl NdrDecode for LegacyName {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        d.align(d.syntax().pointer_size())?;
        let (length, maximum_length) = (d.read_u16()?, d.read_u16()?);
        let text = (d.read_pointer()? != 0).then(String::new);
        Ok(Self {
            length,
            maximum_length,
            text,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let Some(text) = &mut self.text else {
            return Ok(());
        };
        let array: ConformantVaryingArray<u16> = d.read_value()?;
        if array.max_count != usize::from(self.maximum_length) || array.items.len() != usize::from(self.length) {
            return Err(DecodeError::invalid_field(
                "TS_UNICODE_STRING",
                "length",
                "not that of its array",
            ));
        }
        // What follows the text is whatever the server had there. Without a NUL, the length tells where it ends.
        *text = if array.items.contains(&0) {
            utf16z(&array.items)
        } else {
            utf16z(array.items.get(..array.items.len() / 2).unwrap_or_default())
        };
        Ok(())
    }
}

impl ProcessInformation {
    /// The name of its image, without a path; `None` for the idle process.
    pub fn name(&self) -> Option<&str> {
        self.image_name.0.as_deref().map(|name| name.trim_end_matches('\0'))
    }
}

ndr_struct! {
    /// `TS_ALL_PROCESSES_INFO_NT6`: a process of the server, with its user.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServerProcess {
        pub information: Option<ProcessInformation>,
        pub sid_size: u32,
        /// The SID of its user in its binary form, to look up through the LSA.
        pub sid: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// `TS_ALL_PROCESSES_INFO`, of the older `RpcWinStationGetAllProcesses`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LegacyServerProcess {
        pub information: Option<LegacyProcessInformation>,
        pub sid_size: u32,
        pub sid: Option<Vec<u8>>,
    }
}

impl From<LegacyServerProcess> for ServerProcess {
    fn from(process: LegacyServerProcess) -> Self {
        Self {
            information: process.information.map(Into::into),
            sid_size: process.sid_size,
            sid: process.sid,
        }
    }
}

impl From<ServerProcess> for LegacyServerProcess {
    fn from(process: ServerProcess) -> Self {
        Self {
            information: process.information.map(Into::into),
            sid_size: process.sid_size,
            sid: process.sid,
        }
    }
}

/// `RpcWinStationOpenServer` request: no parameter.
pub fn open_server_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    Ok(NdrEncoder::new(syntax).into_inner())
}

/// `RpcWinStationOpenServer` response: the NTSTATUS, the handle and whether it succeeded.
pub fn open_server_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, ContextHandle, bool)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// A request with the handle to the server and two numbers: `RpcWinStationShutdownSystem` (the session of the
/// caller, and the [`shutdown`] flags), `RpcWinStationTerminateProcess` (the process ID and the exit code) and
/// `RpcWinStationGetAllProcesses_NT6` (the level, 0, and the most processes).
pub fn server_stub(syntax: NdrSyntax, server: &ContextHandle, first: u32, second: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(server)?;
    e.write_value(&first)?;
    e.write_value(&second)?;
    Ok(e.into_inner())
}

/// The response of the methods that return nothing else: the NTSTATUS and whether it succeeded.
pub fn boolean_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, bool)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `RpcWinStationGetAllProcesses_NT6` response: the NTSTATUS, the processes and whether it succeeded.
pub fn get_all_processes_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, Vec<ServerProcess>, bool)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let status = d.read_value()?;
    let _count: u32 = d.read_value()?;
    let processes: Option<Vec<ServerProcess>> = d.read_value()?;
    Ok((status, processes.unwrap_or_default(), d.read_value()?))
}

/// The session of the caller (`LOGONID_CURRENT`), wherever a session ID is expected.
pub const CURRENT_SESSION: i32 = -1;

/// The NTSTATUS values that these methods give a meaning.
pub mod ntstatus {
    pub const SUCCESS: u32 = 0;
    /// `RpcWinStationEnumerate` has no more sessions. It comes with TRUE.
    pub const NO_MORE_ENTRIES: u32 = 0x8000_001A;
    pub const UNSUCCESSFUL: u32 = 0xC000_0001;
    pub const INVALID_INFO_CLASS: u32 = 0xC000_0003;
    pub const INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
    pub const INVALID_PARAMETER: u32 = 0xC000_000D;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    pub const WINSTATION_NAME_INVALID: u32 = 0xC00A_0001;
    pub const WINSTATION_NOT_FOUND: u32 = 0xC00A_0015;
    pub const WINSTATION_NAME_COLLISION: u32 = 0xC00A_0016;
    pub const SHADOW_NOT_RUNNING: u32 = 0xC00A_0036;
}

ntstatus_response! {
    /// The response of a method that returns nothing else.
    WinStationResponse {}
}

ntstatus_response! {
    /// The response of a method that returns a number.
    WinStationNumberResponse {
        pub value: u32,
    }
}

request! {
    WINSTATION, OPNUM_OPEN_SERVER, "RpcWinStationOpenServer" => WinStationOpenServerResponse;
    WinStationOpenServerRequest {}
}

ntstatus_response! {
    /// `RpcWinStationOpenServer` response.
    WinStationOpenServerResponse {
        pub server: ContextHandle,
    }
}

request! {
    WINSTATION, OPNUM_CLOSE_SERVER, "RpcWinStationCloseServer" => WinStationResponse;
    WinStationCloseServerRequest {
        pub server: ContextHandle,
    }
}

request! {
    WINSTATION, 2, "RpcIcaServerPing" => WinStationResponse;
    /// Windows Vista and later do not support it.
    IcaServerPingRequest {
        pub server: ContextHandle,
    }
}

request! {
    WINSTATION, 3, "RpcWinStationEnumerate" => WinStationEnumerateResponse;
    WinStationEnumerateRequest {
        pub server: ContextHandle,
        /// The most sessions to return.
        pub entries: u32,
        /// The room for them: [`SessionId`](crate::SessionId) structures.
        pub sessions: Option<Vec<u8>>,
        count byte_count => sessions,
        /// 0 for the first call, then the one of the last response.
        pub index: u32,
    }
}

ntstatus_response! {
    /// `RpcWinStationEnumerate` response. After the last sessions the status is [`ntstatus::NO_MORE_ENTRIES`].
    WinStationEnumerateResponse {
        /// The sessions in the buffer.
        pub entries: u32,
        pub sessions: Option<Vec<u8>>,
        count byte_count => sessions,
        pub index: u32,
    }
}

request! {
    WINSTATION, 4, "RpcWinStationRename" => WinStationResponse;
    WinStationRenameRequest {
        pub server: ContextHandle,
        /// [`Characters::terminated`].
        pub old_name: Characters,
        count old_size => old_name max 256,
        /// [`Characters::terminated`].
        pub new_name: Characters,
        count new_size => new_name max 256,
    }
}

/// The most bytes in the buffer of a query, and the most processes of a request.
pub const MAX_BUFFER: u32 = 0x8000;

request! {
    WINSTATION, 5, "RpcWinStationQueryInformation" => WinStationQueryInformationResponse;
    WinStationQueryInformationRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        /// One of [`information_class`](crate::information_class).
        pub class: u32,
        /// The room for the answer. Some classes read what is in it.
        pub buffer: Option<Vec<u8>>,
        count length => buffer max 0x8000,
    }
}

ntstatus_response! {
    /// `RpcWinStationQueryInformation` response.
    WinStationQueryInformationResponse {
        /// The whole buffer of the request.
        pub buffer: Option<Vec<u8>>,
        /// The bytes of it that the server filled, or needs when it was too small.
        pub return_length: u32,
    }
}

request! {
    WINSTATION, 6, "RpcWinStationSetInformation" => WinStationSetInformationResponse;
    WinStationSetInformationRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        /// One of [`information_class`](crate::information_class).
        pub class: u32,
        pub buffer: Option<Vec<u8>>,
        count length => buffer max 0x8000,
    }
}

ntstatus_response! {
    /// `RpcWinStationSetInformation` response.
    WinStationSetInformationResponse {
        /// The buffer of the request again.
        pub buffer: Option<Vec<u8>>,
    }
}

request! {
    WINSTATION, 7, "RpcWinStationSendMessage" => WinStationNumberResponse;
    /// The value of the response is the button.
    WinStationSendMessageRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        /// [`Characters::in_bytes`].
        pub title: Characters,
        count title_length => title max 1024,
        /// [`Characters::in_bytes`].
        pub message: Characters,
        count message_length => message max 1024,
        /// The `MB_*` buttons and icon of `MessageBox`.
        pub style: u32,
        /// In seconds.
        pub timeout: u32,
        pub do_not_wait: bool,
    }
}

request! {
    WINSTATION, 8, "RpcLogonIdFromWinStationName" => WinStationNumberResponse;
    /// The value of the response is the session ID.
    LogonIdFromWinStationNameRequest {
        pub server: ContextHandle,
        /// [`Characters::terminated`].
        pub name: Characters,
        count name_size => name max 256,
    }
}

request! {
    WINSTATION, 9, "RpcWinStationNameFromLogonId" => WinStationNameFromLogonIdResponse;
    WinStationNameFromLogonIdRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        /// The room for the name, 33 characters at least. The text of the method counts it in bytes and its IDL in
        /// characters: 66 is enough for both.
        pub name: Characters,
        count name_size => name max 256,
    }
}

ntstatus_response! {
    /// `RpcWinStationNameFromLogonId` response.
    WinStationNameFromLogonIdResponse {
        pub name: Characters,
    }
}

request! {
    WINSTATION, 10, "RpcWinStationConnect" => WinStationResponse;
    WinStationConnectRequest {
        pub server: ContextHandle,
        /// The session that becomes active. The text says that its client moves to the target, but in Windows Server
        /// 2025 the client of the target comes to it.
        pub client_session_id: i32,
        /// The same.
        pub connect_session_id: i32,
        /// The session with the client.
        pub target_session_id: i32,
        /// The password of the user of the session, [`Characters::terminated`].
        pub password: Characters,
        count password_size => password max 1024,
        pub wait: bool,
    }
}

request! {
    WINSTATION, 13, "RpcWinStationDisconnect" => WinStationResponse;
    WinStationDisconnectRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        pub wait: bool,
    }
}

request! {
    WINSTATION, 14, "RpcWinStationReset" => WinStationResponse;
    WinStationResetRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        pub wait: bool,
    }
}

request! {
    WINSTATION, OPNUM_SHUTDOWN_SYSTEM, "RpcWinStationShutdownSystem" => WinStationResponse;
    WinStationShutdownSystemRequest {
        pub server: ContextHandle,
        /// The session of the caller.
        pub client_session_id: i32,
        /// Of [`shutdown`].
        pub flags: u32,
    }
}

/// The events of `RpcWinStationWaitSystemEvent` (`WEVENT_*`).
pub mod system_event {
    /// Ends the waiting of a handle.
    pub const NONE: u32 = 0;
    pub const CREATE: u32 = 0x1;
    pub const DELETE: u32 = 0x2;
    pub const RENAME: u32 = 0x4;
    pub const CONNECT: u32 = 0x8;
    pub const DISCONNECT: u32 = 0x10;
    pub const LOGON: u32 = 0x20;
    pub const LOGOFF: u32 = 0x40;
    pub const STATE_CHANGE: u32 = 0x80;
    pub const LICENSE: u32 = 0x100;
    pub const ALL: u32 = 0x7FFF_FFFF;
    /// Releases all the clients that wait.
    pub const FLUSH: u32 = 0x8000_0000;
}

request! {
    WINSTATION, 16, "RpcWinStationWaitSystemEvent" => WinStationNumberResponse;
    /// The value of the response has the events. A handle to the server has one such wait at a time.
    WinStationWaitSystemEventRequest {
        pub server: ContextHandle,
        /// Of [`system_event`].
        pub event_mask: u32,
    }
}

/// The keys to hold with the hot key that ends the control of a session (`KBDSHIFT`, ...).
pub mod hot_key {
    pub const SHIFT: u16 = 1;
    pub const CTRL: u16 = 2;
    pub const ALT: u16 = 4;
}

request! {
    WINSTATION, 17, "RpcWinStationShadow" => WinStationResponse;
    /// Windows Vista and later do not support it: see [`Shadow2Request`](crate::Shadow2Request).
    WinStationShadowRequest {
        pub server: ContextHandle,
        /// The session that sees and controls the other one.
        pub session_id: i32,
        /// `None` for this server. [`Characters::terminated_in_bytes`].
        pub target_server: Option<Characters>,
        count name_size => target_server max 1024,
        pub target_session_id: i32,
        /// The virtual key code of the key that ends it.
        pub hot_key: u8,
        /// Of [`hot_key`].
        pub hot_key_modifiers: u16,
    }
}

request! {
    WINSTATION, 29, "RpcWinStationBreakPoint" => WinStationResponse;
    /// Obsolete: Windows 2000 is the last with it.
    WinStationBreakPointRequest {
        pub server: ContextHandle,
        /// -2 for the service itself.
        pub session_id: i32,
        pub kernel: bool,
    }
}

request! {
    WINSTATION, 30, "RpcWinStationReadRegistry" => WinStationResponse;
    /// Obsolete: Windows Server 2003 is the last with it.
    WinStationReadRegistryRequest {
        pub server: ContextHandle,
    }
}

request! {
    WINSTATION, 34, "OldRpcWinStationEnumerateProcesses" => WinStationEnumerateProcessesResponse;
    /// Only Windows NT 4.0 has it.
    OldWinStationEnumerateProcessesRequest {
        pub server: ContextHandle,
        pub byte_count: u32 = 0..=MAX_BUFFER,
    }
}

request! {
    WINSTATION, 36, "RpcWinStationEnumerateProcesses" => WinStationEnumerateProcessesResponse;
    /// Only Windows NT 4.0 has it.
    WinStationEnumerateProcessesRequest {
        pub server: ContextHandle,
        /// The room for the answer. The server does not tell how much it needs.
        pub byte_count: u32 = 0..=MAX_BUFFER,
    }
}

ntstatus_response! {
    /// The response of both methods that enumerate the processes.
    WinStationEnumerateProcessesResponse {
        /// The structures of the kernel of Windows NT 4.0, which the specification does not lay out.
        pub buffer: Vec<u8>,
    }
}

request! {
    WINSTATION, OPNUM_TERMINATE_PROCESS, "RpcWinStationTerminateProcess" => WinStationResponse;
    WinStationTerminateProcessRequest {
        pub server: ContextHandle,
        pub process_id: u32,
        pub exit_code: u32,
    }
}

request! {
    WINSTATION, 43, "RpcWinStationGetAllProcesses" => WinStationGetAllProcessesResponse;
    WinStationGetAllProcessesRequest {
        pub server: ContextHandle,
        /// 0.
        pub level: u32,
        /// The most processes to return.
        pub process_count: u32 = 0..=MAX_PROCESSES,
    }
}

ntstatus_response! {
    /// `RpcWinStationGetAllProcesses` response.
    WinStationGetAllProcessesResponse {
        count process_count => processes max 0x8000,
        pub processes: Option<Vec<LegacyServerProcess>>,
    }
}

request! {
    WINSTATION, OPNUM_GET_ALL_PROCESSES, "RpcWinStationGetAllProcesses_NT6" => WinStationGetAllProcessesNt6Response;
    WinStationGetAllProcessesNt6Request {
        pub server: ContextHandle,
        /// 0.
        pub level: u32,
        /// The most processes to return.
        pub process_count: u32 = 0..=MAX_PROCESSES,
    }
}

ntstatus_response! {
    /// `RpcWinStationGetAllProcesses_NT6` response.
    WinStationGetAllProcessesNt6Response {
        count process_count => processes max 0x8000,
        pub processes: Option<Vec<ServerProcess>>,
    }
}

request! {
    WINSTATION, 44, "RpcWinStationGetProcessSid" => WinStationGetProcessSidResponse;
    WinStationGetProcessSidRequest {
        pub server: ContextHandle,
        pub process_id: u32,
        /// The `create_time` of the process: its ID alone may be that of a newer one.
        pub start_time: FileTime,
        /// The room for the SID.
        pub sid: Option<Vec<u8>>,
        count sid_size => sid max 1024,
        pub size_needed: u32,
    }
}

ntstatus_response! {
    /// `RpcWinStationGetProcessSid` response. The status may be an HRESULT.
    WinStationGetProcessSidResponse {
        /// The whole buffer of the request.
        pub sid: Option<Vec<u8>>,
        /// The size of the SID.
        pub size_needed: u32,
    }
}

request! {
    WINSTATION, 45, "RpcWinStationGetTermSrvCountersValue" => WinStationGetTermSrvCountersValueResponse;
    WinStationGetTermSrvCountersValueRequest {
        pub server: ContextHandle,
        count entries => counters max 0x1000,
        pub counters: Vec<SessionCounter>,
    }
}

ntstatus_response! {
    /// `RpcWinStationGetTermSrvCountersValue` response.
    WinStationGetTermSrvCountersValueResponse {
        pub counters: Vec<SessionCounter>,
    }
}

request! {
    WINSTATION, 46, "RpcWinStationReInitializeSecurity" => WinStationResponse;
    /// It reads the security descriptors of the listeners again.
    WinStationReInitializeSecurityRequest {
        pub server: ContextHandle,
    }
}

request! {
    WINSTATION, 53, "RpcWinStationGetLanAdapterName" => WinStationGetLanAdapterNameResponse;
    WinStationGetLanAdapterNameRequest {
        pub server: ContextHandle,
        count name_size => protocol max 0x1000,
        /// `tcp`, `netbios`, `ipx` or `spx`, [`Characters::terminated_in_bytes`].
        pub protocol: Characters,
        /// 0 for the name that stands for all the adapters.
        pub lan_adapter: u32 = 0..=1024,
    }
}

ntstatus_response! {
    /// `RpcWinStationGetLanAdapterName` response.
    WinStationGetLanAdapterNameResponse {
        count length => name,
        pub name: Option<Characters>,
    }
}

/// `WINSTATIONUPDATECFGCLASS`: what `RpcWinStationUpdateSettings` reads again.
pub mod settings_class {
    /// The settings of the listeners in the registry.
    pub const LEGACY: u32 = 0;
    /// Those of the session directory.
    pub const SESSION_DIRECTORY: u32 = 1;
}

request! {
    WINSTATION, 58, "RpcWinStationUpdateSettings" => WinStationResponse;
    WinStationUpdateSettingsRequest {
        pub server: ContextHandle,
        /// One of [`settings_class`].
        pub class: u32,
        /// 0.
        pub parameters: u32,
    }
}

request! {
    WINSTATION, 59, "RpcWinStationShadowStop" => WinStationResponse;
    WinStationShadowStopRequest {
        pub server: ContextHandle,
        pub session_id: i32,
        pub wait: bool,
    }
}

request! {
    WINSTATION, 60, "RpcWinStationCloseServerEx" => WinStationCloseServerExResponse;
    WinStationCloseServerExRequest {
        pub server: ContextHandle,
    }
}

message! {
    /// `RpcWinStationCloseServerEx` response. The handle comes before the status, and is null.
    pub struct WinStationCloseServerExResponse {
        pub server: ContextHandle,
        /// The NTSTATUS.
        pub status: u32,
        pub succeeded: bool,
    }
}

impl Response for WinStationCloseServerExResponse {
    fn failure(&self) -> Option<u32> {
        (!self.succeeded).then_some(self.status)
    }

    fn failed(status: u32) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

request! {
    WINSTATION, 61, "RpcWinStationIsHelpAssistantSession" => WinStationResponse;
    /// The result of the response is the answer: FALSE with a status of 0 is no failure.
    WinStationIsHelpAssistantSessionRequest {
        pub server: ContextHandle,
        pub session_id: i32,
    }
}

request! {
    WINSTATION, 62, "RpcWinStationGetMachinePolicy" => WinStationGetMachinePolicyResponse;
    /// Obsolete: only Windows XP and Windows Server 2003 have it.
    WinStationGetMachinePolicyRequest {
        pub server: ContextHandle,
        /// The room for a [`MachinePolicy`](crate::MachinePolicy).
        pub policy: Vec<u8>,
        count size => policy max 0x8000,
    }
}

message! {
    /// `RpcWinStationGetMachinePolicy` response: the only one of this interface without a status.
    pub struct WinStationGetMachinePolicyResponse {
        /// A [`MachinePolicy`](crate::MachinePolicy).
        pub policy: Vec<u8>,
        pub succeeded: bool,
    }
}

impl Response for WinStationGetMachinePolicyResponse {
    fn failure(&self) -> Option<u32> {
        (!self.succeeded).then_some(ntstatus::UNSUCCESSFUL)
    }

    fn failed(_: u32) -> Self {
        Self::default()
    }
}

request! {
    WINSTATION, 65, "RpcWinStationCheckLoopBack" => WinStationResponse;
    /// The result of the response is TRUE for a loopback, with `ACCESS_DENIED`, and for an error; FALSE is the good
    /// answer.
    WinStationCheckLoopBackRequest {
        pub server: ContextHandle,
        pub client_session_id: i32,
        pub target_session_id: i32,
        /// [`Characters::terminated`].
        pub target_server: Characters,
        count name_size => target_server max 1024,
    }
}

request! {
    WINSTATION, 66, "RpcConnectCallback" => WinStationResponse;
    /// The server connects to a client for Remote Assistance. Only SYSTEM may call it.
    ConnectCallbackRequest {
        pub server: ContextHandle,
        /// Not used.
        pub timeout: u32,
        /// `TDI_ADDRESS_TYPE_IP`, 2.
        pub address_type: u32,
        /// A `TDI_ADDRESS_IP`.
        pub address: Vec<u8>,
        count address_size => address max 0x1000,
    }
}

/// The room of the name in [`WinStationOpenSessionDirectoryRequest`]: `max_is(64)` and element 0.
pub const SESSION_DIRECTORY_ROOM: usize = 65;

request! {
    WINSTATION, 75, "RpcWinStationOpenSessionDirectory" => WinStationResponse;
    WinStationOpenSessionDirectoryRequest {
        pub server: ContextHandle,
        /// The server with the session directory, with a room of [`SESSION_DIRECTORY_ROOM`].
        pub server_name: RoomyText,
    }
}
