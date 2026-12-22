//! The stubs of the legacy interface `IcaApi` ([MS-TSTS] 3.7.4.1): the processes of a server, and its shutdown.
//! The methods return a `BOOLEAN`, and an NTSTATUS in front.

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ContextHandle, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType, RpcUnicodeString, ndr_struct,
};
use ironmsrpc_pdu::SyntaxId;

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

ndr_struct! {
    /// `TS_SYS_PROCESS_INFORMATION_NT6`: what a process is and uses. The sizes are in bytes, the times in units
    /// of 100 ns.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ProcessInformation {
        pub next_entry_offset: u32,
        pub number_of_threads: u32,
        pub spare: [i64; 3],
        /// A FILETIME.
        pub create_time: i64,
        pub user_time: i64,
        pub kernel_time: i64,
        /// Windows counts the NUL that ends it: see [`name`](ProcessInformation::name).
        pub image_name: RpcUnicodeString,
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
