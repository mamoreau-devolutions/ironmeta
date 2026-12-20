//! The stubs of read-only `ITaskSchedulerService` methods ([MS-TSCH] 3.2.5.4).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

/// `ITaskSchedulerService` v1.0.
pub const TASK_SCHEDULER: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x86D3_5949,
        0x83C9,
        0x4044,
        [0xB4, 0x24, 0xDB, 0x36, 0x32, 0x31, 0xFD, 0x0C],
    ),
    1,
    0,
);
/// The named pipe Windows also serves the interface on (the specification names dynamic TCP endpoints).
pub const PIPE: &str = "atsvc";

pub const OPNUM_HIGHEST_VERSION: u16 = 0;
pub const OPNUM_RETRIEVE_TASK: u16 = 2;
pub const OPNUM_ENUM_FOLDERS: u16 = 6;
pub const OPNUM_ENUM_TASKS: u16 = 7;
pub const OPNUM_GET_LAST_RUN_INFO: u16 = 16;

/// Enumeration flag: include hidden tasks.
pub const TASK_ENUM_HIDDEN: u32 = 0x1;

/// HRESULTs the methods return.
pub mod hresult {
    pub const S_OK: u32 = 0;
    /// More names follow from the returned start index.
    pub const S_FALSE: u32 = 1;
    /// `SCHED_S_TASK_HAS_NOT_RUN`.
    pub const TASK_HAS_NOT_RUN: u32 = 0x0004_1303;
    pub const E_ACCESSDENIED: u32 = 0x8007_0005;
    /// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`: no such task or folder.
    pub const FILE_NOT_FOUND: u32 = 0x8007_0002;
}

/// `SchRpcHighestVersion` values: major in the high word, minor in the low word.
pub mod version {
    pub const V1_2: u32 = 0x0001_0002;
    pub const V1_3: u32 = 0x0001_0003;
    pub const V1_4: u32 = 0x0001_0004;
    pub const V1_5: u32 = 0x0001_0005;
    pub const V1_6: u32 = 0x0001_0006;
}

ndr_struct! {
    /// `SYSTEMTIME`.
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
}

/// `SchRpcHighestVersion` request: no parameter.
pub fn empty_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    Ok(NdrEncoder::new(syntax).into_inner())
}

/// The response of a method that returns a `DWORD` and an HRESULT (`SchRpcHighestVersion`).
pub fn dword_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SchRpcEnumFolders` and `SchRpcEnumTasks` request: the names under the folder `path` (`\` is the root),
/// from `start_index`.
pub fn enum_stub(syntax: NdrSyntax, path: &str, flags: u32, start_index: u32, requested: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&flags)?;
    e.write_value(&start_index)?;
    e.write_value(&requested)?;
    Ok(e.into_inner())
}

/// `SchRpcEnumFolders` and `SchRpcEnumTasks` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumResponse {
    pub start_index: u32,
    pub names: Vec<String>,
    /// `S_FALSE` while more names follow.
    pub hresult: u32,
}

impl EnumResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let start_index = d.read_value()?;
        let _count: u32 = d.read_value()?;
        let names: Option<Vec<Option<WideString>>> = d.read_value()?;
        let hresult = d.read_value()?;
        Ok(Self {
            start_index,
            names: names.unwrap_or_default().into_iter().flatten().map(|n| n.0).collect(),
            hresult,
        })
    }
}

/// `SchRpcRetrieveTask` request: the definition of the task at `path`, in the server's language.
pub fn retrieve_task_stub(syntax: NdrSyntax, path: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&WideString::from(""))?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `SchRpcRetrieveTask` response: the task XML and the HRESULT.
pub fn retrieve_task_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let xml: Option<WideString> = d.read_value()?;
    Ok((xml.map(|x| x.0), d.read_value()?))
}

/// `SchRpcGetLastRunInfo` request.
pub fn get_last_run_info_stub(syntax: NdrSyntax, path: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    Ok(e.into_inner())
}

/// `SchRpcGetLastRunInfo` response: the last run time (UTC), the task's last exit code and the HRESULT
/// ([`hresult::TASK_HAS_NOT_RUN`] for a task that never ran).
pub fn get_last_run_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(SystemTime, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}
