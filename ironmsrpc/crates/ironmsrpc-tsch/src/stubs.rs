//! The stubs of the `ITaskSchedulerService` methods this crate implements ([MS-TSCH] 3.2.5.4).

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
pub const OPNUM_SCHEDULED_RUNTIMES: u16 = 15;
pub const OPNUM_GET_LAST_RUN_INFO: u16 = 16;
pub const OPNUM_REGISTER_TASK: u16 = 1;
pub const OPNUM_RUN: u16 = 12;
pub const OPNUM_DELETE: u16 = 13;
pub const OPNUM_CREATE_FOLDER: u16 = 3;
pub const OPNUM_GET_TASK_INFO: u16 = 17;
pub const OPNUM_ENABLE_TASK: u16 = 19;

/// `flags` of `SchRpcRegisterTask`.
pub mod register_flags {
    pub const VALIDATE_ONLY: u32 = 0x01;
    pub const CREATE: u32 = 0x02;
    pub const UPDATE: u32 = 0x04;
    pub const CREATE_OR_UPDATE: u32 = CREATE | UPDATE;
    pub const DISABLE: u32 = 0x08;
    pub const DONT_ADD_PRINCIPAL_ACE: u32 = 0x10;
    pub const IGNORE_REGISTRATION_TRIGGERS: u32 = 0x20;
}

/// `logonType` of `SchRpcRegisterTask`.
pub mod logon_type {
    /// From the XML, or the interactive token.
    pub const NONE: u32 = 0;
    pub const PASSWORD: u32 = 1;
    pub const S4U: u32 = 2;
    pub const INTERACTIVE_TOKEN: u32 = 3;
    pub const GROUP: u32 = 4;
    /// Local System, Local Service or Network Service.
    pub const SERVICE_ACCOUNT: u32 = 5;
    /// [`INTERACTIVE_TOKEN`] if the user is logged on when the task starts, [`PASSWORD`] otherwise.
    pub const INTERACTIVE_TOKEN_OR_PASSWORD: u32 = 6;
}

/// `flags` of `SchRpcRun`.
pub mod run_flags {
    pub const AS_SELF: u32 = 0x01;
    pub const IGNORE_CONSTRAINTS: u32 = 0x02;
    pub const USE_SESSION_ID: u32 = 0x04;
    pub const USER_SID: u32 = 0x08;
}

/// Enumeration flag: include hidden tasks.
pub const TASK_ENUM_HIDDEN: u32 = 0x1;

/// `TASK_STATE` values `SchRpcGetTaskInfo` returns.
pub mod task_state {
    pub const UNKNOWN: u32 = 0;
    pub const DISABLED: u32 = 1;
    pub const QUEUED: u32 = 2;
    pub const READY: u32 = 3;
    pub const RUNNING: u32 = 4;
}

/// HRESULTs the methods return.
pub mod hresult {
    pub const S_OK: u32 = 0;
    /// More names follow from the returned start index.
    pub const S_FALSE: u32 = 1;
    /// `SCHED_S_TASK_HAS_NOT_RUN`.
    pub const TASK_HAS_NOT_RUN: u32 = 0x0004_1303;
    /// `SCHED_S_TASK_NO_MORE_RUNS`.
    pub const TASK_NO_MORE_RUNS: u32 = 0x0004_1304;
    /// `SCHED_S_TASK_NOT_SCHEDULED`.
    pub const TASK_NOT_SCHEDULED: u32 = 0x0004_1305;
    pub const E_ACCESSDENIED: u32 = 0x8007_0005;
    /// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`: no such task or folder.
    pub const FILE_NOT_FOUND: u32 = 0x8007_0002;
    /// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
    pub const ALREADY_EXISTS: u32 = 0x8007_00B7;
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

/// `SchRpcScheduledRuntimes` request: the first `requested` runs from `start` to `end`.
pub fn scheduled_runtimes_stub(
    syntax: NdrSyntax,
    path: &str,
    start: Option<SystemTime>,
    end: Option<SystemTime>,
    requested: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&start)?;
    e.write_value(&end)?;
    e.write_value(&0u32)?;
    e.write_value(&requested)?;
    Ok(e.into_inner())
}

/// `SchRpcScheduledRuntimes` response: the runs and the HRESULT.
pub fn scheduled_runtimes_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<SystemTime>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _count: u32 = d.read_value()?;
    let runs: Option<Vec<SystemTime>> = d.read_value()?;
    Ok((runs.unwrap_or_default(), d.read_value()?))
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

ndr_struct! {
    /// `TASK_XML_ERROR_INFO`: where the server found the task XML invalid.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TaskXmlErrorInfo {
        pub line: u32,
        pub column: u32,
        pub node: Option<WideString>,
        pub value: Option<WideString>,
    }
}

/// The account that a task runs as, with its password. The server stores it.
#[derive(Clone, Copy)]
pub struct TaskCredentials<'a> {
    /// Such as `DOMAIN\user` or `user@domain`.
    pub user: &'a str,
    pub password: &'a str,
}

impl core::fmt::Debug for TaskCredentials<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TaskCredentials")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

ndr_struct! {
    /// `TASK_USER_CRED` ([MS-TSCH] 2.3.8).
    #[derive(Clone, PartialEq, Eq, Default)]
    pub struct TaskUserCredential {
        pub user: Option<WideString>,
        pub password: Option<WideString>,
        /// 1 for credentials that the account of the XML has precedence over.
        pub flags: u32,
    }
}

/// `SchRpcRegisterTask` request: without credentials, the account comes from the XML and `logon_type`.
pub fn register_task_stub(
    syntax: NdrSyntax,
    path: Option<&str>,
    xml: &str,
    flags: u32,
    logon_type: u32,
    credentials: Option<TaskCredentials<'_>>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&path.map(WideString::from))?;
    e.write_value(&WideString::from(xml))?;
    e.write_value(&flags)?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&logon_type)?;
    e.write_value(&u32::from(credentials.is_some()))?;
    e.write_value(&credentials.map(|c| {
        vec![TaskUserCredential {
            user: Some(WideString::from(c.user)),
            password: Some(WideString::from(c.password)),
            flags: 0,
        }]
    }))?;
    Ok(e.into_inner())
}

/// `SchRpcRegisterTask` response: the path of the task, the XML error and the HRESULT.
pub fn register_task_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<String>, Option<TaskXmlErrorInfo>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let path: Option<WideString> = d.read_value()?;
    Ok((path.map(|p| p.0), d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// A `wchar_t*` element of the `SchRpcRun` arguments.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RunArgument {
        pub argument: Option<WideString>,
    }
}

/// `SchRpcRun` request: `args` replace `$(Arg0)`... in the task's actions.
pub fn run_stub(syntax: NdrSyntax, path: &str, args: &[&str], flags: u32, session_id: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&u32::try_from(args.len()).unwrap_or(u32::MAX))?;
    let args: Option<Vec<RunArgument>> = (!args.is_empty()).then(|| {
        args.iter()
            .map(|a| RunArgument {
                argument: Some(WideString::from(*a)),
            })
            .collect()
    });
    e.write_value(&args)?;
    e.write_value(&flags)?;
    e.write_value(&session_id)?;
    e.write_value(&None::<WideString>)?;
    Ok(e.into_inner())
}

/// `SchRpcRun` response: the GUID of the running instance and the HRESULT.
pub fn run_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Uuid, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SchRpcDelete` request (`flags` must be 0).
pub fn delete_stub(syntax: NdrSyntax, path: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// The response of a method that returns only an HRESULT (`SchRpcDelete`).
pub fn hresult_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

/// `SchRpcCreateFolder` request, with the default security of the parent folder.
pub fn create_folder_stub(syntax: NdrSyntax, path: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `SCH_FLAG_STATE`: `SchRpcGetTaskInfo` returns the task's state (bit 3 of the specification's big-endian
/// diagram).
pub const SCH_FLAG_STATE: u32 = 0x1000_0000;

/// `SchRpcGetTaskInfo` request, asking for the state.
pub fn get_task_info_stub(syntax: NdrSyntax, path: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&SCH_FLAG_STATE)?;
    Ok(e.into_inner())
}

/// `SchRpcGetTaskInfo` response: whether the task is enabled, its [`task_state`] and the HRESULT.
pub fn get_task_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// `SchRpcEnableTask` request.
pub fn enable_task_stub(syntax: NdrSyntax, path: &str, enabled: bool) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&WideString::from(path))?;
    e.write_value(&u32::from(enabled))?;
    Ok(e.into_inner())
}
