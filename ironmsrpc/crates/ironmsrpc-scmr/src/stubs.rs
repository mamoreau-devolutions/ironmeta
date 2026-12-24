//! The stubs of the svcctl methods this crate implements ([MS-SCMR] 3.1.4).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

use crate::password::ServicePassword;

/// `svcctl` v2.0.
pub const SVCCTL: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x367A_BB81,
        0x9844,
        0x35F1,
        [0xAD, 0x32, 0x98, 0xF0, 0x38, 0x00, 0x10, 0x03],
    ),
    2,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "svcctl";

pub const OPNUM_CLOSE_SERVICE_HANDLE: u16 = 0;
pub const OPNUM_QUERY_SERVICE_STATUS: u16 = 6;
pub const OPNUM_ENUM_SERVICES_STATUS_W: u16 = 14;
pub const OPNUM_OPEN_SC_MANAGER_W: u16 = 15;
pub const OPNUM_OPEN_SERVICE_W: u16 = 16;
pub const OPNUM_QUERY_SERVICE_CONFIG_W: u16 = 17;
pub const OPNUM_ENUM_DEPENDENT_SERVICES_W: u16 = 13;
pub const OPNUM_GET_SERVICE_DISPLAY_NAME_W: u16 = 20;
pub const OPNUM_GET_SERVICE_KEY_NAME_W: u16 = 21;
pub const OPNUM_QUERY_SERVICE_STATUS_EX: u16 = 40;
pub const OPNUM_QUERY_SERVICE_CONFIG2_W: u16 = 39;
pub const OPNUM_CONTROL_SERVICE: u16 = 1;
pub const OPNUM_DELETE_SERVICE: u16 = 2;
pub const OPNUM_CREATE_SERVICE_W: u16 = 12;
pub const OPNUM_START_SERVICE_W: u16 = 19;
pub const OPNUM_CHANGE_SERVICE_CONFIG_W: u16 = 11;
pub const OPNUM_CHANGE_SERVICE_CONFIG2_W: u16 = 37;
pub const OPNUM_QUERY_SERVICE_OBJECT_SECURITY: u16 = 4;
pub const OPNUM_SET_SERVICE_OBJECT_SECURITY: u16 = 5;

/// `SECURITY_INFORMATION` bits: the parts of a security descriptor to read or write.
pub mod security_information {
    pub const OWNER: u32 = 0x0000_0001;
    pub const GROUP: u32 = 0x0000_0002;
    pub const DACL: u32 = 0x0000_0004;
    /// Needs `ACCESS_SYSTEM_SECURITY`.
    pub const SACL: u32 = 0x0000_0008;
}

/// The `dwServiceType`, `dwStartType` or `dwErrorControl` of `RChangeServiceConfigW` that keeps the value.
pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;

/// `dwControl` values of `RControlService`.
pub mod control {
    pub const STOP: u32 = 0x0000_0001;
    pub const PAUSE: u32 = 0x0000_0002;
    pub const CONTINUE: u32 = 0x0000_0003;
    /// Report the current status.
    pub const INTERROGATE: u32 = 0x0000_0004;
}

/// `dwErrorControl` values.
pub mod error_control {
    pub const IGNORE: u32 = 0;
    pub const NORMAL: u32 = 1;
    pub const SEVERE: u32 = 2;
    pub const CRITICAL: u32 = 3;
}

/// `dwInfoLevel` values of `RQueryServiceConfig2W` ([MS-SCMR] 3.1.4.33).
pub mod config2_level {
    pub const DESCRIPTION: u32 = 1;
    pub const FAILURE_ACTIONS: u32 = 2;
    pub const DELAYED_AUTO_START_INFO: u32 = 3;
    pub const FAILURE_ACTIONS_FLAG: u32 = 4;
    pub const SERVICE_SID_INFO: u32 = 5;
    pub const REQUIRED_PRIVILEGES_INFO: u32 = 6;
    pub const PRESHUTDOWN_INFO: u32 = 7;
}

/// The largest buffer `RQueryServiceConfig2W` takes.
pub const MAX_CONFIG2_BUFFER: u32 = 8 * 1024;

/// Access rights ([MS-SCMR] 2.2.1).
pub mod access {
    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    pub const SC_MANAGER_QUERY_LOCK_STATUS: u32 = 0x0010;
    pub const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_ENUMERATE_DEPENDENTS: u32 = 0x0008;
    pub const SERVICE_INTERROGATE: u32 = 0x0080;
    pub const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
    pub const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const SERVICE_PAUSE_CONTINUE: u32 = 0x0040;
    pub const DELETE: u32 = 0x0001_0000;
    /// Read the owner, group and DACL.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
}

/// `dwServiceType` values.
pub mod service_type {
    pub const KERNEL_DRIVER: u32 = 0x01;
    pub const FILE_SYSTEM_DRIVER: u32 = 0x02;
    pub const WIN32_OWN_PROCESS: u32 = 0x10;
    pub const WIN32_SHARE_PROCESS: u32 = 0x20;
    pub const INTERACTIVE_PROCESS: u32 = 0x100;
    /// Both Win32 types, for enumeration.
    pub const WIN32: u32 = WIN32_OWN_PROCESS | WIN32_SHARE_PROCESS;
    pub const DRIVER: u32 = KERNEL_DRIVER | FILE_SYSTEM_DRIVER;
}

/// `dwServiceState` of an enumeration.
pub mod service_state {
    pub const ACTIVE: u32 = 1;
    pub const INACTIVE: u32 = 2;
    pub const ALL: u32 = 3;
}

/// `dwCurrentState` values.
pub mod current_state {
    pub const STOPPED: u32 = 1;
    pub const START_PENDING: u32 = 2;
    pub const STOP_PENDING: u32 = 3;
    pub const RUNNING: u32 = 4;
    pub const CONTINUE_PENDING: u32 = 5;
    pub const PAUSE_PENDING: u32 = 6;
    pub const PAUSED: u32 = 7;
}

/// `dwStartType` values.
pub mod start_type {
    pub const BOOT_START: u32 = 0;
    pub const SYSTEM_START: u32 = 1;
    pub const AUTO_START: u32 = 2;
    pub const DEMAND_START: u32 = 3;
    pub const DISABLED: u32 = 4;
}

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const INVALID_HANDLE: u32 = 6;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    pub const MORE_DATA: u32 = 234;
    /// A service cannot stop before those that depend on it.
    pub const DEPENDENT_SERVICES_RUNNING: u32 = 1051;
    /// A program that started did not become the service, for example as it ended.
    pub const SERVICE_REQUEST_TIMEOUT: u32 = 1053;
    /// Also for a service that is stopping.
    pub const SERVICE_ALREADY_RUNNING: u32 = 1056;
    pub const SERVICE_DOES_NOT_EXIST: u32 = 1060;
    /// Among others for a service that is starting or stopping.
    pub const SERVICE_CANNOT_ACCEPT_CTRL: u32 = 1061;
    pub const SERVICE_NOT_ACTIVE: u32 = 1062;
    /// The exit code of a service whose own code is in `service_specific_exit_code`.
    pub const SERVICE_SPECIFIC_ERROR: u32 = 1066;
    pub const SERVICE_DEPENDENCY_FAIL: u32 = 1068;
    /// The password is wrong, or the account may not log on as a service.
    pub const SERVICE_LOGON_FAILED: u32 = 1069;
    pub const SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    pub const SERVICE_EXISTS: u32 = 1073;
}

ndr_struct! {
    /// `SERVICE_STATUS` ([MS-SCMR] 2.2.47).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ServiceStatus {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
    }
}

ndr_struct! {
    /// `QUERY_SERVICE_CONFIGW` ([MS-SCMR] 2.2.15).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServiceConfigNdr {
        pub service_type: u32,
        pub start_type: u32,
        pub error_control: u32,
        pub binary_path_name: Option<WideString>,
        pub load_order_group: Option<WideString>,
        pub tag_id: u32,
        pub dependencies: Option<WideString>,
        pub service_start_name: Option<WideString>,
        pub display_name: Option<WideString>,
    }
}

/// The configuration of a service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceConfig {
    pub service_type: u32,
    pub start_type: u32,
    pub error_control: u32,
    pub binary_path_name: String,
    pub load_order_group: String,
    pub tag_id: u32,
    /// Services and groups (`+` prefixed) this one depends on.
    pub dependencies: Vec<String>,
    pub service_start_name: String,
    pub display_name: String,
}

fn string(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

impl From<ServiceConfigNdr> for ServiceConfig {
    fn from(c: ServiceConfigNdr) -> Self {
        Self {
            service_type: c.service_type,
            start_type: c.start_type,
            error_control: c.error_control,
            binary_path_name: string(c.binary_path_name),
            load_order_group: string(c.load_order_group),
            tag_id: c.tag_id,
            // A double-null-terminated list; RQueryServiceConfigW separates the names with '/' on the wire.
            dependencies: string(c.dependencies)
                .split(['/', '\0'])
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            service_start_name: string(c.service_start_name),
            display_name: string(c.display_name),
        }
    }
}

/// `ROpenSCManagerW` request: `lpMachineName`, `lpDatabaseName` (null: `ServicesActive`), access.
pub fn open_sc_manager_stub(
    syntax: NdrSyntax,
    machine_name: Option<&str>,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&machine_name.map(WideString::from))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// `ROpenServiceW` request.
pub fn open_service_stub(
    syntax: NdrSyntax,
    sc_manager: &ContextHandle,
    service_name: &str,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(sc_manager)?;
    e.write_value(&WideString::from(service_name))?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// The response of a method that returns a context handle and a Win32 error (`ROpenSCManagerW`,
/// `ROpenServiceW`, `RCloseServiceHandle`).
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// A request whose only parameter is a context handle (`RCloseServiceHandle`, `RQueryServiceStatus`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// `RQueryServiceStatus` response.
pub fn query_service_status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ServiceStatus, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// The largest `cbBufSize` of `RQueryServiceConfigW`.
pub const MAX_CONFIG_BUFFER: u32 = 8 * 1024;

/// `RQueryServiceConfigW` request.
pub fn query_service_config_stub(syntax: NdrSyntax, service: &ContextHandle, buf_size: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&buf_size)?;
    Ok(e.into_inner())
}

/// `RQueryServiceConfigW` response: the configuration, `pcbBytesNeeded` and the Win32 error.
pub fn query_service_config_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ServiceConfig, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let config: ServiceConfigNdr = d.read_value()?;
    Ok((config.into(), d.read_value()?, d.read_value()?))
}

/// The largest `cbBufSize` of `REnumServicesStatusW`.
pub const MAX_ENUM_BUFFER: u32 = 256 * 1024;

/// `REnumServicesStatusW` request.
pub fn enum_services_status_stub(
    syntax: NdrSyntax,
    sc_manager: &ContextHandle,
    service_type: u32,
    service_state: u32,
    buf_size: u32,
    resume_index: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(sc_manager)?;
    e.write_value(&service_type)?;
    e.write_value(&service_state)?;
    e.write_value(&buf_size)?;
    e.write_value(&resume_index)?;
    Ok(e.into_inner())
}

/// A service of an enumeration (`ENUM_SERVICE_STATUSW`, [MS-SCMR] 2.2.11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnumServiceStatus {
    pub service_name: String,
    pub display_name: String,
    pub status: ServiceStatus,
}

/// `REnumServicesStatusW` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumServicesStatusResponse {
    pub services: Vec<EnumServiceStatus>,
    pub bytes_needed: u32,
    pub resume_index: Option<u32>,
    /// `ERROR_MORE_DATA` when more services follow from `resume_index`.
    pub error: u32,
}

const ENTRY_SIZE: usize = 36;

/// Reads a null-terminated UTF-16 string at `offset` of the enumeration buffer, within the `left` bytes that the
/// strings may still hold: several may share one, but not so that a small buffer makes gigabytes.
fn buffer_string(buffer: &[u8], offset: u32, left: &mut usize) -> DecodeResult<String> {
    let start = offset as usize;
    let tail = buffer
        .get(start..)
        .ok_or_else(|| DecodeError::invalid_field("ENUM_SERVICE_STATUSW", "string offset", format!("{offset}")))?;
    let (units, _) = tail.as_chunks::<2>();
    let len = units.iter().position(|u| *u == [0, 0]).unwrap_or(units.len());
    *left = left.checked_sub(2 * len).ok_or_else(|| {
        DecodeError::invalid_field(
            "ENUM_SERVICE_STATUSW",
            "string offset",
            "strings larger than their buffer",
        )
    })?;
    let units: Vec<u16> = units.iter().take(len).map(|c| u16::from_le_bytes(*c)).collect();
    // Any program may name a service: an ill-formed name must not hide the others.
    Ok(String::from_utf16_lossy(&units))
}

/// Parses the `lpBuffer` of `REnumServicesStatusW`: `count` entries whose strings are offsets into the buffer.
pub fn parse_enum_buffer(buffer: &[u8], count: u32) -> DecodeResult<Vec<EnumServiceStatus>> {
    let u32_at = |at: usize| -> DecodeResult<u32> {
        buffer
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| DecodeError::not_enough_bytes("ENUM_SERVICE_STATUSW", buffer.len(), at + 4))
    };
    // `count` is the server's: the buffer bounds it, entry by entry.
    let mut services = Vec::new();
    let mut left = buffer.len().saturating_mul(4);
    for i in 0..count as usize {
        let at = i * ENTRY_SIZE;
        let field = |n: usize| u32_at(at + 8 + 4 * n);
        services.push(EnumServiceStatus {
            service_name: buffer_string(buffer, u32_at(at)?, &mut left)?,
            display_name: buffer_string(buffer, u32_at(at + 4)?, &mut left)?,
            status: ServiceStatus {
                service_type: field(0)?,
                current_state: field(1)?,
                controls_accepted: field(2)?,
                win32_exit_code: field(3)?,
                service_specific_exit_code: field(4)?,
                check_point: field(5)?,
                wait_hint: field(6)?,
            },
        });
    }
    Ok(services)
}

impl EnumServicesStatusResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let buffer: Vec<u8> = d.read_value()?;
        let bytes_needed: u32 = d.read_value()?;
        let returned: u32 = d.read_value()?;
        let resume_index: Option<u32> = d.read_value()?;
        let error: u32 = d.read_value()?;
        let services = if error == error::SUCCESS || error == error::MORE_DATA {
            parse_enum_buffer(&buffer, returned)?
        } else {
            Vec::new()
        };
        Ok(Self {
            services,
            bytes_needed,
            resume_index,
            error,
        })
    }
}

/// `SERVICE_STATUS_PROCESS` ([MS-SCMR] 2.2.49): the status with the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceStatusProcess {
    pub status: ServiceStatus,
    /// The process the service runs in; 0 when it is stopped.
    pub process_id: u32,
    /// `SERVICE_RUNS_IN_SYSTEM_PROCESS` (1) for drivers and services of the system process.
    pub service_flags: u32,
}

/// The size of `SERVICE_STATUS_PROCESS`.
pub const STATUS_PROCESS_SIZE: u32 = 36;

/// `RQueryServiceStatusEx` request at `SC_STATUS_PROCESS_INFO`.
pub fn query_service_status_ex_stub(syntax: NdrSyntax, service: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&NdrEnum(0))?;
    e.write_value(&STATUS_PROCESS_SIZE)?;
    Ok(e.into_inner())
}

fn u32_at(buffer: &[u8], at: usize, context: &'static str) -> DecodeResult<u32> {
    buffer
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| DecodeError::not_enough_bytes(context, buffer.len(), at + 4))
}

/// `RQueryServiceStatusEx` response: the status, if the buffer held one, and the Win32 error.
pub fn query_service_status_ex_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<ServiceStatusProcess>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Vec<u8> = d.read_value()?;
    let _needed: u32 = d.read_value()?;
    let error: u32 = d.read_value()?;
    if error != error::SUCCESS {
        return Ok((None, error));
    }
    let field = |n: usize| u32_at(&buffer, 4 * n, "SERVICE_STATUS_PROCESS");
    let status = ServiceStatusProcess {
        status: ServiceStatus {
            service_type: field(0)?,
            current_state: field(1)?,
            controls_accepted: field(2)?,
            win32_exit_code: field(3)?,
            service_specific_exit_code: field(4)?,
            check_point: field(5)?,
            wait_hint: field(6)?,
        },
        process_id: field(7)?,
        service_flags: field(8)?,
    };
    Ok((Some(status), error))
}

/// `REnumDependentServicesW` request: the services that depend on `service`, in `service_state`.
pub fn enum_dependent_services_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    service_state: u32,
    buf_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&service_state)?;
    e.write_value(&buf_size)?;
    Ok(e.into_inner())
}

/// `REnumDependentServicesW` response: the services, `pcbBytesNeeded` and the Win32 error
/// (`ERROR_MORE_DATA` when the buffer was too small).
pub fn enum_dependent_services_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Vec<EnumServiceStatus>, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Vec<u8> = d.read_value()?;
    let needed: u32 = d.read_value()?;
    let returned: u32 = d.read_value()?;
    let error: u32 = d.read_value()?;
    let services = if error == error::SUCCESS {
        parse_enum_buffer(&buffer, returned)?
    } else {
        Vec::new()
    };
    Ok((services, needed, error))
}

/// The most characters `RGetServiceDisplayNameW` and `RGetServiceKeyNameW` return.
pub const MAX_NAME_CHARS: u32 = 4 * 1024;

/// `RGetServiceDisplayNameW` and `RGetServiceKeyNameW` request: the name to translate.
pub fn get_service_name_stub(syntax: NdrSyntax, sc_manager: &ContextHandle, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(sc_manager)?;
    e.write_value(&WideString::from(name))?;
    e.write_value(&MAX_NAME_CHARS)?;
    Ok(e.into_inner())
}

/// `RGetServiceDisplayNameW` and `RGetServiceKeyNameW` response: the translated name and the Win32 error.
pub fn get_service_name_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(String, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let name: WideString = d.read_value()?;
    let _chars: u32 = d.read_value()?;
    Ok((name.0, d.read_value()?))
}

/// `RQueryServiceConfig2W` request: the [`config2_level`] information of `service`, in a buffer of
/// `buffer_size` bytes.
pub fn query_service_config2_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    level: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&level)?;
    e.write_value(&buffer_size.min(MAX_CONFIG2_BUFFER))?;
    Ok(e.into_inner())
}

/// `RQueryServiceConfig2W` response: the buffer, the bytes it needs and the Win32 error.
pub fn query_service_config2_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<u8>, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// The description in an `RQueryServiceConfig2W` buffer at level [`config2_level::DESCRIPTION`]: a
/// `SERVICE_DESCRIPTION_WOW64` offset, then the string. `None` when the service has none.
pub fn parse_description(buffer: &[u8]) -> DecodeResult<Option<String>> {
    let offset = u32_at(buffer, 0, "SERVICE_DESCRIPTION_WOW64")? as usize;
    if offset == 0 {
        return Ok(None);
    }
    let bytes = buffer
        .get(offset..)
        .ok_or_else(|| DecodeError::not_enough_bytes("SERVICE_DESCRIPTIONW", buffer.len(), offset))?;
    let (units, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = units
        .iter()
        .map(|&u| u16::from_le_bytes(u))
        .take_while(|&u| u != 0)
        .collect();
    Ok(Some(String::from_utf16_lossy(&units)))
}

/// The flag in an `RQueryServiceConfig2W` buffer at level [`config2_level::DELAYED_AUTO_START_INFO`].
pub fn parse_delayed_auto_start(buffer: &[u8]) -> DecodeResult<bool> {
    Ok(u32_at(buffer, 0, "SERVICE_DELAYED_AUTO_START_INFO")? != 0)
}

/// A service to create with `RCreateServiceW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService<'a> {
    pub service_name: &'a str,
    pub display_name: Option<&'a str>,
    /// A [`service_type`], usually [`service_type::WIN32_OWN_PROCESS`].
    pub service_type: u32,
    /// A [`start_type`].
    pub start_type: u32,
    /// An [`error_control`].
    pub error_control: u32,
    /// The command line, quoted where it has spaces.
    pub binary_path_name: &'a str,
    /// The account (`LocalSystem` when `None`), as `DOMAIN\user` or `.\user`.
    pub service_start_name: Option<&'a str>,
    /// Its password, unless it needs none.
    pub password: Option<ServicePassword<'a>>,
}

/// `RCreateServiceW` request: no load order group, tag or dependencies. `password` is that of the service as
/// [`ServicePassword::encode`] encodes it for the connection.
pub fn create_service_stub(
    syntax: NdrSyntax,
    sc_manager: &ContextHandle,
    service: &NewService<'_>,
    password: Option<&[u8]>,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(sc_manager)?;
    e.write_value(&WideString::from(service.service_name))?;
    e.write_value(&service.display_name.map(WideString::from))?;
    e.write_value(&desired_access)?;
    e.write_value(&service.service_type)?;
    e.write_value(&service.start_type)?;
    e.write_value(&service.error_control)?;
    e.write_value(&WideString::from(service.binary_path_name))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&None::<u32>)?;
    e.write_value(&None::<Vec<u8>>)?;
    e.write_value(&0u32)?;
    e.write_value(&service.service_start_name.map(WideString::from))?;
    write_password(&mut e, password)?;
    Ok(e.into_inner())
}

/// `RCreateServiceW` response: the tag, the service handle and the Win32 error.
pub fn create_service_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<u32>, ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `STRING_PTRSW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct StringPtr {
        pub string: Option<WideString>,
    }
}

/// `RStartServiceW` request with the service's arguments.
pub fn start_service_stub(syntax: NdrSyntax, service: &ContextHandle, args: &[&str]) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&u32::try_from(args.len()).unwrap_or(u32::MAX))?;
    let argv: Option<Vec<StringPtr>> = (!args.is_empty()).then(|| {
        args.iter()
            .map(|a| StringPtr {
                string: Some(WideString::from(*a)),
            })
            .collect()
    });
    e.write_value(&argv)?;
    Ok(e.into_inner())
}

/// The response of a method that returns only a Win32 error (`RStartServiceW`, `RDeleteService`).
pub fn error_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

/// `RControlService` request.
pub fn control_service_stub(syntax: NdrSyntax, service: &ContextHandle, control: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&control)?;
    Ok(e.into_inner())
}

/// `lpPassword` and `dwPwSize`.
fn write_password(e: &mut NdrEncoder, password: Option<&[u8]>) -> EncodeResult<()> {
    e.write_value(&password.map(<[u8]>::to_vec))?;
    e.write_value(&password.map_or(0, |p| u32::try_from(p.len()).unwrap_or(u32::MAX)))
}

/// The changes `RChangeServiceConfigW` makes: [`SERVICE_NO_CHANGE`] and `None` keep a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfigChange<'a> {
    pub service_type: u32,
    pub start_type: u32,
    pub error_control: u32,
    pub binary_path_name: Option<&'a str>,
    pub display_name: Option<&'a str>,
    /// The account, as `DOMAIN\user`, `.\user` or `LocalSystem`.
    pub service_start_name: Option<&'a str>,
    /// The password of the account: with a new account, its password, or an empty one if it needs none.
    pub password: Option<ServicePassword<'a>>,
}

impl Default for ServiceConfigChange<'_> {
    /// Changes nothing.
    fn default() -> Self {
        Self {
            service_type: SERVICE_NO_CHANGE,
            start_type: SERVICE_NO_CHANGE,
            error_control: SERVICE_NO_CHANGE,
            binary_path_name: None,
            display_name: None,
            service_start_name: None,
            password: None,
        }
    }
}

/// `RChangeServiceConfigW` request: no load order group, tag or dependencies change. `password` is that of the
/// change as [`ServicePassword::encode`] encodes it for the connection.
pub fn change_service_config_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    change: &ServiceConfigChange<'_>,
    password: Option<&[u8]>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&change.service_type)?;
    e.write_value(&change.start_type)?;
    e.write_value(&change.error_control)?;
    e.write_value(&change.binary_path_name.map(WideString::from))?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&None::<u32>)?;
    e.write_value(&None::<Vec<u8>>)?;
    e.write_value(&0u32)?;
    e.write_value(&change.service_start_name.map(WideString::from))?;
    write_password(&mut e, password)?;
    e.write_value(&change.display_name.map(WideString::from))?;
    Ok(e.into_inner())
}

/// `RChangeServiceConfigW` response: the tag and the Win32 error.
pub fn change_service_config_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<u32>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `SERVICE_DESCRIPTIONW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServiceDescription {
        pub description: Option<WideString>,
    }
}

ndr_struct! {
    /// `SERVICE_DELAYED_AUTO_START_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DelayedAutoStartInfo {
        /// A `BOOL`.
        pub delayed_auto_start: u32,
    }
}

ndr_union! {
    /// The arms of the `SC_RPC_CONFIG_INFOW` union this crate writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Config2Info: u32 {
        1 => Description(Option<ServiceDescription>),
        3 => DelayedAutoStart(Option<DelayedAutoStartInfo>),
    }
}

impl Default for Config2Info {
    fn default() -> Self {
        Self::Description(None)
    }
}

ndr_struct! {
    /// `SC_RPC_CONFIG_INFOW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ConfigInfo {
        /// A [`config2_level`].
        pub info_level: u32,
        pub info: Config2Info,
    }
}

impl ConfigInfo {
    /// A description, or none to clear it.
    pub fn description(description: Option<&str>) -> Self {
        Self {
            info_level: config2_level::DESCRIPTION,
            info: Config2Info::Description(Some(ServiceDescription {
                description: Some(WideString::from(description.unwrap_or_default())),
            })),
        }
    }

    /// Whether an automatic-start service starts after the others.
    pub fn delayed_auto_start(delayed: bool) -> Self {
        Self {
            info_level: config2_level::DELAYED_AUTO_START_INFO,
            info: Config2Info::DelayedAutoStart(Some(DelayedAutoStartInfo {
                delayed_auto_start: u32::from(delayed),
            })),
        }
    }
}

/// `RChangeServiceConfig2W` request.
pub fn change_service_config2_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    info: &ConfigInfo,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(info)?;
    Ok(e.into_inner())
}

/// The largest buffer `RQueryServiceObjectSecurity` accepts.
pub const MAX_SECURITY_BUFFER: u32 = 256 * 1024;

/// `RQueryServiceObjectSecurity` request: room for `buffer_size` bytes ([`MAX_SECURITY_BUFFER`] at most).
pub fn query_service_object_security_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    security_information: u32,
    buffer_size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&security_information)?;
    e.write_value(&buffer_size.min(MAX_SECURITY_BUFFER))?;
    Ok(e.into_inner())
}

/// `RSetServiceObjectSecurity` request: a self-relative security descriptor.
pub fn set_service_object_security_stub(
    syntax: NdrSyntax,
    service: &ContextHandle,
    security_information: u32,
    descriptor: &[u8],
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(service)?;
    e.write_value(&security_information)?;
    e.write_value(&descriptor.to_vec())?;
    e.write_value(&u32::try_from(descriptor.len()).unwrap_or(u32::MAX))?;
    Ok(e.into_inner())
}
