//! The svcctl client against an in-memory service control manager implemented on the test server of
//! ironmsrpc-server: the request stubs as the server decodes them, the responses as the client decodes them,
//! paging through `REnumServicesStatusW`, the `ERROR_INSUFFICIENT_BUFFER` retries, the service life cycle (create,
//! configure, start, stop, delete when the last handle closes), and NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_scmr::{
    Config2Info, ConfigInfo, NewService, OPNUM_CHANGE_SERVICE_CONFIG_W, OPNUM_CHANGE_SERVICE_CONFIG2_W,
    OPNUM_CLOSE_SERVICE_HANDLE, OPNUM_CONTROL_SERVICE, OPNUM_CREATE_SERVICE_W, OPNUM_DELETE_SERVICE,
    OPNUM_ENUM_DEPENDENT_SERVICES_W, OPNUM_ENUM_SERVICES_STATUS_W, OPNUM_GET_SERVICE_DISPLAY_NAME_W,
    OPNUM_GET_SERVICE_KEY_NAME_W, OPNUM_OPEN_SC_MANAGER_W, OPNUM_OPEN_SERVICE_W, OPNUM_QUERY_SERVICE_CONFIG_W,
    OPNUM_QUERY_SERVICE_CONFIG2_W, OPNUM_QUERY_SERVICE_OBJECT_SECURITY, OPNUM_QUERY_SERVICE_STATUS,
    OPNUM_QUERY_SERVICE_STATUS_EX, OPNUM_SET_SERVICE_OBJECT_SECURITY, OPNUM_START_SERVICE_W, SERVICE_NO_CHANGE, SVCCTL,
    ScmClient, ServiceConfigChange, ServiceConfigNdr, ServicePassword, ServiceStatus, StringPtr, access, config2_level,
    control, current_state, decrypt_secret, error, error_control, security_information, service_state, service_type,
    start_type,
};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, SessionKey, StreamTransport, Transport, sspi_binder};
use tokio::io::DuplexStream;
use tokio::time::Instant;

/// The session key that the tests give to both sides: a pipe has that of SMB.
const SESSION_KEY: [u8; 16] = [
    0x4E, 0x98, 0xC9, 0x10, 0xB2, 0xA9, 0x88, 0xD7, 0x92, 0xFB, 0x5A, 0xA3, 0x3E, 0x8E, 0xF7, 0x86,
];

/// A connection over TCP that has a session key, as a named pipe does, and whether SMB encrypts it.
struct Keyed(StreamTransport<DuplexStream>, bool);

impl Transport for Keyed {
    type Reader = <StreamTransport<DuplexStream> as Transport>::Reader;
    type Writer = <StreamTransport<DuplexStream> as Transport>::Writer;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.0.split()
    }

    fn session_key(&self) -> Option<SessionKey> {
        Some(SessionKey::new(SESSION_KEY))
    }

    fn is_encrypted(&self) -> bool {
        self.1
    }
}

/// Services per `REnumServicesStatusW` response, so that the client pages.
const ENUM_PAGE: usize = 2;
/// Every service's process ID while it runs.
const PROCESS_ID: u32 = 4242;

#[derive(Clone, Default)]
struct Svc {
    name: String,
    display_name: String,
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: String,
    start_name: String,
    /// As it came.
    password: Option<Vec<u8>>,
    dependencies: Vec<String>,
    description: Option<String>,
    delayed_auto_start: bool,
    state: u32,
    start_args: Vec<String>,
    security: Vec<u8>,
    deleted: bool,
    /// How many looks at its status a change of state takes; `u32::MAX` never ends.
    stop_looks: u32,
    start_looks: u32,
    looks_left: u32,
    /// The codes it stops with instead of running, and those of its status.
    fails_with: Option<(u32, u32)>,
    exit_codes: (u32, u32),
    /// Somebody else does what the next control or start asks for, just before it.
    is_raced: bool,
    /// Nobody may open it.
    is_protected: bool,
    /// A service that somebody else starts just before this one is told to stop.
    brings: Option<String>,
}

impl Svc {
    fn status(&self) -> ServiceStatus {
        ServiceStatus {
            service_type: self.service_type,
            current_state: self.state,
            controls_accepted: if self.state == current_state::RUNNING { 1 } else { 0 },
            win32_exit_code: self.exit_codes.0,
            service_specific_exit_code: self.exit_codes.1,
            // The pace of the client stays the fastest one.
            wait_hint: self.looks_left.min(400),
            ..ServiceStatus::default()
        }
    }

    fn change(&mut self, looks: u32, pending: u32, end: u32) {
        self.looks_left = looks;
        self.state = if looks == 0 { end } else { pending };
    }

    /// A look at the status, which moves a pending change on.
    fn look(&mut self) -> ServiceStatus {
        if matches!(self.state, current_state::START_PENDING | current_state::STOP_PENDING) {
            if self.looks_left != u32::MAX {
                self.looks_left -= 1;
            }
            if self.looks_left == 0 {
                self.state = match (self.state, self.fails_with) {
                    (current_state::START_PENDING, None) => current_state::RUNNING,
                    (current_state::START_PENDING, Some(codes)) => {
                        self.exit_codes = codes;
                        current_state::STOPPED
                    }
                    _ => current_state::STOPPED,
                };
            }
        }
        self.status()
    }
}

/// What a handle is open on: the manager, or a service by lowercase name.
#[derive(Clone)]
enum Target {
    Manager,
    Service(String),
}

#[derive(Default)]
struct State {
    /// In creation order.
    services: Vec<Svc>,
    handles: HashMap<Uuid, (Target, u32)>,
    /// What the client asked for, such as `stop Web`.
    log: Vec<String>,
}

impl State {
    fn direct_dependents<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Svc> + 'a {
        let depends = |s: &&Svc| s.dependencies.iter().any(|d| d.eq_ignore_ascii_case(name));
        self.services.iter().filter(depends)
    }

    /// Those that depend on a service, each after those that depend on it.
    fn dependents(&self, name: &str, found: &mut Vec<Svc>) {
        for service in self.direct_dependents(name) {
            self.dependents(&service.name, found);
            if !found.iter().any(|f| f.name == service.name) {
                found.push(service.clone());
            }
        }
    }

    fn stop(&mut self, handle: &ContextHandle) -> Result<ServiceStatus, u32> {
        let name = self.service(handle, access::SERVICE_STOP)?.name.clone();
        self.log.push(format!("stop {name}"));
        let brought = self.service(handle, access::SERVICE_STOP)?.brings.take();
        if let Some(index) = brought.and_then(|b| self.find(&b)) {
            self.services[index].state = current_state::RUNNING;
        }
        let is_needed = self.direct_dependents(&name).any(|s| s.state != current_state::STOPPED);
        let svc = self.service(handle, access::SERVICE_STOP)?;
        if std::mem::take(&mut svc.is_raced) {
            svc.state = current_state::STOPPED;
        }
        match svc.state {
            current_state::STOPPED => Err(error::SERVICE_NOT_ACTIVE),
            current_state::RUNNING if is_needed => Err(error::DEPENDENT_SERVICES_RUNNING),
            current_state::RUNNING => {
                svc.change(svc.stop_looks, current_state::STOP_PENDING, current_state::STOPPED);
                Ok(svc.status())
            }
            _ => Err(error::SERVICE_CANNOT_ACCEPT_CTRL),
        }
    }

    fn start(&mut self, handle: &ContextHandle, args: Vec<String>) -> u32 {
        let (name, dependencies) = match self.service(handle, access::SERVICE_START) {
            Ok(svc) => (svc.name.clone(), svc.dependencies.clone()),
            Err(code) => return code,
        };
        self.log.push(format!("start {name}"));
        let is_running = |d: &String| {
            self.find(d)
                .is_some_and(|i| self.services[i].state == current_state::RUNNING)
        };
        let can_run = dependencies.iter().all(is_running);
        let svc = self.service(handle, access::SERVICE_START).unwrap();
        if std::mem::take(&mut svc.is_raced) {
            svc.state = current_state::RUNNING;
        }
        if svc.state != current_state::STOPPED {
            return error::SERVICE_ALREADY_RUNNING;
        }
        if !can_run {
            return error::SERVICE_DEPENDENCY_FAIL;
        }
        svc.change(svc.start_looks, current_state::START_PENDING, current_state::RUNNING);
        svc.start_args = args;
        error::SUCCESS
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.services.iter().position(|s| s.name.eq_ignore_ascii_case(name))
    }

    fn service(&mut self, handle: &ContextHandle, wanted: u32) -> Result<&mut Svc, u32> {
        let (target, granted) = self.handles.get(&handle.uuid).cloned().ok_or(error::INVALID_HANDLE)?;
        let Target::Service(name) = target else {
            return Err(error::INVALID_HANDLE);
        };
        if granted & wanted != wanted {
            return Err(error::ACCESS_DENIED);
        }
        let index = self.find(&name).ok_or(error::INVALID_HANDLE)?;
        Ok(&mut self.services[index])
    }
}

struct Svcctl {
    state: Mutex<State>,
    next_handle: AtomicU32,
    /// Enumerations give their first page again and again.
    stuck: AtomicBool,
}

fn wide(s: &str) -> Option<WideString> {
    Some(WideString::from(s))
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// `ENUM_SERVICE_STATUSW` entries, their strings after them, offsets from the buffer's start.
fn enum_buffer(services: &[Svc]) -> Vec<u8> {
    let mut fixed = Vec::new();
    let mut strings = Vec::new();
    let base = services.len() * 36;
    for svc in services {
        let status = svc.status();
        let name_at = base + strings.len();
        strings.extend(utf16z(&svc.name));
        let display_at = base + strings.len();
        strings.extend(utf16z(&svc.display_name));
        for field in [
            u32::try_from(name_at).unwrap(),
            u32::try_from(display_at).unwrap(),
            status.service_type,
            status.current_state,
            status.controls_accepted,
            status.win32_exit_code,
            status.service_specific_exit_code,
            status.check_point,
            status.wait_hint,
        ] {
            fixed.extend(field.to_le_bytes());
        }
    }
    fixed.extend(strings);
    fixed
}

fn self_relative_sd(owner_rid: u8) -> Vec<u8> {
    // Revision 1, SE_SELF_RELATIVE, a pattern after the header: 700 bytes, more than the client's first 512.
    let mut sd = vec![1, 0, 0x00, 0x80];
    sd.resize(700, owner_rid);
    sd
}

impl Svcctl {
    fn new() -> Self {
        let svc = |name: &str, display: &str, state: u32, dependencies: &[&str]| Svc {
            name: name.to_owned(),
            display_name: display.to_owned(),
            service_type: service_type::WIN32_OWN_PROCESS,
            start_type: start_type::AUTO_START,
            error_control: error_control::NORMAL,
            binary_path_name: format!("C:\\Windows\\System32\\{name}.exe"),
            start_name: "LocalSystem".to_owned(),
            dependencies: dependencies.iter().map(|d| (*d).to_owned()).collect(),
            state,
            security: self_relative_sd(1),
            ..Svc::default()
        };
        Self {
            state: Mutex::new(State {
                services: vec![
                    svc("RpcSs", "Remote Procedure Call (RPC)", current_state::RUNNING, &[]),
                    svc("LanmanServer", "Server", current_state::RUNNING, &["RpcSs"]),
                    svc("Spooler", "Print Spooler", current_state::STOPPED, &["RpcSs"]),
                    svc("W32Time", "Windows Time", current_state::RUNNING, &[]),
                    svc("WinRM", "Windows Remote Management", current_state::STOPPED, &["RpcSs"]),
                ],
                handles: HashMap::new(),
                log: Vec::new(),
            }),
            next_handle: AtomicU32::new(1),
            stuck: AtomicBool::new(false),
        }
    }

    fn open(&self, state: &mut State, target: Target, access: u32) -> ContextHandle {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let uuid = Uuid::new(n, 0x5343, 0x4D52, [0x80, 0, 0, 0, 0, 0, 0, 2]);
        state.handles.insert(uuid, (target, access));
        ContextHandle { attributes: 0, uuid }
    }

    #[expect(clippy::too_many_lines, reason = "one arm per method")]
    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        match opnum {
            OPNUM_OPEN_SC_MANAGER_W => {
                let _machine: Option<WideString> = d.read_value()?;
                let database: Option<WideString> = d.read_value()?;
                assert!(database.is_none(), "the active database");
                let wanted: u32 = d.read_value()?;
                e.write_value(&self.open(state, Target::Manager, wanted)).unwrap();
                e.write_value(&error::SUCCESS).unwrap();
            }
            OPNUM_OPEN_SERVICE_W | OPNUM_CREATE_SERVICE_W => {
                let manager: ContextHandle = d.read_value()?;
                let name: WideString = d.read_value()?;
                let create = opnum == OPNUM_CREATE_SERVICE_W;
                let mut new = None;
                if create {
                    let display: Option<WideString> = d.read_value()?;
                    let wanted: u32 = d.read_value()?;
                    let mut svc = Svc {
                        name: name.0.clone(),
                        display_name: display.map_or_else(|| name.0.clone(), |d| d.0),
                        service_type: d.read_value()?,
                        start_type: d.read_value()?,
                        error_control: d.read_value()?,
                        binary_path_name: d.read_value::<WideString>()?.0,
                        state: current_state::STOPPED,
                        security: self_relative_sd(2),
                        ..Svc::default()
                    };
                    let _group: Option<WideString> = d.read_value()?;
                    let _tag: Option<u32> = d.read_value()?;
                    let _dependencies: Option<Vec<u8>> = d.read_value()?;
                    let _size: u32 = d.read_value()?;
                    let start_name: Option<WideString> = d.read_value()?;
                    svc.start_name = start_name.map_or_else(|| "LocalSystem".to_owned(), |s| s.0);
                    svc.password = d.read_value()?;
                    let _size: u32 = d.read_value()?;
                    new = Some((svc, wanted));
                }
                let wanted = match &new {
                    Some((_, wanted)) => *wanted,
                    None => d.read_value()?,
                };
                let manager = state.handles.get(&manager.uuid).cloned();
                let result = match manager {
                    Some((Target::Manager, granted)) => match (state.find(&name.0), new) {
                        (Some(i), _) if state.services[i].deleted => Err(error::SERVICE_MARKED_FOR_DELETE),
                        (Some(_), Some(_)) => Err(error::SERVICE_EXISTS),
                        (Some(i), None) if state.services[i].is_protected => Err(error::ACCESS_DENIED),
                        (Some(i), None) => Ok(state.services[i].name.to_lowercase()),
                        (None, None) => Err(error::SERVICE_DOES_NOT_EXIST),
                        (None, Some(_)) if granted & access::SC_MANAGER_CREATE_SERVICE == 0 => {
                            Err(error::ACCESS_DENIED)
                        }
                        (None, Some((svc, _))) => {
                            let key = svc.name.to_lowercase();
                            state.services.push(svc);
                            Ok(key)
                        }
                    },
                    _ => Err(error::INVALID_HANDLE),
                };
                if create {
                    e.write_value(&None::<u32>).unwrap();
                }
                match result {
                    Ok(key) => {
                        e.write_value(&self.open(state, Target::Service(key), wanted)).unwrap();
                        e.write_value(&error::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&ContextHandle::default()).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_CLOSE_SERVICE_HANDLE => {
                let handle: ContextHandle = d.read_value()?;
                let closed = state.handles.remove(&handle.uuid);
                // A service marked for deletion goes with its last handle.
                if let Some((Target::Service(name), _)) = &closed {
                    let open = state
                        .handles
                        .values()
                        .any(|(t, _)| matches!(t, Target::Service(n) if n == name));
                    if !open {
                        state
                            .services
                            .retain(|s| !(s.deleted && s.name.eq_ignore_ascii_case(name)));
                    }
                }
                e.write_value(&ContextHandle::default()).unwrap();
                e.write_value(&if closed.is_some() {
                    error::SUCCESS
                } else {
                    error::INVALID_HANDLE
                })
                .unwrap();
            }
            OPNUM_QUERY_SERVICE_STATUS | OPNUM_CONTROL_SERVICE => {
                let handle: ContextHandle = d.read_value()?;
                let result = if opnum == OPNUM_CONTROL_SERVICE {
                    let code: u32 = d.read_value()?;
                    if code == control::STOP {
                        state.stop(&handle)
                    } else {
                        let service = state.service(&handle, access::SERVICE_INTERROGATE);
                        service.and_then(|svc| match svc.state {
                            current_state::STOPPED => Err(error::SERVICE_NOT_ACTIVE),
                            _ => Ok(svc.status()),
                        })
                    }
                } else {
                    state.service(&handle, access::SERVICE_QUERY_STATUS).map(Svc::look)
                };
                let (status, code) = match result {
                    Ok(status) => (status, error::SUCCESS),
                    Err(code) => (ServiceStatus::default(), code),
                };
                e.write_value(&status).unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_QUERY_SERVICE_STATUS_EX => {
                let handle: ContextHandle = d.read_value()?;
                let level: NdrEnum = d.read_value()?;
                assert_eq!(level, NdrEnum(0), "SC_STATUS_PROCESS_INFO");
                let size: u32 = d.read_value()?;
                let result = state
                    .service(&handle, access::SERVICE_QUERY_STATUS)
                    .map(|svc| svc.clone());
                let mut buffer = vec![0; size as usize];
                let code = match result {
                    Ok(svc) => {
                        let s = svc.status();
                        let pid = if svc.state == current_state::RUNNING {
                            PROCESS_ID
                        } else {
                            0
                        };
                        let fields = [
                            s.service_type,
                            s.current_state,
                            s.controls_accepted,
                            s.win32_exit_code,
                            s.service_specific_exit_code,
                            s.check_point,
                            s.wait_hint,
                            pid,
                            0,
                        ];
                        for (i, field) in fields.iter().enumerate() {
                            buffer[4 * i..4 * i + 4].copy_from_slice(&field.to_le_bytes());
                        }
                        error::SUCCESS
                    }
                    Err(code) => code,
                };
                e.write_value(&buffer).unwrap();
                e.write_value(&36u32).unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_QUERY_SERVICE_CONFIG_W => {
                let handle: ContextHandle = d.read_value()?;
                let _size: u32 = d.read_value()?;
                match state.service(&handle, access::SERVICE_QUERY_CONFIG) {
                    Ok(svc) => {
                        e.write_value(&ServiceConfigNdr {
                            service_type: svc.service_type,
                            start_type: svc.start_type,
                            error_control: svc.error_control,
                            binary_path_name: wide(&svc.binary_path_name),
                            load_order_group: wide(""),
                            tag_id: 0,
                            dependencies: wide(&svc.dependencies.join("/")),
                            service_start_name: wide(&svc.start_name),
                            display_name: wide(&svc.display_name),
                        })
                        .unwrap();
                        e.write_value(&0u32).unwrap();
                        e.write_value(&error::SUCCESS).unwrap();
                    }
                    Err(code) => {
                        e.write_value(&ServiceConfigNdr::default()).unwrap();
                        e.write_value(&0u32).unwrap();
                        e.write_value(&code).unwrap();
                    }
                }
            }
            OPNUM_CHANGE_SERVICE_CONFIG_W => {
                let handle: ContextHandle = d.read_value()?;
                let new_type: u32 = d.read_value()?;
                let new_start: u32 = d.read_value()?;
                let new_error: u32 = d.read_value()?;
                let binary: Option<WideString> = d.read_value()?;
                let _group: Option<WideString> = d.read_value()?;
                let _tag: Option<u32> = d.read_value()?;
                let _dependencies: Option<Vec<u8>> = d.read_value()?;
                let _size: u32 = d.read_value()?;
                let start_name: Option<WideString> = d.read_value()?;
                let password: Option<Vec<u8>> = d.read_value()?;
                let _size: u32 = d.read_value()?;
                let display: Option<WideString> = d.read_value()?;
                let code = match state.service(&handle, access::SERVICE_CHANGE_CONFIG) {
                    Ok(svc) => {
                        let keep = |new: u32, old: u32| if new == SERVICE_NO_CHANGE { old } else { new };
                        svc.service_type = keep(new_type, svc.service_type);
                        svc.start_type = keep(new_start, svc.start_type);
                        svc.error_control = keep(new_error, svc.error_control);
                        if let Some(binary) = binary {
                            svc.binary_path_name = binary.0;
                        }
                        if let Some(display) = display {
                            svc.display_name = display.0;
                        }
                        if let Some(start_name) = start_name {
                            svc.start_name = start_name.0;
                        }
                        if password.is_some() {
                            svc.password = password;
                        }
                        error::SUCCESS
                    }
                    Err(code) => code,
                };
                e.write_value(&None::<u32>).unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_CHANGE_SERVICE_CONFIG2_W => {
                let handle: ContextHandle = d.read_value()?;
                let info: ConfigInfo = d.read_value()?;
                let code = match state.service(&handle, access::SERVICE_CHANGE_CONFIG) {
                    Ok(svc) => {
                        match info.info {
                            Config2Info::Description(description) => {
                                svc.description = description
                                    .and_then(|d| d.description)
                                    .map(|d| d.0)
                                    .filter(|d| !d.is_empty());
                            }
                            Config2Info::DelayedAutoStart(info) => {
                                svc.delayed_auto_start = info.is_some_and(|i| i.delayed_auto_start != 0);
                            }
                        }
                        error::SUCCESS
                    }
                    Err(code) => code,
                };
                e.write_value(&code).unwrap();
            }
            OPNUM_QUERY_SERVICE_CONFIG2_W | OPNUM_QUERY_SERVICE_OBJECT_SECURITY => {
                let handle: ContextHandle = d.read_value()?;
                let level: u32 = d.read_value()?;
                let size: u32 = d.read_value()?;
                let (wanted, security) = if opnum == OPNUM_QUERY_SERVICE_OBJECT_SECURITY {
                    assert_eq!(level, security_information::OWNER | security_information::DACL);
                    (access::READ_CONTROL, true)
                } else {
                    (access::SERVICE_QUERY_CONFIG, false)
                };
                let content = state.service(&handle, wanted).map(|svc| {
                    if security {
                        svc.security.clone()
                    } else if level == config2_level::DESCRIPTION {
                        // SERVICE_DESCRIPTION_WOW64: the offset of the string, then the string.
                        svc.description.as_deref().map_or_else(
                            || vec![0; 4],
                            |text| [8u32.to_le_bytes().to_vec(), vec![0; 4], utf16z(text)].concat(),
                        )
                    } else {
                        u32::from(svc.delayed_auto_start).to_le_bytes().to_vec()
                    }
                });
                let (buffer, needed, code) = match content {
                    Err(code) => (vec![0; size as usize], 0, code),
                    Ok(content) if content.len() > size as usize => {
                        let needed = u32::try_from(content.len()).unwrap();
                        (vec![0; size as usize], needed, error::INSUFFICIENT_BUFFER)
                    }
                    Ok(mut content) => {
                        let needed = u32::try_from(content.len()).unwrap();
                        content.resize(size as usize, 0);
                        if security {
                            content.truncate(needed as usize);
                        }
                        (content, needed, error::SUCCESS)
                    }
                };
                e.write_value(&buffer).unwrap();
                e.write_value(&needed).unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_SET_SERVICE_OBJECT_SECURITY => {
                let handle: ContextHandle = d.read_value()?;
                let _information: u32 = d.read_value()?;
                let descriptor: Vec<u8> = d.read_value()?;
                let size: u32 = d.read_value()?;
                assert_eq!(size as usize, descriptor.len());
                let code = match state.service(&handle, access::WRITE_DAC) {
                    Ok(svc) => {
                        svc.security = descriptor;
                        error::SUCCESS
                    }
                    Err(code) => code,
                };
                e.write_value(&code).unwrap();
            }
            OPNUM_START_SERVICE_W => {
                let handle: ContextHandle = d.read_value()?;
                let argc: u32 = d.read_value()?;
                let argv: Option<Vec<StringPtr>> = d.read_value()?;
                let args: Vec<String> = argv
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| a.string.map(|s| s.0).unwrap_or_default())
                    .collect();
                assert_eq!(args.len(), argc as usize);
                e.write_value(&state.start(&handle, args)).unwrap();
            }
            OPNUM_DELETE_SERVICE => {
                let handle: ContextHandle = d.read_value()?;
                let code = match state.service(&handle, access::DELETE) {
                    Ok(svc) if svc.deleted => error::SERVICE_MARKED_FOR_DELETE,
                    Ok(svc) => {
                        svc.deleted = true;
                        error::SUCCESS
                    }
                    Err(code) => code,
                };
                e.write_value(&code).unwrap();
            }
            OPNUM_ENUM_SERVICES_STATUS_W => {
                let manager: ContextHandle = d.read_value()?;
                let wanted_type: u32 = d.read_value()?;
                let wanted_state: u32 = d.read_value()?;
                let size: u32 = d.read_value()?;
                let resume: Option<u32> = d.read_value()?;
                let is_manager = matches!(state.handles.get(&manager.uuid), Some((Target::Manager, _)));
                let matching: Vec<Svc> = state
                    .services
                    .iter()
                    .filter(|s| s.service_type & wanted_type != 0)
                    .filter(|s| match wanted_state {
                        service_state::ACTIVE => s.state != current_state::STOPPED,
                        service_state::INACTIVE => s.state == current_state::STOPPED,
                        _ => true,
                    })
                    .cloned()
                    .collect();
                let stuck = self.stuck.load(Ordering::SeqCst);
                let start = if stuck { 0 } else { resume.unwrap_or(0) as usize };
                let page: Vec<Svc> = matching.iter().skip(start).take(ENUM_PAGE).cloned().collect();
                let next = if stuck { 0 } else { start + page.len() };
                let more = next < matching.len();
                let mut buffer = enum_buffer(&page);
                buffer.resize(size as usize, 0);
                let code = if !is_manager {
                    error::INVALID_HANDLE
                } else if more {
                    error::MORE_DATA
                } else {
                    error::SUCCESS
                };
                e.write_value(&buffer).unwrap();
                e.write_value(&if more { 100u32 } else { 0 }).unwrap();
                e.write_value(&u32::try_from(page.len()).unwrap()).unwrap();
                e.write_value(&Some(u32::try_from(if more { next } else { 0 }).unwrap()))
                    .unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_ENUM_DEPENDENT_SERVICES_W => {
                let handle: ContextHandle = d.read_value()?;
                let wanted_state: u32 = d.read_value()?;
                let size: u32 = d.read_value()?;
                let name = state
                    .service(&handle, access::SERVICE_ENUMERATE_DEPENDENTS)
                    .map(|svc| svc.name.clone());
                let mut dependents = Vec::new();
                if let Ok(name) = &name {
                    state.dependents(name, &mut dependents);
                }
                dependents.retain(|s| wanted_state != service_state::ACTIVE || s.state != current_state::STOPPED);
                let content = enum_buffer(&dependents);
                let needed = u32::try_from(content.len()).unwrap();
                let (mut buffer, returned, code) = match name {
                    Err(code) => (Vec::new(), 0, code),
                    Ok(_) if needed > size => (Vec::new(), 0, error::MORE_DATA),
                    Ok(_) => (content, u32::try_from(dependents.len()).unwrap(), error::SUCCESS),
                };
                buffer.resize(size as usize, 0);
                e.write_value(&buffer).unwrap();
                e.write_value(&needed).unwrap();
                e.write_value(&returned).unwrap();
                e.write_value(&code).unwrap();
            }
            OPNUM_GET_SERVICE_DISPLAY_NAME_W | OPNUM_GET_SERVICE_KEY_NAME_W => {
                let _manager: ContextHandle = d.read_value()?;
                let name: WideString = d.read_value()?;
                let _chars: u32 = d.read_value()?;
                let found = state.services.iter().find_map(|s| {
                    if opnum == OPNUM_GET_SERVICE_DISPLAY_NAME_W {
                        s.name.eq_ignore_ascii_case(&name.0).then(|| s.display_name.clone())
                    } else {
                        s.display_name.eq_ignore_ascii_case(&name.0).then(|| s.name.clone())
                    }
                });
                let (text, code) =
                    found.map_or((String::new(), error::SERVICE_DOES_NOT_EXIST), |t| (t, error::SUCCESS));
                e.write_value(&WideString(text.clone())).unwrap();
                e.write_value(&u32::try_from(text.encode_utf16().count()).unwrap())
                    .unwrap();
                e.write_value(&code).unwrap();
            }
            _ => return Ok(Vec::new()),
        }
        Ok(e.into_inner())
    }
}

impl Service for Svcctl {
    fn interface(&self) -> SyntaxId {
        SVCCTL
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match self.dispatch(call.syntax, opnum, stub) {
            Ok(response) if response.is_empty() => Err(status::NCA_S_OP_RNG_ERROR),
            Ok(response) => Ok(response),
            Err(_) => Err(status::RPC_X_BAD_STUB_DATA),
        }
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn svcctl_against_the_test_server() {
    let svcctl = Arc::new(Svcctl::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&svcctl) as Arc<dyn Service>]);
    let server = Server::new(services, config);

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![SVCCTL])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&SVCCTL).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let scm = ScmClient::new(rpc);
        let manager = scm
            .open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_ENUMERATE_SERVICE)
            .await
            .unwrap();

        // Five services, two per page: three calls.
        let all = scm
            .enum_services(&manager, service_type::WIN32, service_state::ALL)
            .await
            .unwrap();
        let names: Vec<&str> = all.iter().map(|s| s.service_name.as_str()).collect();
        assert_eq!(names, ["RpcSs", "LanmanServer", "Spooler", "W32Time", "WinRM"]);
        assert_eq!(all[2].display_name, "Print Spooler");
        assert_eq!(all[2].status.current_state, current_state::STOPPED);
        let running = scm
            .enum_services(&manager, service_type::WIN32, service_state::ACTIVE)
            .await
            .unwrap();
        assert_eq!(running.len(), 3);
        assert!(
            scm.enum_services(&manager, service_type::DRIVER, service_state::ALL)
                .await
                .unwrap()
                .is_empty()
        );

        // A server that never moves on: the client asked for ever, and kept every page.
        svcctl.stuck.store(true, Ordering::SeqCst);
        let all = scm.enum_services(&manager, service_type::WIN32, service_state::ALL);
        let stuck = tokio::time::timeout(Duration::from_secs(10), all).await;
        svcctl.stuck.store(false, Ordering::SeqCst);
        assert_eq!(
            status_of(stuck.expect("the enumeration ends").unwrap_err()),
            error::MORE_DATA
        );

        assert_eq!(scm.display_name(&manager, "spooler").await.unwrap(), "Print Spooler");
        assert_eq!(scm.key_name(&manager, "Windows Time").await.unwrap(), "W32Time");
        let missing = scm.display_name(&manager, "Nope").await.unwrap_err();
        assert_eq!(status_of(missing), error::SERVICE_DOES_NOT_EXIST);

        // Reads of an existing service.
        let rpcss = scm
            .open_service(
                &manager,
                "rpcss",
                access::SERVICE_QUERY_CONFIG | access::SERVICE_ENUMERATE_DEPENDENTS,
            )
            .await
            .unwrap();
        let config = scm.query_config(&rpcss).await.unwrap();
        assert_eq!(config.display_name, "Remote Procedure Call (RPC)");
        assert_eq!(config.start_type, start_type::AUTO_START);
        let dependents = scm.dependent_services(&rpcss, service_state::ALL).await.unwrap();
        let names: Vec<&str> = dependents.iter().map(|s| s.service_name.as_str()).collect();
        assert_eq!(names, ["LanmanServer", "Spooler", "WinRM"]);
        // SERVICE_QUERY_STATUS was not asked for.
        assert_eq!(
            status_of(scm.query_status(&rpcss).await.unwrap_err()),
            error::ACCESS_DENIED
        );
        let lanman = scm
            .open_service(&manager, "LanmanServer", access::SERVICE_QUERY_CONFIG)
            .await
            .unwrap();
        assert_eq!(scm.query_config(&lanman).await.unwrap().dependencies, ["RpcSs"]);
        scm.close(&lanman).await.unwrap();
        scm.close(&rpcss).await.unwrap();
        let missing = scm.open_service(&manager, "Nope", access::SERVICE_QUERY_CONFIG).await;
        assert_eq!(status_of(missing.unwrap_err()), error::SERVICE_DOES_NOT_EXIST);

        // Creating needs SC_MANAGER_CREATE_SERVICE.
        let name = if ndr64 { "IronTest64" } else { "IronTest20" };
        let new = NewService {
            service_name: name,
            display_name: Some("Iron test service"),
            service_type: service_type::WIN32_OWN_PROCESS,
            start_type: start_type::DEMAND_START,
            error_control: error_control::IGNORE,
            binary_path_name: "C:\\iron\\svc.exe --run",
            service_start_name: None,
            password: None,
        };
        let denied = scm.create_service(&manager, &new, access::SERVICE_ALL_ACCESS).await;
        assert_eq!(status_of(denied.unwrap_err()), error::ACCESS_DENIED);
        scm.close(&manager).await.unwrap();
        let manager = scm
            .open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_CREATE_SERVICE)
            .await
            .unwrap();
        let svc = scm
            .create_service(&manager, &new, access::SERVICE_ALL_ACCESS)
            .await
            .unwrap();
        let exists = scm.create_service(&manager, &new, access::SERVICE_ALL_ACCESS).await;
        assert_eq!(status_of(exists.unwrap_err()), error::SERVICE_EXISTS);

        let config = scm.query_config(&svc).await.unwrap();
        assert_eq!(config.binary_path_name, "C:\\iron\\svc.exe --run");
        assert_eq!(config.service_start_name, "LocalSystem");
        assert!(config.dependencies.is_empty());
        scm.change_config(
            &svc,
            &ServiceConfigChange {
                start_type: start_type::AUTO_START,
                display_name: Some("Iron test service (renamed)"),
                ..ServiceConfigChange::default()
            },
        )
        .await
        .unwrap();
        let config = scm.query_config(&svc).await.unwrap();
        assert_eq!(config.start_type, start_type::AUTO_START);
        assert_eq!(config.error_control, error_control::IGNORE, "SERVICE_NO_CHANGE");
        assert_eq!(config.display_name, "Iron test service (renamed)");

        // Config2: a description longer than the client's first 512 bytes, and the delayed start.
        assert_eq!(scm.description(&svc).await.unwrap(), None);
        let description = "A service of the ironmsrpc tests. ".repeat(12);
        scm.change_config2(&svc, &ConfigInfo::description(Some(&description)))
            .await
            .unwrap();
        assert_eq!(
            scm.description(&svc).await.unwrap().as_deref(),
            Some(description.as_str())
        );
        assert!(!scm.delayed_auto_start(&svc).await.unwrap());
        scm.change_config2(&svc, &ConfigInfo::delayed_auto_start(true))
            .await
            .unwrap();
        assert!(scm.delayed_auto_start(&svc).await.unwrap());

        // Security: 700 bytes, then replaced.
        let sd = scm
            .object_security(&svc, security_information::OWNER | security_information::DACL)
            .await
            .unwrap();
        assert_eq!(sd, self_relative_sd(2));
        scm.set_object_security(&svc, security_information::DACL, &self_relative_sd(3))
            .await
            .unwrap();
        let sd = scm
            .object_security(&svc, security_information::OWNER | security_information::DACL)
            .await
            .unwrap();
        assert_eq!(sd, self_relative_sd(3));

        // Start, stop.
        assert_eq!(
            scm.query_status(&svc).await.unwrap().current_state,
            current_state::STOPPED
        );
        let stopped = scm.control_service(&svc, control::STOP).await.unwrap_err();
        assert_eq!(status_of(stopped), error::SERVICE_NOT_ACTIVE);
        scm.start_service(&svc, &["--verbose", "--port=8080"]).await.unwrap();
        let running = svcctl.state.lock().unwrap().find(name).unwrap();
        assert_eq!(
            svcctl.state.lock().unwrap().services[running].start_args,
            ["--verbose", "--port=8080"]
        );
        let again = scm.start_service(&svc, &[]).await.unwrap_err();
        assert_eq!(status_of(again), error::SERVICE_ALREADY_RUNNING);
        let process = scm.query_status_process(&svc).await.unwrap();
        assert_eq!(process.status.current_state, current_state::RUNNING);
        assert_eq!(process.process_id, PROCESS_ID);
        let status = scm.control_service(&svc, control::STOP).await.unwrap();
        assert_eq!(status.current_state, current_state::STOPPED);
        assert_eq!(scm.query_status_process(&svc).await.unwrap().process_id, 0);

        // Delete: marked while a handle is open, gone with the last one.
        let other = scm
            .open_service(&manager, name, access::SERVICE_QUERY_STATUS)
            .await
            .unwrap();
        scm.delete_service(&svc).await.unwrap();
        let twice = scm.delete_service(&svc).await.unwrap_err();
        assert_eq!(status_of(twice), error::SERVICE_MARKED_FOR_DELETE);
        scm.close(&svc).await.unwrap();
        let reopen = scm.open_service(&manager, name, access::SERVICE_QUERY_STATUS).await;
        assert_eq!(status_of(reopen.unwrap_err()), error::SERVICE_MARKED_FOR_DELETE);
        scm.close(&other).await.unwrap();
        let reopen = scm.open_service(&manager, name, access::SERVICE_QUERY_STATUS).await;
        assert_eq!(status_of(reopen.unwrap_err()), error::SERVICE_DOES_NOT_EXIST);

        // A closed handle is gone.
        assert_eq!(
            status_of(scm.query_status(&other).await.unwrap_err()),
            error::INVALID_HANDLE
        );
        scm.close(&manager).await.unwrap();
        scm.into_rpc().close().await.unwrap();
    }
    let state = svcctl.state.lock().unwrap();
    assert!(state.handles.is_empty(), "every handle closed");
    assert_eq!(state.services.len(), 5);
}

/// Changes the account of a service on a connection with this level; its password as the server got it.
async fn change_account<T: Transport>(
    svcctl: &Svcctl,
    transport: T,
    level: AuthLevel,
) -> (Result<(), Error>, Option<Vec<u8>>) {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(vec![SVCCTL]).with_auth_level(level);
    let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
    let scm = ScmClient::new(RpcClient::bind(transport, binder).await.unwrap());
    let manager = scm.open_sc_manager(access::SC_MANAGER_CONNECT).await.unwrap();
    let service = scm
        .open_service(&manager, "Spooler", access::SERVICE_CHANGE_CONFIG)
        .await
        .unwrap();
    let change = ServiceConfigChange {
        service_start_name: Some(r".\svc"),
        password: Some(ServicePassword("secret")),
        ..ServiceConfigChange::default()
    };
    let result = scm.change_config(&service, &change).await;
    let state = svcctl.state.lock().unwrap();
    let spooler = &state.services[state.find("Spooler").unwrap()];
    assert_eq!(spooler.start_name == r".\svc", result.is_ok());
    (result, spooler.password.clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_password_of_a_service() {
    let clear = utf16z("secret");
    let authenticator = Arc::new(SspiAuthenticator::new(
        "TESTSERVER",
        vec![User::new("alice", "EXAMPLE", "Passw0rd!")],
    ));
    // With a session key, and whether SMB encrypts: one that only signs leaves the password to DES.
    for (level, keyed, encrypted) in [
        (AuthLevel::PKT_INTEGRITY, false, false),
        (AuthLevel::PKT_INTEGRITY, true, false),
        (AuthLevel::PKT_INTEGRITY, true, true),
        (AuthLevel::PKT_PRIVACY, false, false),
        (AuthLevel::PKT_PRIVACY, true, false),
    ] {
        let svcctl = Arc::new(Svcctl::new());
        let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::clone(&authenticator) as _);
        let services = Services::new(vec![Arc::clone(&svcctl) as Arc<dyn Service>]);
        let server = Server::new(services, config);
        let stream = server.connect_in_memory();
        let (result, password) = if keyed {
            change_account(&svcctl, Keyed(stream, encrypted), level).await
        } else {
            change_account(&svcctl, stream, level).await
        };
        if level == AuthLevel::PKT_INTEGRITY && !encrypted {
            // Nothing is sent.
            assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
            assert_eq!(password, None);
            continue;
        }
        result.unwrap();
        let password = password.unwrap();
        if keyed {
            assert_ne!(password, clear);
            assert_eq!(decrypt_secret(&password, &SESSION_KEY), Some(clear.clone()));
        } else {
            assert_eq!(password, clear);
        }
    }
}

const TIME: Duration = Duration::from_secs(30);
const SHORT: Duration = Duration::from_millis(300);

/// `Db`, on which `Web` and `Report` depend, and `Cache` on `Web`; `Report` is stopped.
fn with_dependents() -> Arc<Svcctl> {
    let svcctl = Svcctl::new();
    for (name, dependency, state) in [
        ("Db", None, current_state::RUNNING),
        ("Web", Some("Db"), current_state::RUNNING),
        ("Cache", Some("Web"), current_state::RUNNING),
        ("Report", Some("Db"), current_state::STOPPED),
    ] {
        svcctl.state.lock().unwrap().services.push(Svc {
            name: name.to_owned(),
            dependencies: dependency.into_iter().map(str::to_owned).collect(),
            state,
            stop_looks: 3,
            start_looks: 2,
            ..Svc::default()
        });
    }
    Arc::new(svcctl)
}

impl Svcctl {
    fn set(&self, name: &str, change: impl FnOnce(&mut Svc)) {
        let mut state = self.state.lock().unwrap();
        let index = state.find(name).unwrap();
        change(&mut state.services[index]);
    }

    /// What was asked for since the last time.
    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().log)
    }

    /// The states of `Db`, `Web`, `Cache` and `Report`.
    fn states(&self) -> Vec<u32> {
        self.state.lock().unwrap().services[5..]
            .iter()
            .map(|s| s.state)
            .collect()
    }
}

async fn manager_of(svcctl: &Arc<Svcctl>) -> (ScmClient<StreamTransport<DuplexStream>>, ContextHandle) {
    let services = Services::new(vec![Arc::clone(svcctl) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![SVCCTL])).unwrap();
    let scm = ScmClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap());
    let manager = scm.open_sc_manager(access::SC_MANAGER_CONNECT).await.unwrap();
    (scm, manager)
}

fn text_of(error: Error) -> String {
    match error {
        Error::Protocol(text) => text,
        other => panic!("expected a text, got {other:?}"),
    }
}

const RAN: [u32; 4] = [
    current_state::RUNNING,
    current_state::RUNNING,
    current_state::RUNNING,
    current_state::STOPPED,
];
const RESTARTED: [&str; 6] = [
    "stop Cache",
    "stop Web",
    "stop Db",
    "start Db",
    "start Web",
    "start Cache",
];

#[tokio::test(flavor = "multi_thread")]
async fn restart_a_service() {
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;

    // The dependents first, each stopped before the next one; the stopped one is left alone.
    scm.restart_service(&manager, "Db", TIME).await.unwrap();
    assert_eq!(svcctl.take_log(), RESTARTED);
    assert_eq!(svcctl.states(), RAN);

    // Somebody else stops and starts them at the same time.
    for name in ["Db", "Web", "Cache"] {
        svcctl.set(name, |s| s.is_raced = true);
    }
    scm.restart_service(&manager, "Db", TIME).await.unwrap();
    assert_eq!(svcctl.take_log(), RESTARTED);
    svcctl.set("Report", |s| s.is_raced = true);
    scm.restart_service(&manager, "Report", TIME).await.unwrap();
    // It was stopped: it is only started.
    assert_eq!(svcctl.take_log(), ["start Report"]);
    scm.stop_with_dependents(&manager, "Report", TIME).await.unwrap();
    svcctl.take_log();

    // It is already stopping, or still starting.
    svcctl.set("Cache", |s| s.change(2, current_state::STOP_PENDING, 0));
    scm.restart_service(&manager, "Web", TIME).await.unwrap();
    // `Cache` was going to stop: it is not started.
    assert_eq!(svcctl.take_log(), ["stop Web", "start Web"]);
    svcctl.set("Cache", |s| s.change(4, current_state::START_PENDING, 0));
    scm.restart_service(&manager, "Cache", TIME).await.unwrap();
    let log = svcctl.take_log();
    assert!(log.len() > 2 && log[..2] == ["stop Cache", "stop Cache"], "{log:?}");
    assert_eq!(log.last().unwrap(), "start Cache");
    assert_eq!(svcctl.states(), RAN);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}

/// On the clock of the test, which goes on when there is nothing else to do.
#[tokio::test(start_paused = true)]
async fn a_restart_that_fails() {
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;

    // It stops instead of running; the dependents that ran are still told to start.
    svcctl.set("Db", |s| s.fails_with = Some((1066, 7)));
    let failed = scm.restart_service(&manager, "Db", TIME).await.unwrap_err();
    let text = text_of(failed);
    assert!(
        text.contains("Db") && text.contains("1066") && text.contains("(7 "),
        "{text}"
    );
    assert_eq!(svcctl.take_log(), RESTARTED);

    // It does not stop in time, but later: it starts again, then the one that depends on it.
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    svcctl.set("Web", |s| s.stop_looks = 12);
    let start = Instant::now();
    let late = scm.restart_service(&manager, "Web", SHORT).await.unwrap_err();
    assert!(start.elapsed() >= SHORT);
    let text = text_of(late);
    assert!(text.contains("the service Web to stop"), "{text}");
    assert_eq!(
        svcctl.take_log(),
        ["stop Cache", "stop Web", "start Web", "start Cache"]
    );
    assert_eq!(svcctl.states(), RAN);

    // It does not start in time. A dependent whose start fails does not keep the others from theirs.
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    svcctl.set("Web", |s| s.start_looks = u32::MAX);
    let late = scm
        .restart_service(&manager, "Db", Duration::from_secs(3))
        .await
        .unwrap_err();
    let text = text_of(late);
    assert!(text.contains("the service Web to run"), "{text}");
    assert_eq!(svcctl.take_log(), RESTARTED);

    let missing = scm.restart_service(&manager, "Nope", TIME).await.unwrap_err();
    assert_eq!(status_of(missing), error::SERVICE_DOES_NOT_EXIST);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}

/// On the clock of the test, which goes on when there is nothing else to do.
#[tokio::test(start_paused = true)]
async fn stop_and_wait() {
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    let stopped = scm.stop_with_dependents(&manager, "db", TIME).await.unwrap();
    assert_eq!(stopped, ["Cache", "Web"]);
    assert_eq!(svcctl.states(), [current_state::STOPPED; 4]);
    let again = scm.stop_with_dependents(&manager, "Db", TIME).await.unwrap();
    assert!(again.is_empty());

    let rights = access::SERVICE_START | access::SERVICE_QUERY_STATUS;
    let db = scm.open_service(&manager, "Db", rights).await.unwrap();
    scm.start_service(&db, &[]).await.unwrap();
    let status = scm.wait_for_state(&db, current_state::RUNNING, TIME).await.unwrap();
    assert_eq!(status.current_state, current_state::RUNNING);
    // Without end.
    scm.wait_for_state(&db, current_state::RUNNING, Duration::MAX)
        .await
        .unwrap();
    let late = scm.wait_for_state(&db, current_state::PAUSED, SHORT).await;
    assert!(text_of(late.unwrap_err()).contains("state 7"));
}

/// On the clock of the test, which goes on when there is nothing else to do.
#[tokio::test(start_paused = true)]
async fn a_stop_that_fails() {
    // It does not stop in time, but later.
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    svcctl.set("Db", |s| s.stop_looks = 20);
    let late = scm.stop_with_dependents(&manager, "Db", Duration::from_secs(1)).await;
    let text = text_of(late.unwrap_err());
    assert!(text.contains("the service Db to stop"), "{text}");
    assert_eq!(svcctl.take_log(), RESTARTED);
    assert_eq!(svcctl.states(), RAN);

    // A dependent does not: the service itself was not told to stop.
    svcctl.set("Web", |s| s.stop_looks = 20);
    let late = scm.stop_with_dependents(&manager, "Db", Duration::from_secs(1)).await;
    let text = text_of(late.unwrap_err());
    assert!(text.contains("the service Web to stop"), "{text}");
    let log = svcctl.take_log();
    assert_eq!(log[..2], ["stop Cache", "stop Web"]);
    assert!(!log.iter().any(|l| l.ends_with("Db")), "{log:?}");
    assert_eq!(log.iter().filter(|l| *l == "start Web").count(), 1, "{log:?}");
    assert_eq!(log.last().unwrap(), "start Cache");
    assert_eq!(svcctl.states(), RAN);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dependent_without_the_rights() {
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    // `Cache` comes before it.
    svcctl.set("Web", |s| s.is_protected = true);
    let refused = scm.stop_with_dependents(&manager, "Db", TIME).await.unwrap_err();
    assert_eq!(status_of(refused), error::ACCESS_DENIED);
    let refused = scm.restart_service(&manager, "Db", TIME).await.unwrap_err();
    assert_eq!(status_of(refused), error::ACCESS_DENIED);
    assert!(svcctl.take_log().is_empty());
    assert_eq!(svcctl.states(), RAN);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dependent_that_starts_meanwhile() {
    let stops = ["stop Cache", "stop Web", "stop Db", "stop Report", "stop Db"];
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    svcctl.set("Db", |s| s.brings = Some("Report".to_owned()));
    let stopped = scm.stop_with_dependents(&manager, "Db", TIME).await.unwrap();
    assert_eq!(stopped, ["Cache", "Web", "Report"]);
    assert_eq!(svcctl.take_log(), stops);

    // One that cannot be opened: those that stopped before start again, and the service still runs.
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    svcctl.set("Db", |s| s.brings = Some("Report".to_owned()));
    svcctl.set("Report", |s| s.is_protected = true);
    let refused = scm.restart_service(&manager, "Db", TIME).await.unwrap_err();
    assert_eq!(status_of(refused), error::ACCESS_DENIED);
    let mut log = stops[..3].to_vec();
    log.extend(["start Web", "start Cache"]);
    assert_eq!(svcctl.take_log(), log);
    assert_eq!(svcctl.states(), [current_state::RUNNING; 4]);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}

/// The clock is that of the test: it goes on when there is nothing else to do.
#[tokio::test(start_paused = true)]
async fn the_time_of_a_recovery() {
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    // It never stops, so that its dependents cannot start.
    svcctl.set("Db", |s| s.stop_looks = u32::MAX);
    let start = Instant::now();
    let late = scm.stop_with_dependents(&manager, "Db", Duration::from_secs(5)).await;
    let time = start.elapsed();
    let text = text_of(late.unwrap_err());
    assert!(text.contains("the service Db to stop"), "{text}");
    assert!(
        (Duration::from_secs(35)..Duration::from_secs(36)).contains(&time),
        "{time:?}"
    );
    assert_eq!(svcctl.take_log(), RESTARTED[..3]);

    // One limit for all: three dependents never run. The first uses up the time of the restart, the next the rest.
    let svcctl = with_dependents();
    let (scm, manager) = manager_of(&svcctl).await;
    for name in ["Web", "Cache", "Report"] {
        svcctl.set(name, |s| {
            s.state = current_state::RUNNING;
            s.dependencies = vec!["Db".to_owned()];
            s.start_looks = u32::MAX;
        });
    }
    let start = Instant::now();
    let late = scm.restart_service(&manager, "Db", Duration::from_secs(5)).await;
    let time = start.elapsed();
    let text = text_of(late.unwrap_err());
    assert!(text.contains("the service Report to run"), "{text}");
    assert!(
        (Duration::from_secs(35)..Duration::from_secs(36)).contains(&time),
        "{time:?}"
    );
    assert_eq!(svcctl.take_log()[4..], ["start Db", "start Report", "start Cache"]);
    assert_eq!(svcctl.state.lock().unwrap().handles.len(), 1, "handles left open");
}
