//! The methods that the test server answers through the messages of the crate. What each one is asked is kept as an
//! action, and the answers come from the same sessions.

use std::sync::atomic::Ordering;
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrEnum, NdrSyntax, VaryingArray, WideString};
use ironmsrpc_pdu::status::{NCA_S_OP_RNG_ERROR, RPC_X_BAD_STUB_DATA};
use ironmsrpc_tsts::*;

use crate::{E_HANDLE, E_INVALIDARG, Handle, LOGON_TIME, Lsm, SESSIONS, Session, WINSTATION_NOT_FOUND, session};

type Answer = Result<Vec<u8>, u32>;

/// `HRESULT_FROM_WIN32(WAIT_TIMEOUT)`.
pub(crate) const TIMEOUT: u32 = 0x8007_0102;
/// `E_NOTIMPL`.
pub(crate) const E_NOTIMPL: u32 = 0x8000_4001;
/// `HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION)`: a class that Windows no longer has.
pub(crate) const INVALID_FUNCTION: u32 = 0x8007_0001;
/// `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`.
pub(crate) const LISTENER_NOT_FOUND: u32 = 0x8007_0490;
/// The session has no user.
pub(crate) const NO_USER: u32 = 0x8007_03F0;
/// The target of a connection has no client.
pub(crate) const NO_CLIENT: u32 = 0x8007_1B9D;
/// `SEC_E_UNSUPPORTED_FUNCTION`: the session was opened without a certificate.
pub(crate) const NO_CERTIFICATE: u32 = 0x8009_0302;
/// `STATUS_NOT_IMPLEMENTED`.
pub(crate) const NOT_IMPLEMENTED: u32 = 0xC000_0002;
/// `STATUS_INVALID_BUFFER_SIZE`, as Windows has it for the information of a session.
pub(crate) const WRONG_SIZE: u32 = 0xC000_00E8;
/// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`.
const INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
pub(crate) const ACTIVITY: Uuid = Uuid::new(0xAC71_0000, 1, 2, [3; 8]);
/// Longer than the largest SID that Windows makes, so that the client asks again.
pub(crate) const LONG_SID_PARTS: u8 = 20;

/// Reads a request, lets `answer` make the response or a status, and writes it.
fn run<Q: Request>(syntax: NdrSyntax, stub: &[u8], answer: impl FnOnce(Q) -> Result<Q::Response, u32>) -> Answer {
    let request = Q::decode(syntax, stub).map_err(|_| RPC_X_BAD_STUB_DATA)?;
    let response = answer(request).unwrap_or_else(Q::Response::failed);
    Ok(response.encode(syntax).unwrap())
}

fn done() -> Result<StatusResponse, u32> {
    Ok(StatusResponse { status: 0 })
}

fn wide(text: &str) -> Option<WideString> {
    Some(WideString::from(text))
}

fn counters(counters: Vec<SessionCounter>) -> Vec<SessionCounter> {
    counters
        .into_iter()
        .map(|mut counter| {
            counter.header.succeeded = counter.header.id == counter::TOTAL_SESSIONS;
            if counter.header.succeeded {
                counter.value = 4;
                counter.start_time = FileTime(LOGON_TIME);
            }
            counter
        })
        .collect()
}

fn status_ex() -> ProtocolStatusEx {
    let mut status = ProtocolStatusEx::default();
    status.status.input.bytes = 77;
    status.counters = [5, 6];
    status
}

pub(crate) fn session_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    let of = |handle: &ContextHandle| match lsm.get(handle) {
        Some(Handle::Session(id)) => session(id).ok_or(WINSTATION_NOT_FOUND),
        _ => Err(E_HANDLE),
    };
    match opnum {
        ConnectSessionRequest::OPNUM => run(syntax, stub, |q: ConnectSessionRequest| {
            let to = of(&q.session)?;
            let target = session(q.target_session_id).ok_or(WINSTATION_NOT_FOUND)?;
            if target.state != state::ACTIVE {
                return Err(NO_CLIENT);
            }
            lsm.act(format!(
                "the client of {} to {} with {} characters",
                target.id,
                to.id,
                q.password.0.len()
            ));
            // Windows succeeds with 1.
            Ok(StatusResponse { status: 1 })
        }),
        GetUserNameRequest::OPNUM => run(syntax, stub, |q: GetUserNameRequest| {
            let (domain, user) = of(&q.session)?.user.ok_or(NO_USER)?;
            Ok(GetUserNameResponse {
                user_name: wide(user),
                domain: wide(domain),
                status: 0,
            })
        }),
        GetTerminalNameRequest::OPNUM => run(syntax, stub, |q: GetTerminalNameRequest| {
            Ok(GetTerminalNameResponse {
                terminal_name: wide(of(&q.session)?.name),
                status: 0,
            })
        }),
        GetTimesRequest::OPNUM => run(syntax, stub, |q: GetTimesRequest| {
            of(&q.session)?;
            Ok(GetTimesResponse {
                times: SessionTimes {
                    logon_time: FileTime(LOGON_TIME),
                    ..SessionTimes::default()
                },
                status: 0,
            })
        }),
        GetActivityIdRequest::OPNUM => run(syntax, stub, |q: GetActivityIdRequest| {
            of(&q.session)?;
            Ok(GetActivityIdResponse {
                activity_id: ACTIVITY,
                status: 0,
            })
        }),
        GetSessionCountersRequest::OPNUM => run(syntax, stub, |q: GetSessionCountersRequest| {
            Ok(GetSessionCountersResponse {
                counters: counters(q.counters),
                status: 0,
            })
        }),
        GetLoggedOnCountRequest::OPNUM => run(syntax, stub, |_: GetLoggedOnCountRequest| {
            Ok(GetLoggedOnCountResponse {
                user_sessions: 2,
                device_sessions: 0,
                status: 0,
            })
        }),
        GetSessionInformationExRequest::OPNUM => run(syntax, stub, |q: GetSessionInformationExRequest| {
            if q.level != 1 {
                return Err(E_INVALIDARG);
            }
            let s = session(q.session_id).ok_or(WINSTATION_NOT_FOUND)?;
            let (domain, user) = s.user.unwrap_or_default();
            let protocol_data = status_ex().to_bytes().unwrap();
            Ok(GetSessionInformationExResponse {
                information: SessionInformationEx {
                    session_state: s.state,
                    session_flags: if s.locked {
                        session_flags::LOCK
                    } else {
                        session_flags::UNLOCK
                    },
                    session_name: s.name.into(),
                    domain: domain.into(),
                    user_name: user.into(),
                    logon_time: FileTime(LOGON_TIME),
                    protocol_data_size: u32::try_from(protocol_data.len()).unwrap(),
                    protocol_data: Some(protocol_data),
                    ..SessionInformationEx::default()
                }
                .into(),
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

/// What an enumeration keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Filter {
    State(i32, bool),
    /// The user who calls is alice.
    Caller,
    Type(Uuid),
}

fn type_of(s: &Session) -> Uuid {
    match s.session_type {
        session_type::SERVICES => terminal_type::SERVICE,
        session_type::REMOTE_APP => terminal_type::REMOTE_APP,
        _ => terminal_type::REGULAR_DESKTOP,
    }
}

impl Filter {
    fn keeps(self, s: &Session) -> bool {
        match self {
            // The listeners are in no enumeration, so a filter for them changes nothing.
            Self::State(state::LISTEN, _) => true,
            Self::State(state, invert) => (s.state == state) != invert,
            Self::Caller => s.user.is_some_and(|(_, user)| user == "alice"),
            Self::Type(id) => type_of(s) == id,
        }
    }
}

fn level1(s: &Session) -> SessionLevel1 {
    SessionLevel1 {
        session_id: s.id,
        state: s.state,
        name: s.name.into(),
    }
}

fn level2(s: &Session) -> SessionLevel2 {
    SessionLevel2 {
        session_id: s.id,
        state: s.state,
        name: s.name.into(),
        source: 0,
        full_desktop: 1,
        // Windows leaves it empty, although the filter by type works.
        session_type: Uuid::default(),
    }
}

fn level3(s: &Session) -> SessionLevel3 {
    let protocol_data = status_ex().to_bytes().unwrap();
    SessionLevel3 {
        session_id: s.id,
        state: s.state,
        name: s.name.into(),
        source: 0,
        full_desktop: 1,
        // Windows leaves it empty, although the filter by type works.
        session_type: Uuid::default(),
        protocol_data_size: u32::try_from(protocol_data.len()).unwrap(),
        protocol_data: Some(protocol_data),
    }
}

pub(crate) fn enumeration_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    let add = |handle: &ContextHandle, filter: Filter| {
        if lsm.get(handle) != Some(Handle::Enumeration) {
            return Err(E_HANDLE);
        }
        lsm.filters.lock().unwrap().entry(handle.uuid).or_default().push(filter);
        done()
    };
    let kept = |handle: &ContextHandle| {
        if lsm.get(handle) != Some(Handle::Enumeration) {
            return Err(E_HANDLE);
        }
        let filters = lsm
            .filters
            .lock()
            .unwrap()
            .get(&handle.uuid)
            .cloned()
            .unwrap_or_default();
        let sessions = SESSIONS.iter().filter(|s| s.state != state::LISTEN);
        Ok(sessions.filter(move |s| filters.iter().all(|f| f.keeps(s))))
    };
    match opnum {
        FilterByStateRequest::OPNUM => run(syntax, stub, |q: FilterByStateRequest| {
            add(&q.enumeration, Filter::State(q.state, q.invert != 0))
        }),
        FilterByCallersNameRequest::OPNUM => run(syntax, stub, |q: FilterByCallersNameRequest| {
            add(&q.enumeration, Filter::Caller)
        }),
        FilterBySessionTypeRequest::OPNUM => run(syntax, stub, |q: FilterBySessionTypeRequest| {
            add(&q.enumeration, Filter::Type(q.session_type))
        }),
        EnumAddFilterRequest::OPNUM => run(syntax, stub, |q: EnumAddFilterRequest| {
            let filters = lsm.filters.lock().unwrap().get(&q.filter.uuid).cloned();
            for filter in filters.ok_or(E_HANDLE)? {
                add(&q.enumeration, filter)?;
            }
            done()
        }),
        GetEnumResultRequest::OPNUM => run(syntax, stub, |q: GetEnumResultRequest| {
            let sessions = kept(&q.enumeration)?;
            Ok(GetEnumResultResponse {
                sessions: Some(match q.level {
                    1 => sessions.map(|s| SessionInfo::Level1(level1(s)).into()).collect(),
                    // Level 3 is lowered.
                    2 | 3 => sessions.map(|s| SessionInfo::Level2(level2(s)).into()).collect(),
                    _ => return Err(E_INVALIDARG),
                }),
                status: 0,
            })
        }),
        GetEnumResultExRequest::OPNUM => run(syntax, stub, |q: GetEnumResultExRequest| {
            let sessions = kept(&q.enumeration)?;
            Ok(GetEnumResultExResponse {
                sessions: Some(match q.level {
                    1 => sessions.map(|s| SessionInfoEx::Level1(level1(s)).into()).collect(),
                    2 => sessions.map(|s| SessionInfoEx::Level2(level2(s)).into()).collect(),
                    3 => sessions.map(|s| SessionInfoEx::Level3(level3(s)).into()).collect(),
                    _ => return Err(E_INVALIDARG),
                }),
                status: 0,
            })
        }),
        GetSessionIdsRequest::OPNUM => run(syntax, stub, |q: GetSessionIdsRequest| {
            if !lsm.is_old() {
                return Err(E_NOTIMPL);
            }
            if q.filter != NdrEnum(SERVICES_SESSION_POPUP) {
                return Err(E_INVALIDARG);
            }
            let max = usize::try_from(q.max_entries).unwrap();
            Ok(GetSessionIdsResponse {
                session_ids: Some(SESSIONS.iter().map(|s| s.id).take(max).collect()),
                status: 0,
            })
        }),
        GetAllSessionsRequest::OPNUM => run(syntax, stub, |q: GetAllSessionsRequest| {
            let element = |s: &Session| match q.level {
                1 => ExecEnvInfo::Level1(ExecEnvLevel1 {
                    exec_env_id: s.id,
                    state: s.state,
                    session_name: s.name.into(),
                }),
                _ => ExecEnvInfo::Level2(ExecEnvLevel2 {
                    exec_env_id: s.id,
                    state: s.state,
                    session_name: s.name.into(),
                    abs_session_id: s.id,
                    user_name: s.user.unwrap_or_default().1.into(),
                    ..ExecEnvLevel2::default()
                }),
            };
            if !(1..=2).contains(&q.level) {
                // The highest level, for the next try.
                return Ok(GetAllSessionsResponse {
                    level: 2,
                    sessions: None,
                    status: E_INVALIDARG,
                });
            }
            Ok(GetAllSessionsResponse {
                level: q.level,
                sessions: Some(SESSIONS.iter().map(|s| element(s).into()).collect()),
                status: 0,
            })
        }),
        GetAllSessionsExRequest::OPNUM => run(syntax, stub, |q: GetAllSessionsExRequest| {
            if q.level != 1 {
                return Err(E_INVALIDARG);
            }
            let text = |text: &str| Some(RoomyText::new(EXEC_ENV_TEXT_ROOM, text));
            let sessions = SESSIONS.iter().map(|s| {
                let user = s.user;
                ExecEnvInfoEx::Level1(ExecEnvExLevel1 {
                    exec_env_id: s.id,
                    state: s.state,
                    abs_session_id: s.id,
                    session_name: text(s.name),
                    host_name: None,
                    user_name: user.and_then(|(_, user)| text(user)),
                    domain_name: user.and_then(|(domain, _)| text(domain)),
                    farm_name: None,
                })
                .into()
            });
            Ok(GetAllSessionsExResponse {
                sessions: Some(sessions.collect()),
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

pub(crate) fn notification_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    match opnum {
        WaitForSessionStateRequest::OPNUM => run(syntax, stub, |q: WaitForSessionStateRequest| {
            let s = session(q.session_id).ok_or(WINSTATION_NOT_FOUND)?;
            if s.state == q.state {
                return done();
            }
            // Nothing changes the state here.
            std::thread::sleep(Duration::from_millis(q.timeout.into()));
            Err(TIMEOUT)
        }),
        RegisterAsyncNotificationRequest::OPNUM => run(syntax, stub, |q: RegisterAsyncNotificationRequest| {
            if q.session_id != ALL_SESSIONS && session(q.session_id).is_none() {
                return Err(WINSTATION_NOT_FOUND);
            }
            Ok(HandleResponse {
                handle: lsm.open(Handle::Notification(q.session_id, q.mask)),
                status: 0,
            })
        }),
        WaitAsyncNotificationRequest::OPNUM => run(syntax, stub, |q: WaitAsyncNotificationRequest| {
            let changes = lsm.wait_events(|open, events| {
                // The handle may be closed while this waits.
                let Some(Handle::Notification(id, mask)) = open.get(&q.notification.uuid).copied() else {
                    return Some(None);
                };
                let mine = |c: &SessionChange| (id == ALL_SESSIONS || c.session_id == id) && c.notification & mask != 0;
                let changes: Vec<_> = events.extract_if(.., |c| mine(c)).collect();
                (!changes.is_empty()).then_some(Some(changes))
            });
            Ok(WaitAsyncNotificationResponse {
                changes: Some(changes.ok_or(E_HANDLE)?),
                status: 0,
            })
        }),
        UnregisterAsyncNotificationRequest::OPNUM => run(syntax, stub, |q: UnregisterAsyncNotificationRequest| {
            if lsm.close(&q.notification, |h| matches!(h, Handle::Notification(..))) {
                Ok(HandleResponse::default())
            } else {
                Err(E_HANDLE)
            }
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

fn config() -> WinStationConfig {
    WinStationConfig {
        comment: "Desk".into(),
        user: UserConfig {
            shadow: 1,
            ..UserConfig::default()
        },
        ..WinStationConfig::default()
    }
}

fn wd_config() -> WdConfig {
    WdConfig {
        prefix: "RDP".into(),
        ..WdConfig::default()
    }
}

pub(crate) fn connection_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    // Only bob's session has a client.
    let known = |id: u32| match id {
        3 => Ok(()),
        _ => Err(WINSTATION_NOT_FOUND),
    };
    let status = |info_type: NdrEnum| match info_type.0 {
        protocol_status_type::BASIC => Ok(status_ex().status.to_bytes().unwrap()),
        protocol_status_type::EXTENDED => Ok(status_ex().to_bytes().unwrap()),
        _ => Err(E_INVALIDARG),
    };
    match opnum {
        GetConfigDataRequest::OPNUM => run(syntax, stub, |q: GetConfigDataRequest| {
            known(q.session_id)?;
            Ok(BufferResponse {
                buffer: Some({
                    // A `WINSTATIONCONFIG2`, which ends with it.
                    let config = config().to_bytes().unwrap();
                    [vec![0; if lsm.is_old() { 0 } else { 10472 - config.len() }], config].concat()
                }),
                status: 0,
            })
        }),
        GetProtocolStatusRequest::OPNUM => run(syntax, stub, |q: GetProtocolStatusRequest| {
            known(q.session_id)?;
            Ok(BufferResponse {
                buffer: Some(status(q.info_type)?),
                status: 0,
            })
        }),
        GetAllListenersRequest::OPNUM => run(syntax, stub, |q: GetAllListenersRequest| {
            if q.level != 1 {
                return Err(E_INVALIDARG);
            }
            Ok(GetAllListenersResponse {
                listeners: Some(vec![
                    Listener {
                        id: 65536,
                        listening: 1,
                        name: "RDP-Tcp".into(),
                    }
                    .into(),
                ]),
                status: 0,
            })
        }),
        GetSessionProtocolLastInputTimeRequest::OPNUM => {
            run(syntax, stub, |q: GetSessionProtocolLastInputTimeRequest| {
                known(q.session_id)?;
                Ok(GetSessionProtocolLastInputTimeResponse {
                    protocol_status: Some(status(q.info_type)?),
                    last_input_time: FileTime(LOGON_TIME),
                    status: 0,
                })
            })
        }
        GetUserCertificatesRequest::OPNUM => run(syntax, stub, |q: GetUserCertificatesRequest| {
            known(q.session_id)?;
            if !lsm.is_old() {
                return Err(NO_CERTIFICATE);
            }
            Ok(GetUserCertificatesResponse {
                certificate_count: 1,
                certificates: Some(vec![0x30, 0]),
                status: 0,
            })
        }),
        QuerySessionDataRequest::OPNUM => run(syntax, stub, |q: QuerySessionDataRequest| {
            known(q.session_id)?;
            let data = match q.data_type.0 {
                session_data::WDCONFIG => wd_config().to_bytes().unwrap(),
                // The name of the channel again.
                session_data::DEVICEID => vec![0; 2],
                session_data::MODULE | session_data::VIRTUALDATA | session_data::LICENSE_VALIDATION
                    if !lsm.is_old() =>
                {
                    return Err(E_NOTIMPL);
                }
                session_data::VIRTUALDATA => q.input.ok_or(E_INVALIDARG)?,
                _ => return Err(E_INVALIDARG),
            };
            Ok(QuerySessionDataResponse {
                required_size: u32::try_from(data.len()).unwrap(),
                data: ConformantVaryingArray {
                    max_count: usize::try_from(q.data_size).unwrap(),
                    offset: 0,
                    items: data,
                },
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

pub(crate) fn listener_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    let known = |handle: &ContextHandle| match lsm.get(handle) {
        Some(Handle::Listener) => Ok(()),
        _ => Err(E_HANDLE),
    };
    match opnum {
        OpenListenerRequest::OPNUM => run(syntax, stub, |q: OpenListenerRequest| {
            if q.name.0 != "RDP-Tcp" {
                return Err(LISTENER_NOT_FOUND);
            }
            Ok(HandleResponse {
                handle: lsm.open(Handle::Listener),
                status: 0,
            })
        }),
        CloseListenerRequest::OPNUM => run(syntax, stub, |q: CloseListenerRequest| {
            if lsm.close(&q.listener, |h| h == Handle::Listener) {
                Ok(HandleResponse::default())
            } else {
                Err(E_HANDLE)
            }
        }),
        StopListenerRequest::OPNUM => run(syntax, stub, |q: StopListenerRequest| {
            known(&q.listener)?;
            lsm.stopped.store(true, Ordering::Relaxed);
            done()
        }),
        StartListenerRequest::OPNUM => run(syntax, stub, |q: StartListenerRequest| {
            known(&q.listener)?;
            lsm.stopped.store(false, Ordering::Relaxed);
            done()
        }),
        IsListeningRequest::OPNUM => run(syntax, stub, |q: IsListeningRequest| {
            known(&q.listener)?;
            Ok(NumberResponse {
                value: (!lsm.stopped.load(Ordering::Relaxed)).into(),
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

pub(crate) fn vip_service(syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    match opnum {
        GetSessionIpRequest::OPNUM => run(syntax, stub, |q: GetSessionIpRequest| {
            if (q.family, q.session_id) != (ADDRESS_FAMILY_INET, 3) {
                return Err(E_INVALIDARG);
            }
            Ok(GetSessionIpResponse {
                session: SessionIp {
                    version: 1,
                    session_id: 3,
                    session_ip: SessionAddress {
                        version: 1,
                        address: SocketAddress("192.0.2.9:0".parse().unwrap()),
                        physical_address_length: 6,
                        physical_address: VaryingArray {
                            offset: 0,
                            items: vec![2; 6],
                        },
                        ..SessionAddress::default()
                    },
                },
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

const INVITATION: &str = "<E><A KH=\"YiKwWUY8Ioq5NB3wAQHSbs5kwrM=\" ID=\"secret\"/><C><T ID=\"1\" SID=\"7\">\
    <L P=\"49751\" N=\"192.0.2.7\"/></T></C></E>";

pub(crate) fn environment_service(syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    match opnum {
        Shadow2Request::OPNUM => run(syntax, stub, |q: Shadow2Request| {
            let answer = match q.target_session_id {
                1 if q.permission == ShadowPermission::Silent.into() => ShadowAnswer::PolicyPermissionRequired,
                1 => ShadowAnswer::Allow,
                3 => ShadowAnswer::Decline,
                // An answer for each session, and an invitation with 100.
                id @ 100..200 => NdrEnum(u16::try_from(id - 100).unwrap()).into(),
                _ => return Err(WINSTATION_NOT_FOUND),
            };
            let invitation = match (answer, q.target_session_id) {
                (ShadowAnswer::Allow, 100) => INVITATION,
                (ShadowAnswer::Allow, _) => "<E/>",
                _ => "",
            };
            Ok(Shadow2Response {
                answer: answer.into(),
                invitation: RoomyText::new(usize::try_from(q.invitation_size).unwrap(), invitation),
                status: 0,
            })
        }),
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}

/// A method of `IcaApi` with nothing to return.
fn act<Q: Request<Response = WinStationResponse>>(
    lsm: &Lsm,
    syntax: NdrSyntax,
    stub: &[u8],
    action: impl FnOnce(Q) -> Result<String, u32>,
) -> Answer {
    run(syntax, stub, |q: Q| {
        lsm.act(action(q)?);
        Ok(WinStationResponse {
            status: 0,
            succeeded: true,
        })
    })
}

fn number(value: u32) -> WinStationNumberResponse {
    WinStationNumberResponse {
        status: 0,
        value,
        succeeded: true,
    }
}

fn by_id(id: i32) -> Result<&'static Session, u32> {
    session(if id == CURRENT_SESSION { 1 } else { id }).ok_or(ntstatus::WINSTATION_NOT_FOUND)
}

/// The information of a class about a session, in a buffer of its size.
fn information(lsm: &Lsm, s: &Session, class: u32, input: &[u8]) -> Result<Vec<u8>, u32> {
    if !lsm.is_old() {
        match class {
            // Nothing, but no failure.
            information_class::PD_PARAMS | information_class::PD => return Ok(Vec::new()),
            0 | 5 | 9..=13 | 15..=19 | 21..=24 | 26 | 27 | 30..=36 | 38 | 43 => return Err(INVALID_FUNCTION),
            information_class::USER_TOKEN | information_class::RECONNECTED_FROM_ID => return Err(0x8007_0005),
            _ => {}
        }
    }
    let buffer = match class {
        information_class::CREATE_DATA => WinStationCreate {
            flags: 1,
            max_instance_count: u32::MAX,
        }
        .to_buffer(),
        information_class::CONFIGURATION => config().to_buffer(),
        information_class::PD_PARAMS => {
            // The class of the driver is an input.
            let params = PdParams::from_buffer(input).map_err(|_| ntstatus::INVALID_PARAMETER)?;
            match params {
                PdParams::Network(network) => PdParams::Network(NetworkConfig {
                    network_name: "tcp".into(),
                    ..network
                }),
                _ => return Err(ntstatus::INVALID_PARAMETER),
            }
            .to_buffer()
        }
        information_class::ACTIVITY_ID => ActivityId(ACTIVITY).to_buffer(),
        information_class::PD => PdInformation::default().to_buffer(),
        information_class::WD => wd_config().to_buffer(),
        information_class::CLIENT => ClientInformation {
            computer_name: s.terminal.unwrap_or_default().into(),
            ..ClientInformation::default()
        }
        .to_buffer(),
        information_class::INFORMATION => WinStationInformation {
            connect_state: s.state,
            name: s.name.into(),
            session_id: s.id,
            user_name: s.user.unwrap_or_default().1.into(),
            logon_time: FileTime(LOGON_TIME),
            ..WinStationInformation::default()
        }
        .to_buffer(),
        information_class::LOAD_INDICATOR => LoadIndicatorData {
            total_sessions: 4,
            ..LoadIndicatorData::default()
        }
        .to_buffer(),
        information_class::LOCKED_STATE => LockedState(s.locked).to_buffer(),
        information_class::REMOTE_ADDRESS => {
            let address = s.terminal.map(|_| "192.0.2.7:50000".parse().unwrap());
            WinStationRemoteAddress(address).to_buffer()
        }
        // The answer of a query is one byte.
        information_class::DISALLOW_AUTO_RECONNECT => Ok(vec![1]),
        _ => return Err(ntstatus::INVALID_INFO_CLASS),
    };
    Ok(buffer.unwrap())
}

fn process() -> ServerProcess {
    ServerProcess {
        information: Some(ProcessInformation {
            image_name: "notepad.exe\0".into(),
            process_id: 1234,
            session_id: 3,
            create_time: LOGON_TIME,
            ..ProcessInformation::default()
        }),
        ..ServerProcess::default()
    }
}

/// `IcaApi`, after the handle to the server was checked.
pub(crate) fn winstation_service(lsm: &Lsm, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
    /// FALSE and nothing else, for a method that Windows no longer has.
    fn gone<Q: Request>(syntax: NdrSyntax, stub: &[u8]) -> Answer {
        run(syntax, stub, |_: Q| Err(0))
    }
    if !lsm.is_old() {
        match opnum {
            IcaServerPingRequest::OPNUM => return gone::<IcaServerPingRequest>(syntax, stub),
            WinStationReadRegistryRequest::OPNUM => return gone::<WinStationReadRegistryRequest>(syntax, stub),
            WinStationUpdateSettingsRequest::OPNUM => return gone::<WinStationUpdateSettingsRequest>(syntax, stub),
            WinStationReInitializeSecurityRequest::OPNUM => {
                return gone::<WinStationReInitializeSecurityRequest>(syntax, stub);
            }
            WinStationGetLanAdapterNameRequest::OPNUM => {
                return gone::<WinStationGetLanAdapterNameRequest>(syntax, stub);
            }
            WinStationShadowRequest::OPNUM => return gone::<WinStationShadowRequest>(syntax, stub),
            WinStationShadowStopRequest::OPNUM => return gone::<WinStationShadowStopRequest>(syntax, stub),
            WinStationGetMachinePolicyRequest::OPNUM => {
                return gone::<WinStationGetMachinePolicyRequest>(syntax, stub);
            }
            OldWinStationEnumerateProcessesRequest::OPNUM => {
                return run(syntax, stub, |_: OldWinStationEnumerateProcessesRequest| {
                    Err(NOT_IMPLEMENTED)
                });
            }
            WinStationEnumerateProcessesRequest::OPNUM => {
                return run(syntax, stub, |_: WinStationEnumerateProcessesRequest| {
                    Err(NOT_IMPLEMENTED)
                });
            }
            _ => {}
        }
    }
    match opnum {
        IcaServerPingRequest::OPNUM => act(lsm, syntax, stub, |_: IcaServerPingRequest| Ok("ping".to_owned())),
        WinStationEnumerateRequest::OPNUM => run(syntax, stub, |q: WinStationEnumerateRequest| {
            let mut buffer = q.sessions.ok_or(ntstatus::INVALID_PARAMETER)?;
            // Two at a time, so that the client asks more than once.
            let start = usize::try_from(q.index).unwrap();
            let sessions: Vec<SessionId> = SESSIONS
                .iter()
                .skip(start)
                .take(2)
                .map(|s| SessionId {
                    session_id: s.id,
                    name: s.name.into(),
                    state: s.state,
                })
                .collect();
            let page = SessionId::write_all(&sessions).unwrap();
            buffer[..page.len()].copy_from_slice(&page);
            let entries = u32::try_from(sessions.len()).unwrap();
            Ok(WinStationEnumerateResponse {
                status: if entries == 0 { ntstatus::NO_MORE_ENTRIES } else { 0 },
                entries,
                sessions: Some(buffer),
                index: q.index + entries,
                succeeded: true,
            })
        }),
        WinStationRenameRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationRenameRequest| {
            Ok(format!("rename {} to {}", q.old_name.text(), q.new_name.text()))
        }),
        WinStationQueryInformationRequest::OPNUM => run(syntax, stub, |q: WinStationQueryInformationRequest| {
            let mut buffer = q.buffer.unwrap_or_default();
            let data = information(lsm, by_id(q.session_id)?, q.class, &buffer)?;
            let return_length = u32::try_from(data.len()).unwrap();
            if data.len() != buffer.len() && return_length != 0 {
                return Ok(WinStationQueryInformationResponse {
                    status: WRONG_SIZE,
                    buffer: Some(buffer),
                    return_length,
                    succeeded: false,
                });
            }
            buffer[..data.len()].copy_from_slice(&data);
            Ok(WinStationQueryInformationResponse {
                status: 0,
                buffer: Some(buffer),
                return_length,
                succeeded: true,
            })
        }),
        WinStationSetInformationRequest::OPNUM => run(syntax, stub, |q: WinStationSetInformationRequest| {
            let s = by_id(q.session_id)?;
            let buffer = q.buffer.unwrap_or_default();
            if !lsm.is_old() {
                return Err(INVALID_FUNCTION);
            }
            match q.class {
                information_class::NT_SECURITY => lsm.act(format!("secure attention {}", s.id)),
                information_class::BEEP => {
                    let beep = BeepInput::from_buffer(&buffer).map_err(|_| ntstatus::INFO_LENGTH_MISMATCH)?;
                    lsm.act(format!("beep {} {}", s.id, beep.sound));
                }
                _ => return Err(ntstatus::INVALID_INFO_CLASS),
            }
            Ok(WinStationSetInformationResponse {
                status: 0,
                buffer: Some(buffer),
                succeeded: true,
            })
        }),
        WinStationSendMessageRequest::OPNUM => run(syntax, stub, |q: WinStationSendMessageRequest| {
            let s = by_id(q.session_id)?;
            lsm.act(format!("message {} {}: {}", s.id, q.title.text(), q.message.text()));
            Ok(number(if q.do_not_wait { crate::IDASYNC } else { crate::IDOK }))
        }),
        LogonIdFromWinStationNameRequest::OPNUM => run(syntax, stub, |q: LogonIdFromWinStationNameRequest| {
            let name = q.name.text();
            let s = SESSIONS.iter().find(|s| s.name.eq_ignore_ascii_case(&name));
            let s = s.ok_or(ntstatus::WINSTATION_NOT_FOUND)?;
            Ok(number(s.id.cast_unsigned()))
        }),
        WinStationNameFromLogonIdRequest::OPNUM => run(syntax, stub, |q: WinStationNameFromLogonIdRequest| {
            let mut name = Characters::terminated(by_id(q.session_id)?.name);
            if q.name.0.len() < 33 {
                return Err(ntstatus::BUFFER_TOO_SMALL);
            }
            name.0.resize(q.name.0.len(), 0);
            Ok(WinStationNameFromLogonIdResponse {
                status: 0,
                name,
                succeeded: true,
            })
        }),
        WinStationConnectRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationConnectRequest| {
            assert_eq!(q.client_session_id, q.connect_session_id);
            let (to, target) = (by_id(q.client_session_id)?, by_id(q.target_session_id)?);
            if target.state != state::ACTIVE {
                return Err(NO_CLIENT);
            }
            let password = q.password.text().len();
            Ok(format!(
                "the client of {} to {} with {password} characters",
                target.id, to.id
            ))
        }),
        WinStationDisconnectRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationDisconnectRequest| {
            Ok(format!("disconnect {} {}", by_id(q.session_id)?.id, q.wait))
        }),
        WinStationResetRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationResetRequest| {
            Ok(format!("reset {} {}", by_id(q.session_id)?.id, q.wait))
        }),
        WinStationWaitSystemEventRequest::OPNUM => run(syntax, stub, |q: WinStationWaitSystemEventRequest| {
            if q.event_mask == system_event::NONE {
                lsm.close_wait(&q.server);
                return Ok(number(0));
            }
            let events = lsm.wait_events(|open, events| {
                if !open.contains_key(&q.server.uuid) || lsm.take_closed_wait(&q.server) {
                    return Some(system_event::NONE);
                }
                let logons = events.extract_if(.., |c| c.notification == notify::LOGON).count();
                (logons > 0 && q.event_mask & system_event::LOGON != 0).then_some(system_event::LOGON)
            });
            Ok(number(events))
        }),
        WinStationShadowRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationShadowRequest| {
            let server = q.target_server.map(|name| name.text()).unwrap_or_default();
            Ok(format!(
                "shadow {} by {} at '{server}' {} {}",
                q.target_session_id, q.session_id, q.hot_key, q.hot_key_modifiers
            ))
        }),
        WinStationShadowStopRequest::OPNUM => act(lsm, syntax, stub, |_: WinStationShadowStopRequest| {
            Err(ntstatus::SHADOW_NOT_RUNNING)
        }),
        WinStationBreakPointRequest::OPNUM => act(lsm, syntax, stub, |_: WinStationBreakPointRequest| {
            Err(ntstatus::ACCESS_DENIED)
        }),
        WinStationReadRegistryRequest::OPNUM => act(lsm, syntax, stub, |_: WinStationReadRegistryRequest| {
            Ok("read the registry".to_owned())
        }),
        OldWinStationEnumerateProcessesRequest::OPNUM => {
            run(syntax, stub, |q: OldWinStationEnumerateProcessesRequest| {
                Ok(WinStationEnumerateProcessesResponse {
                    status: 0,
                    buffer: vec![34; usize::try_from(q.byte_count).unwrap()],
                    succeeded: true,
                })
            })
        }
        WinStationEnumerateProcessesRequest::OPNUM => run(syntax, stub, |q: WinStationEnumerateProcessesRequest| {
            Ok(WinStationEnumerateProcessesResponse {
                status: 0,
                buffer: vec![36; usize::try_from(q.byte_count).unwrap()],
                succeeded: true,
            })
        }),
        WinStationGetAllProcessesRequest::OPNUM => run(syntax, stub, |q: WinStationGetAllProcessesRequest| {
            assert_eq!((q.level, q.process_count), (0, MAX_PROCESSES));
            Ok(WinStationGetAllProcessesResponse {
                status: 0,
                processes: Some(vec![process().into()]),
                succeeded: true,
            })
        }),
        WinStationGetAllProcessesNt6Request::OPNUM => run(syntax, stub, |q: WinStationGetAllProcessesNt6Request| {
            assert_eq!((q.level, q.process_count), (0, MAX_PROCESSES));
            Ok(WinStationGetAllProcessesNt6Response {
                status: 0,
                processes: Some(vec![process()]),
                succeeded: true,
            })
        }),
        WinStationGetProcessSidRequest::OPNUM => run(syntax, stub, |q: WinStationGetProcessSidRequest| {
            let mut buffer = q.sid.ok_or(ntstatus::INVALID_PARAMETER)?;
            let parts = match q.process_id {
                1234 if q.start_time == FileTime(LOGON_TIME) => 1,
                5678 => LONG_SID_PARTS,
                _ => return Err(ntstatus::INVALID_PARAMETER),
            };
            let sid: Vec<u8> = [1, parts, 0, 0, 0, 0, 0, 5]
                .into_iter()
                .chain((0..parts).flat_map(|part| [part, 0, 0, 0]))
                .collect();
            let fits = sid.len() <= buffer.len();
            if fits {
                buffer[..sid.len()].copy_from_slice(&sid);
            }
            Ok(WinStationGetProcessSidResponse {
                status: if fits { 0 } else { INSUFFICIENT_BUFFER },
                sid: Some(buffer),
                size_needed: u32::try_from(sid.len()).unwrap(),
                succeeded: fits,
            })
        }),
        WinStationTerminateProcessRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationTerminateProcessRequest| {
            if q.process_id != 1234 {
                return Err(ntstatus::ACCESS_DENIED);
            }
            Ok(format!("terminate {} {}", q.process_id, q.exit_code))
        }),
        WinStationShutdownSystemRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationShutdownSystemRequest| {
            assert_eq!(q.client_session_id, CURRENT_SESSION);
            Ok(format!("shut down {}", q.flags))
        }),
        WinStationGetTermSrvCountersValueRequest::OPNUM => {
            run(syntax, stub, |q: WinStationGetTermSrvCountersValueRequest| {
                Ok(WinStationGetTermSrvCountersValueResponse {
                    status: 0,
                    counters: counters(q.counters),
                    succeeded: true,
                })
            })
        }
        WinStationReInitializeSecurityRequest::OPNUM => {
            act(lsm, syntax, stub, |_: WinStationReInitializeSecurityRequest| {
                Ok("read the security".to_owned())
            })
        }
        WinStationGetLanAdapterNameRequest::OPNUM => run(syntax, stub, |q: WinStationGetLanAdapterNameRequest| {
            if (q.protocol.text().as_str(), q.lan_adapter) != ("tcp", 1) {
                return Err(ntstatus::INVALID_PARAMETER);
            }
            Ok(WinStationGetLanAdapterNameResponse {
                status: 0,
                name: Some(Characters::terminated("Ethernet")),
                succeeded: true,
            })
        }),
        WinStationUpdateSettingsRequest::OPNUM => act(lsm, syntax, stub, |q: WinStationUpdateSettingsRequest| {
            Ok(format!("update {} {}", q.class, q.parameters))
        }),
        WinStationCloseServerExRequest::OPNUM => run(syntax, stub, |q: WinStationCloseServerExRequest| {
            lsm.close(&q.server, |h| h == Handle::Server);
            Ok(WinStationCloseServerExResponse {
                succeeded: true,
                ..WinStationCloseServerExResponse::default()
            })
        }),
        WinStationIsHelpAssistantSessionRequest::OPNUM => {
            run(syntax, stub, |q: WinStationIsHelpAssistantSessionRequest| {
                Ok(WinStationResponse {
                    status: 0,
                    succeeded: by_id(q.session_id)?.id == 3,
                })
            })
        }
        WinStationGetMachinePolicyRequest::OPNUM => run(syntax, stub, |q: WinStationGetMachinePolicyRequest| {
            assert_eq!(q.policy.len(), MachinePolicy::SIZE);
            let policy = MachinePolicy {
                flags1: machine_policy::POLICY_SHADOW,
                ..MachinePolicy::default()
            };
            Ok(WinStationGetMachinePolicyResponse {
                policy: policy.to_bytes().unwrap(),
                succeeded: true,
            })
        }),
        WinStationCheckLoopBackRequest::OPNUM => run(syntax, stub, |q: WinStationCheckLoopBackRequest| {
            let (status, succeeded) = match q.target_server.text().as_str() {
                "TESTSERVER" => (ntstatus::ACCESS_DENIED, true),
                "" => (ntstatus::INVALID_PARAMETER, true),
                _ => (0, false),
            };
            Ok(WinStationResponse { status, succeeded })
        }),
        ConnectCallbackRequest::OPNUM => act(lsm, syntax, stub, |q: ConnectCallbackRequest| {
            Ok(format!("call back {} {:?} {}", q.address_type, q.address, q.timeout))
        }),
        WinStationOpenSessionDirectoryRequest::OPNUM => {
            act(lsm, syntax, stub, |q: WinStationOpenSessionDirectoryRequest| {
                Ok(format!("open the directory {}", q.server_name.text))
            })
        }
        _ => Err(NCA_S_OP_RNG_ERROR),
    }
}
