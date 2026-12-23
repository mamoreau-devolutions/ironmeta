//! Every message of every method: a round trip, and malformed input.

use core::fmt::Debug;
use std::collections::BTreeSet;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrEncoder, NdrEnum, NdrSyntax, NdrType as _, RpcUnicodeString,
    VaryingArray, WideString,
};
use ironmsrpc_pdu::SyntaxId;

use crate::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];
const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(0x0102_0304, 0x0506, 0x0708, [9, 10, 11, 12, 13, 14, 15, 16]),
};
/// `E_FAIL`.
const FAILURE: u32 = 0x8000_4005;

fn check<M: Message + PartialEq + Debug>(message: &M) {
    for syntax in SYNTAXES {
        let stub = message.encode(syntax).unwrap();
        assert_eq!(M::decode(syntax, &stub).unwrap(), *message);
        for length in 0..stub.len() {
            assert!(
                M::decode(syntax, &stub[..length]).is_err(),
                "{length} of {} bytes of {message:?}",
                stub.len()
            );
        }
        // Any count, pointer or discriminant may lie: an error or other values, but no panic and no large allocation.
        for offset in (0..stub.len().saturating_sub(3)).step_by(4) {
            for lie in [0u32, 1, 0x100, 0x7FFF_FFFF, u32::MAX] {
                let mut stub = stub.clone();
                stub[offset..offset + 4].copy_from_slice(&lie.to_le_bytes());
                let _decoded = M::decode(syntax, &stub);
            }
        }
    }
}

/// The methods that were checked.
#[derive(Default)]
struct Methods(Vec<(SyntaxId, u16)>);

impl Methods {
    fn check<Q>(&mut self, request: &Q, response: &Q::Response)
    where
        Q: Request + PartialEq + Debug,
        Q::Response: PartialEq + Debug,
    {
        check(request);
        check(response);
        assert_eq!(response.failure(), None, "{}", Q::NAME);
        let failed = Q::Response::failed(FAILURE);
        assert!(failed.failure().is_some(), "{}", Q::NAME);
        check(&failed);
        self.0.push((Q::INTERFACE, Q::OPNUM));
    }

    /// Each opnum once, and no other: those that read and those that act.
    fn assert_all(self, interface: SyntaxId, reads: &[u16], actions: &[u16]) {
        let opnums = [reads, actions].concat();
        let checked: BTreeSet<u16> = self
            .0
            .iter()
            .filter(|(of, _)| *of == interface)
            .map(|(_, opnum)| *opnum)
            .collect();
        assert_eq!(checked, opnums.iter().copied().collect());
        assert_eq!(self.0.len(), opnums.len());
    }
}

fn wide(text: &str) -> Option<WideString> {
    Some(WideString::from(text))
}

#[test]
fn session_methods() {
    let mut m = Methods::default();
    let session = HANDLE;
    let done = StatusResponse { status: 0 };
    let opened = HandleResponse {
        handle: HANDLE,
        status: 0,
    };
    let closed = HandleResponse::default();
    let number = NumberResponse { value: 7, status: 0 };
    m.check(&OpenSessionRequest { session_id: -1 }, &opened);
    m.check(&CloseSessionRequest { session }, &closed);
    m.check(
        &ConnectSessionRequest {
            session,
            target_session_id: 3,
            password: "Passw0rd!".into(),
        },
        &done,
    );
    m.check(&DisconnectSessionRequest { session }, &done);
    m.check(&LogoffSessionRequest { session }, &done);
    m.check(
        &GetUserNameRequest { session },
        &GetUserNameResponse {
            user_name: wide("alice"),
            domain: wide("CONTOSO"),
            status: 0,
        },
    );
    m.check(
        &GetTerminalNameRequest { session },
        &GetTerminalNameResponse {
            terminal_name: wide("RDP-Tcp#3"),
            status: 0,
        },
    );
    m.check(&GetStateRequest { session }, &GetStateResponse { state: 4, status: 0 });
    m.check(&IsSessionDesktopLockedRequest { session }, &done);
    m.check(
        &ShowMessageBoxRequest {
            session,
            title: "Title".into(),
            message: "Text".into(),
            style: 1,
            timeout: 2,
            do_not_wait: 1,
        },
        &number,
    );
    m.check(
        &GetTimesRequest { session },
        &GetTimesResponse {
            times: SessionTimes {
                connect_time: FileTime(1),
                disconnect_time: FileTime(2),
                logon_time: FileTime(3),
            },
            status: 0,
        },
    );
    let counters = vec![
        SessionCounter::query(counter::TOTAL_SESSIONS),
        SessionCounter {
            header: CounterHeader {
                id: counter::PENDING_SESSIONS,
                succeeded: true,
            },
            value: 5,
            start_time: FileTime(9),
        },
    ];
    m.check(
        &GetSessionCountersRequest {
            counters: counters.clone(),
        },
        &GetSessionCountersResponse { counters, status: 0 },
    );
    m.check(
        &GetSessionInformationRequest { session_id: 1 },
        &GetSessionInformationResponse {
            information: LsmSessionInformation {
                user_name: wide("alice"),
                domain: wide("CONTOSO"),
                terminal_name: None,
                logon_time: 77,
                ..LsmSessionInformation::default()
            },
            status: 0,
        },
    );
    m.check(
        &GetLoggedOnCountRequest {},
        &GetLoggedOnCountResponse {
            user_sessions: 2,
            device_sessions: 1,
            status: 0,
        },
    );
    m.check(&GetSessionTypeRequest { session_id: 1 }, &number);
    m.check(
        &GetSessionInformationExRequest {
            session_id: 1,
            level: 1,
        },
        &GetSessionInformationExResponse {
            information: SessionInformationEx {
                session_flags: session_flags::UNLOCK,
                session_name: "Console".into(),
                domain: "CONTOSO".into(),
                user_name: "alice".into(),
                last_input_time: FileTime(5),
                protocol_data_size: 3,
                protocol_data: Some(vec![1, 2, 3]),
                ..SessionInformationEx::default()
            }
            .into(),
            status: 0,
        },
    );
    m.check(
        &GetActivityIdRequest { session },
        &GetActivityIdResponse {
            activity_id: HANDLE.uuid,
            status: 0,
        },
    );
    m.assert_all(TERMSRV_SESSION, TERMSRV_SESSION_READS, TERMSRV_SESSION_ACTIONS);
}

#[test]
fn enumeration_methods() {
    let mut m = Methods::default();
    let enumeration = HANDLE;
    let done = StatusResponse { status: 0 };
    let level1 = SessionLevel1 {
        session_id: 1,
        state: 2,
        name: "Console".into(),
    };
    let level2 = SessionLevel2 {
        session_id: 3,
        state: 4,
        name: "RDP-Tcp#3".into(),
        source: 5,
        full_desktop: 1,
        session_type: terminal_type::REGULAR_DESKTOP,
    };
    let level3 = SessionLevel3 {
        session_id: 6,
        state: 7,
        name: "RDP-Tcp#6".into(),
        source: 8,
        full_desktop: 0,
        session_type: terminal_type::REMOTE_APP,
        protocol_data_size: 5,
        protocol_data: Some(vec![1, 2, 3, 4, 5]),
    };
    m.check(
        &OpenEnumRequest {},
        &HandleResponse {
            handle: HANDLE,
            status: 0,
        },
    );
    m.check(&CloseEnumRequest { enumeration }, &HandleResponse::default());
    m.check(
        &FilterByStateRequest {
            enumeration,
            state: 4,
            invert: 1,
        },
        &done,
    );
    m.check(&FilterByCallersNameRequest { enumeration }, &done);
    m.check(
        &EnumAddFilterRequest {
            enumeration,
            filter: HANDLE,
        },
        &done,
    );
    m.check(
        &GetEnumResultRequest { enumeration, level: 2 },
        &GetEnumResultResponse {
            sessions: Some(vec![
                SessionInfo::Level1(level1.clone()).into(),
                SessionInfo::Level2(level2.clone()).into(),
            ]),
            status: 0,
        },
    );
    m.check(
        &FilterBySessionTypeRequest {
            enumeration,
            session_type: terminal_type::SERVICE,
        },
        &done,
    );
    m.check(
        &GetSessionIdsRequest {
            filter: NdrEnum(SERVICES_SESSION_POPUP),
            max_entries: 0xFFFF,
        },
        &GetSessionIdsResponse {
            session_ids: Some(vec![0, 1, -1]),
            status: 0,
        },
    );
    m.check(
        &GetEnumResultExRequest { enumeration, level: 3 },
        &GetEnumResultExResponse {
            sessions: Some(vec![
                SessionInfoEx::Level3(level3).into(),
                SessionInfoEx::Level1(level1).into(),
                SessionInfoEx::Level2(level2).into(),
            ]),
            status: 0,
        },
    );
    m.check(
        &GetAllSessionsRequest { level: 2 },
        &GetAllSessionsResponse {
            level: 2,
            sessions: Some(vec![
                ExecEnvInfo::Level2(ExecEnvLevel2 {
                    exec_env_id: 1,
                    host_name: "HOST".into(),
                    farm_name: "FARM".into(),
                    ..ExecEnvLevel2::default()
                })
                .into(),
                ExecEnvInfo::Level1(ExecEnvLevel1::default()).into(),
            ]),
            status: 0,
        },
    );
    let text = |text| Some(RoomyText::new(EXEC_ENV_TEXT_ROOM, text));
    m.check(
        &GetAllSessionsExRequest { level: 1 },
        &GetAllSessionsExResponse {
            sessions: Some(vec![
                ExecEnvInfoEx::Level1(ExecEnvExLevel1 {
                    exec_env_id: 1,
                    state: 4,
                    abs_session_id: 1,
                    session_name: text("Console"),
                    host_name: None,
                    user_name: text("alice"),
                    domain_name: text("CONTOSO"),
                    farm_name: text(""),
                })
                .into(),
            ]),
            status: 0,
        },
    );
    m.assert_all(
        TERMSRV_ENUMERATION,
        TERMSRV_ENUMERATION_READS,
        TERMSRV_ENUMERATION_ACTIONS,
    );
}

#[test]
fn notification_methods() {
    let mut m = Methods::default();
    m.check(
        &WaitForSessionStateRequest {
            session_id: 1,
            state: 4,
            timeout: 5000,
        },
        &StatusResponse { status: 0 },
    );
    m.check(
        &RegisterAsyncNotificationRequest {
            session_id: ALL_SESSIONS,
            mask: notify::ALL,
        },
        &HandleResponse {
            handle: HANDLE,
            status: 0,
        },
    );
    m.check(
        &WaitAsyncNotificationRequest { notification: HANDLE },
        &WaitAsyncNotificationResponse {
            changes: Some(vec![
                SessionChange {
                    session_id: 1,
                    notification: notify::LOCK,
                },
                SessionChange {
                    session_id: 3,
                    notification: notify::LOGOFF,
                },
            ]),
            status: 0,
        },
    );
    m.check(
        &UnregisterAsyncNotificationRequest { notification: HANDLE },
        &HandleResponse::default(),
    );
    m.assert_all(
        TERMSRV_NOTIFICATION,
        TERMSRV_NOTIFICATION_READS,
        TERMSRV_NOTIFICATION_ACTIONS,
    );
}

#[test]
fn connection_manager_methods() {
    let mut m = Methods::default();
    let buffer = BufferResponse {
        buffer: Some(vec![1, 2, 3, 4, 5]),
        status: 0,
    };
    m.check(&GetClientDataRequest { session_id: 3 }, &buffer);
    m.check(&GetConfigDataRequest { session_id: 3 }, &buffer);
    let info_type = NdrEnum(protocol_status_type::EXTENDED);
    m.check(
        &GetProtocolStatusRequest {
            session_id: 3,
            info_type,
        },
        &buffer,
    );
    m.check(
        &GetLastInputTimeRequest { session_id: 3 },
        &GetLastInputTimeResponse {
            last_input_time: FileTime(8),
            status: 0,
        },
    );
    m.check(
        &GetRemoteAddressRequest { session_id: 3 },
        &GetRemoteAddressResponse {
            address: SocketAddress("[2001:db8::7]:50000".parse().unwrap()),
            status: 0,
        },
    );
    m.check(
        &GetAllListenersRequest { level: 1 },
        &GetAllListenersResponse {
            listeners: Some(vec![
                Listener {
                    id: 65536,
                    listening: 1,
                    name: "RDP-Tcp".into(),
                }
                .into(),
                // The default arm of the union.
                ListenerEnum {
                    level: 2,
                    listener: None,
                },
            ]),
            status: 0,
        },
    );
    m.check(
        &GetSessionProtocolLastInputTimeRequest {
            session_id: 3,
            info_type,
        },
        &GetSessionProtocolLastInputTimeResponse {
            protocol_status: Some(vec![9; 7]),
            last_input_time: FileTime(8),
            status: 0,
        },
    );
    m.check(
        &GetUserCertificatesRequest { session_id: 3 },
        &GetUserCertificatesResponse {
            certificate_count: 1,
            certificates: Some(vec![0x30, 0x82, 1]),
            status: 0,
        },
    );
    m.check(
        &QuerySessionDataRequest {
            session_id: 3,
            data_type: NdrEnum(session_data::VIRTUALDATA),
            input: Some(b"rdpdr\0".to_vec()),
            data_size: 100,
        },
        &QuerySessionDataResponse {
            data: ConformantVaryingArray {
                max_count: 100,
                offset: 0,
                items: vec![1, 2, 3],
            },
            required_size: 3,
            status: 0,
        },
    );
    m.assert_all(RCM_PUBLIC, RCM_PUBLIC_READS, RCM_PUBLIC_ACTIONS);
}

#[test]
fn small_interfaces() {
    let mut m = Methods::default();
    let listener = HANDLE;
    let done = StatusResponse { status: 0 };
    m.check(
        &OpenListenerRequest {
            name: WideString::from("RDP-Tcp"),
        },
        &HandleResponse {
            handle: HANDLE,
            status: 0,
        },
    );
    m.check(&CloseListenerRequest { listener }, &HandleResponse::default());
    m.check(&StopListenerRequest { listener }, &done);
    m.check(&StartListenerRequest { listener }, &done);
    m.check(
        &IsListeningRequest { listener },
        &NumberResponse { value: 1, status: 0 },
    );
    m.assert_all(RCM_LISTENER, RCM_LISTENER_READS, RCM_LISTENER_ACTIONS);

    let mut m = Methods::default();
    m.check(
        &GetSessionIpRequest {
            family: ADDRESS_FAMILY_INET,
            session_id: 3,
        },
        &GetSessionIpResponse {
            session: SessionIp {
                version: 1,
                session_id: 3,
                session_ip: SessionAddress {
                    version: 1,
                    address: SocketAddress("192.0.2.9:0".parse().unwrap()),
                    prefix_or_subnet_mask: 24,
                    physical_address_length: 6,
                    physical_address: VaryingArray {
                        offset: 0,
                        items: vec![1, 2, 3, 4, 5, 6],
                    },
                    lease_expires: 7,
                    t1: 8,
                    t2: 9,
                },
            },
            status: 0,
        },
    );
    m.assert_all(TSVIP_PUBLIC, TSVIP_PUBLIC_READS, TSVIP_PUBLIC_ACTIONS);

    let mut m = Methods::default();
    m.check(
        &Shadow2Request {
            target_session_id: 3,
            control: ShadowControl::TakeControl.into(),
            permission: ShadowPermission::RequestPermission.into(),
            invitation_size: MAX_INVITATION,
        },
        &Shadow2Response {
            answer: ShadowAnswer::Allow.into(),
            invitation: RoomyText::new(100, "<E/>"),
            status: 0,
        },
    );
    m.assert_all(SESSENV_PUBLIC, SESSENV_PUBLIC_READS, SESSENV_PUBLIC_ACTIONS);
}

#[test]
fn winstation_methods() {
    let mut m = Methods::default();
    let server = HANDLE;
    let done = WinStationResponse {
        status: 0,
        succeeded: true,
    };
    let number = WinStationNumberResponse {
        value: 3,
        ..WinStationNumberResponse {
            succeeded: true,
            ..WinStationNumberResponse::default()
        }
    };
    let process = ServerProcess {
        information: Some(ProcessInformation {
            image_name: RpcUnicodeString::from("notepad.exe"),
            process_id: 1234,
            session_id: 3,
            create_time: 99,
            ..ProcessInformation::default()
        }),
        sid_size: 12,
        sid: Some(vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]),
    };
    m.check(
        &WinStationOpenServerRequest {},
        &WinStationOpenServerResponse {
            status: 0,
            server,
            succeeded: true,
        },
    );
    m.check(&WinStationCloseServerRequest { server }, &done);
    m.check(&IcaServerPingRequest { server }, &done);
    m.check(
        &WinStationEnumerateRequest {
            server,
            entries: 2,
            sessions: Some(vec![0; 152]),
            index: 0,
        },
        &WinStationEnumerateResponse {
            status: 0,
            entries: 1,
            sessions: Some(vec![1; 152]),
            index: 1,
            succeeded: true,
        },
    );
    m.check(
        &WinStationRenameRequest {
            server,
            old_name: Characters::terminated("RDP-Tcp#3"),
            new_name: Characters::terminated("Desk"),
        },
        &done,
    );
    m.check(
        &WinStationQueryInformationRequest {
            server,
            session_id: CURRENT_SESSION,
            class: information_class::LOCKED_STATE,
            buffer: Some(vec![0; 5]),
        },
        &WinStationQueryInformationResponse {
            status: 0,
            buffer: Some(vec![1, 0, 0, 0, 0]),
            return_length: 4,
            succeeded: true,
        },
    );
    m.check(
        &WinStationSetInformationRequest {
            server,
            session_id: 3,
            class: information_class::BEEP,
            buffer: Some(vec![0; 4]),
        },
        &WinStationSetInformationResponse {
            status: 0,
            buffer: None,
            succeeded: true,
        },
    );
    m.check(
        &WinStationSendMessageRequest {
            server,
            session_id: 3,
            title: Characters::in_bytes("Title"),
            message: Characters::in_bytes("Text"),
            style: 1,
            timeout: 2,
            do_not_wait: true,
        },
        &number,
    );
    m.check(
        &LogonIdFromWinStationNameRequest {
            server,
            name: Characters::terminated("Console"),
        },
        &number,
    );
    let mut name = Characters::room(66);
    name.0[0] = u16::from(b'C');
    m.check(
        &WinStationNameFromLogonIdRequest {
            server,
            session_id: 1,
            name: Characters::room(66),
        },
        &WinStationNameFromLogonIdResponse {
            status: 0,
            name,
            succeeded: true,
        },
    );
    m.check(
        &WinStationConnectRequest {
            server,
            client_session_id: 1,
            connect_session_id: 1,
            target_session_id: 3,
            password: Characters::terminated("Passw0rd!"),
            wait: true,
        },
        &done,
    );
    let (session_id, wait) = (3, true);
    m.check(
        &WinStationDisconnectRequest {
            server,
            session_id,
            wait,
        },
        &done,
    );
    m.check(
        &WinStationResetRequest {
            server,
            session_id,
            wait,
        },
        &done,
    );
    m.check(
        &WinStationShutdownSystemRequest {
            server,
            client_session_id: CURRENT_SESSION,
            flags: shutdown::REBOOT,
        },
        &done,
    );
    m.check(
        &WinStationWaitSystemEventRequest {
            server,
            event_mask: system_event::LOGON,
        },
        &number,
    );
    m.check(
        &WinStationShadowRequest {
            server,
            session_id: 1,
            target_server: Some(Characters::terminated_in_bytes("OTHER")),
            target_session_id: 3,
            hot_key: 0x6A,
            hot_key_modifiers: hot_key::CTRL,
        },
        &done,
    );
    m.check(
        &WinStationBreakPointRequest {
            server,
            session_id: -2,
            kernel: false,
        },
        &done,
    );
    m.check(&WinStationReadRegistryRequest { server }, &done);
    let processes = WinStationEnumerateProcessesResponse {
        status: 0,
        buffer: vec![1, 2, 3],
        succeeded: true,
    };
    let byte_count = MAX_BUFFER;
    m.check(
        &OldWinStationEnumerateProcessesRequest { server, byte_count },
        &processes,
    );
    m.check(&WinStationEnumerateProcessesRequest { server, byte_count }, &processes);
    m.check(
        &WinStationTerminateProcessRequest {
            server,
            process_id: 1234,
            exit_code: 7,
        },
        &done,
    );
    let (level, process_count) = (0, MAX_PROCESSES);
    m.check(
        &WinStationGetAllProcessesRequest {
            server,
            level,
            process_count,
        },
        &WinStationGetAllProcessesResponse {
            status: 0,
            processes: Some(vec![process.clone().into(), LegacyServerProcess::default()]),
            succeeded: true,
        },
    );
    m.check(
        &WinStationGetProcessSidRequest {
            server,
            process_id: 1234,
            start_time: FileTime(99),
            sid: Some(vec![0; 68]),
            size_needed: 0,
        },
        &WinStationGetProcessSidResponse {
            status: 0,
            sid: process.sid.clone(),
            size_needed: 12,
            succeeded: true,
        },
    );
    m.check(
        &WinStationGetTermSrvCountersValueRequest {
            server,
            counters: vec![SessionCounter::query(1), SessionCounter::query(2)],
        },
        &WinStationGetTermSrvCountersValueResponse {
            status: 0,
            counters: vec![SessionCounter::query(1)],
            succeeded: true,
        },
    );
    m.check(&WinStationReInitializeSecurityRequest { server }, &done);
    m.check(
        &WinStationGetLanAdapterNameRequest {
            server,
            protocol: Characters::terminated_in_bytes("tcp"),
            lan_adapter: 1,
        },
        &WinStationGetLanAdapterNameResponse {
            status: 0,
            name: Some(Characters::terminated("Ethernet")),
            succeeded: true,
        },
    );
    m.check(
        &WinStationUpdateSettingsRequest {
            server,
            class: settings_class::SESSION_DIRECTORY,
            parameters: 0,
        },
        &done,
    );
    m.check(
        &WinStationShadowStopRequest {
            server,
            session_id,
            wait,
        },
        &done,
    );
    m.check(
        &WinStationCloseServerExRequest { server },
        &WinStationCloseServerExResponse {
            succeeded: true,
            ..WinStationCloseServerExResponse::default()
        },
    );
    m.check(&WinStationIsHelpAssistantSessionRequest { server, session_id }, &done);
    m.check(
        &WinStationGetMachinePolicyRequest {
            server,
            policy: vec![0; 9],
        },
        &WinStationGetMachinePolicyResponse {
            policy: vec![1; 9],
            succeeded: true,
        },
    );
    m.check(
        &WinStationCheckLoopBackRequest {
            server,
            client_session_id: 1,
            target_session_id: 3,
            target_server: Characters::terminated("OTHER"),
        },
        &done,
    );
    m.check(
        &ConnectCallbackRequest {
            server,
            timeout: 5,
            address_type: 2,
            address: vec![0; 14],
        },
        &done,
    );
    m.check(
        &WinStationGetAllProcessesNt6Request {
            server,
            level,
            process_count,
        },
        &WinStationGetAllProcessesNt6Response {
            status: 0,
            processes: Some(vec![process, ServerProcess::default()]),
            succeeded: true,
        },
    );
    m.check(
        &WinStationOpenSessionDirectoryRequest {
            server,
            server_name: RoomyText::new(SESSION_DIRECTORY_ROOM, "BROKER"),
        },
        &done,
    );
    m.assert_all(WINSTATION, WINSTATION_READS, WINSTATION_ACTIONS);
}

/// The functions that came before the messages write and read the same.
#[test]
fn older_functions() {
    for syntax in SYNTAXES {
        let request = ShowMessageBoxRequest {
            session: HANDLE,
            title: "Hi".into(),
            message: "Yes".into(),
            style: 0x40,
            timeout: 5,
            do_not_wait: 1,
        };
        let message_box = MessageBox {
            title: "Hi",
            message: "Yes",
            style: 0x40,
            timeout: 5,
            wait: false,
        };
        assert_eq!(
            request.encode(syntax).unwrap(),
            show_message_box_stub(syntax, &HANDLE, &message_box).unwrap()
        );
        assert_eq!(
            ShowMessageBoxRequest::decode(syntax, &request.encode(syntax).unwrap()).unwrap(),
            request
        );
    }
}

/// The successes of Windows that are not 0, and its answer for a method that it no longer has.
#[test]
fn failures() {
    for (status, failure) in [
        (0, None),
        (1, None),
        (0x1000_0000, None),
        (FAILURE, Some(FAILURE)),
        (0x8000_0000, Some(0x8000_0000)),
    ] {
        assert_eq!(StatusResponse { status }.failure(), failure);
    }
    let gone = WinStationResponse::failed(0);
    assert_eq!(gone.failure(), Some(0));
    let done = WinStationResponse {
        status: FAILURE,
        succeeded: true,
    };
    assert_eq!(done.failure(), None);
}

#[test]
fn counts_that_lie() {
    for syntax in SYNTAXES {
        // The number of sessions is not that of the array.
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(vec![1i32, 2])).unwrap();
        e.write_value(&3u32).unwrap();
        e.write_value(&0u32).unwrap();
        GetSessionIdsResponse::decode(syntax, &e.into_inner()).unwrap_err();
        // A failure has no array, and its count may be anything.
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&None::<Vec<i32>>).unwrap();
        e.write_value(&3u32).unwrap();
        e.write_value(&FAILURE).unwrap();
        let response = GetSessionIdsResponse::decode(syntax, &e.into_inner()).unwrap();
        assert_eq!((response.session_ids, response.status), (None, FAILURE));
        // Above the range of the IDL.
        let request = GetSessionIdsRequest {
            filter: NdrEnum(0),
            max_entries: 0x1_0000,
        };
        request.encode(syntax).unwrap_err();
        let request = Shadow2Request::default();
        assert!(request.encode(syntax).is_err(), "an invitation of 0 characters");
        let request = LogonIdFromWinStationNameRequest {
            server: HANDLE,
            name: Characters::room(257),
        };
        request.encode(syntax).unwrap_err();
    }
}

#[test]
fn debug_shows_no_text() {
    let texts = [
        format!("{:?}", SecretText::from("hidden")),
        format!("{:?}", Characters::terminated("hidden")),
        format!("{:?}", RoomyText::new(20, "hidden")),
        format!("{:?}", FixedPassword::<15>("hidden".to_owned())),
    ];
    for text in texts {
        assert!(!text.contains("hidden"), "{text}");
    }
    assert_eq!(LegacyName::alignment(NdrSyntax::Ndr64), 8);
}
