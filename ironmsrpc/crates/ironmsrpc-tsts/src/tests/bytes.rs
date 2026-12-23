//! Stubs built by hand from the IDL ([MS-TSTS] 6), without the NDR types of the crate.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrEnum, NdrSyntax, RpcUnicodeString, VaryingArray, WideString,
};

use crate::*;

/// Writes NDR by hand. Alignment is explicit: `align` in both syntaxes, `wide` in NDR64 only.
struct Hand {
    out: Vec<u8>,
    ndr64: bool,
    referent: u8,
}

impl Hand {
    fn align(&mut self, to: usize) -> &mut Self {
        while !self.out.len().is_multiple_of(to) {
            self.out.push(0);
        }
        self
    }

    fn wide(&mut self, to: usize) -> &mut Self {
        if self.ndr64 { self.align(to) } else { self }
    }

    fn u8(&mut self, value: u8) -> &mut Self {
        self.out.push(value);
        self
    }

    fn u16(&mut self, value: u16) -> &mut Self {
        self.align(2).bytes(&value.to_le_bytes())
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.align(4).bytes(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.align(8).bytes(&value.to_le_bytes())
    }

    fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.out.extend(bytes);
        self
    }

    /// A conformance, a variance or an enumeration-sized count: 4 bytes, or 8 in NDR64.
    fn count(&mut self, value: u32) -> &mut Self {
        if self.ndr64 {
            self.u64(value.into())
        } else {
            self.u32(value)
        }
    }

    /// The next referent of a unique pointer.
    fn pointer(&mut self) -> &mut Self {
        let id = 0x20000 + 4 * u32::from(self.referent);
        self.referent += 1;
        self.count(id)
    }

    fn null(&mut self) -> &mut Self {
        self.count(0)
    }

    fn enumeration(&mut self, value: u16) -> &mut Self {
        if self.ndr64 {
            self.u32(value.into())
        } else {
            self.u16(value)
        }
    }

    fn units(&mut self, text: &str) -> &mut Self {
        for unit in text.encode_utf16() {
            self.u16(unit);
        }
        self
    }

    /// `WCHAR[n]`.
    fn fixed(&mut self, text: &str, n: usize) -> &mut Self {
        self.align(2);
        let end = self.out.len() + 2 * n;
        self.units(text);
        self.out.resize(end, 0);
        self
    }

    /// A `[string]`: the maximum count, the offset, the actual count and the NUL.
    fn string(&mut self, text: &str, room: u32) -> &mut Self {
        let length = u32::try_from(text.encode_utf16().count()).unwrap() + 1;
        self.count(room).count(0).count(length).units(text).u16(0)
    }

    fn handle(&mut self) -> &mut Self {
        self.u32(0).bytes(&HANDLE.uuid.to_le_bytes())
    }
}

const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(1, 2, 3, [4; 8]),
};

fn check<M: Message + PartialEq + core::fmt::Debug>(message: &M, by_hand: impl Fn(&mut Hand)) {
    for (syntax, ndr64) in [(NdrSyntax::Ndr20, false), (NdrSyntax::Ndr64, true)] {
        let mut hand = Hand {
            out: Vec::new(),
            ndr64,
            referent: 0,
        };
        by_hand(&mut hand);
        assert_eq!(message.encode(syntax).unwrap(), hand.out, "{syntax:?} {message:?}");
        assert_eq!(M::decode(syntax, &hand.out).unwrap(), *message);
    }
}

#[test]
fn session() {
    check(
        &ConnectSessionRequest {
            session: HANDLE,
            target_session_id: 3,
            password: "pw".into(),
        },
        |h| {
            h.handle().u32(3).string("pw", 3);
        },
    );
    check(
        &GetUserNameResponse {
            user_name: Some(WideString::from("al")),
            domain: Some(WideString::from("D")),
            status: 0,
        },
        |h| {
            h.pointer().string("al", 3).pointer().string("D", 2).u32(0);
        },
    );
    check(
        &GetTimesResponse {
            times: SessionTimes {
                connect_time: FileTime(1),
                disconnect_time: FileTime(2),
                logon_time: FileTime(3),
            },
            status: 5,
        },
        |h| {
            h.u64(1).u64(2).u64(3).u32(5);
        },
    );
    // The header of a counter is a structure of its own: its boolean is followed by padding, and the start time is
    // aligned to 8.
    let counter = SessionCounter {
        header: CounterHeader { id: 4, succeeded: true },
        value: 6,
        start_time: FileTime(7),
    };
    check(
        &GetSessionCountersRequest {
            counters: vec![counter, counter],
        },
        |h| {
            h.count(2).align(8);
            h.u32(4).u8(1).u32(6).u64(7);
            h.u32(4).u8(1).u32(6).u64(7);
            h.u32(2);
        },
    );
    check(
        &GetActivityIdResponse {
            activity_id: HANDLE.uuid,
            status: 0,
        },
        |h| {
            h.bytes(&HANDLE.uuid.to_le_bytes()).u32(0);
        },
    );
    check(
        &GetSessionInformationExResponse {
            information: SessionInformationEx {
                session_state: 4,
                session_flags: 1,
                session_name: "RDP-Tcp#3".into(),
                domain: "D".into(),
                user_name: "bob".into(),
                connect_time: FileTime(1),
                disconnect_time: FileTime(2),
                logon_time: FileTime(3),
                last_input_time: FileTime(4),
                protocol_data_size: 3,
                protocol_data: Some(vec![7, 8, 9]),
            }
            .into(),
            status: 0,
        },
        |h| {
            // The level, the discriminant, which NDR64 aligns as the largest arm, and the arm, aligned to 8 for its
            // times.
            h.u32(1).wide(8).u32(1).align(8);
            h.u32(4).u32(1).fixed("RDP-Tcp#3", 33).fixed("D", 18).fixed("bob", 21);
            h.u64(1).u64(2).u64(3).u64(4).u32(3).pointer().align(8);
            h.count(3).bytes(&[7, 8, 9]).u32(0);
        },
    );
}

#[test]
fn enumeration() {
    let guid = terminal_type::SERVICE;
    check(
        &GetEnumResultExResponse {
            sessions: Some(vec![
                SessionInfoEx::Level3(SessionLevel3 {
                    session_id: 1,
                    state: 2,
                    name: "Console".into(),
                    source: 3,
                    full_desktop: 1,
                    session_type: guid,
                    protocol_data_size: 2,
                    protocol_data: Some(vec![5, 6]),
                })
                .into(),
            ]),
            status: 0,
        },
        |h| {
            h.pointer().count(1);
            h.u32(3).wide(8).u32(3).wide(8);
            h.u32(1).u32(2).fixed("Console", 33).u32(3).u32(1);
            h.bytes(&guid.to_le_bytes()).u32(2).pointer();
            h.count(2).bytes(&[5, 6]).u32(1).u32(0);
        },
    );
    // Without a pointer nothing is aligned to 8.
    check(
        &GetEnumResultResponse {
            sessions: Some(vec![
                SessionInfo::Level2(SessionLevel2 {
                    session_id: 1,
                    state: 2,
                    name: "Console".into(),
                    source: 3,
                    full_desktop: 1,
                    session_type: guid,
                })
                .into(),
            ]),
            status: 0,
        },
        |h| {
            h.pointer().count(1).u32(2).u32(2).u32(1).u32(2).fixed("Console", 33);
            h.u32(3).u32(1).bytes(&guid.to_le_bytes()).u32(1).u32(0);
        },
    );
    check(
        &GetSessionIdsRequest {
            filter: NdrEnum(0),
            max_entries: 9,
        },
        |h| {
            h.enumeration(0).u32(9);
        },
    );
    check(
        &GetSessionIdsResponse {
            session_ids: Some(vec![0, 1]),
            status: 0,
        },
        |h| {
            h.pointer().count(2).u32(0).u32(1).u32(2).u32(0);
        },
    );
    check(
        &GetAllSessionsResponse {
            level: 2,
            sessions: Some(vec![
                ExecEnvInfo::Level2(ExecEnvLevel2 {
                    exec_env_id: 1,
                    state: 4,
                    session_name: "S".into(),
                    abs_session_id: 5,
                    host_name: "H".into(),
                    user_name: "U".into(),
                    domain_name: "D".into(),
                    farm_name: "F".into(),
                })
                .into(),
            ]),
            status: 0,
        },
        |h| {
            h.u32(2).pointer().count(1).u32(2).u32(2);
            h.u32(1).u32(4).fixed("S", 33).u32(5);
            h.fixed("H", 33).fixed("U", 33).fixed("D", 33).fixed("F", 33);
            h.u32(1).u32(0);
        },
    );
    check(
        &GetAllSessionsExResponse {
            sessions: Some(vec![
                ExecEnvInfoEx::Level1(ExecEnvExLevel1 {
                    exec_env_id: 1,
                    state: 4,
                    abs_session_id: 5,
                    session_name: Some(RoomyText::new(EXEC_ENV_TEXT_ROOM, "S")),
                    host_name: None,
                    user_name: Some(RoomyText::new(EXEC_ENV_TEXT_ROOM, "U")),
                    domain_name: None,
                    farm_name: None,
                })
                .into(),
            ]),
            status: 0,
        },
        |h| {
            h.pointer().count(1).u32(1).wide(8).u32(1).wide(8);
            h.u32(1).u32(4).u32(5).pointer().null().pointer().null().null();
            h.string("S", 257).string("U", 257).u32(1).u32(0);
        },
    );
}

#[test]
fn notification() {
    check(
        &WaitAsyncNotificationResponse {
            changes: Some(vec![SessionChange {
                session_id: 3,
                notification: notify::LOGON,
            }]),
            status: 0,
        },
        |h| {
            h.pointer().count(1).u32(3).u32(8).u32(1).u32(0);
        },
    );
}

#[test]
fn connection_manager() {
    check(
        &BufferResponse {
            buffer: Some(vec![1, 2, 3]),
            status: 0,
        },
        |h| {
            h.pointer().count(3).bytes(&[1, 2, 3]).u32(3).u32(0);
        },
    );
    check(
        &GetAllListenersResponse {
            listeners: Some(vec![
                Listener {
                    id: 65536,
                    listening: 1,
                    name: "RDP-Tcp".into(),
                }
                .into(),
                ListenerEnum {
                    level: 9,
                    listener: None,
                },
            ]),
            status: 0,
        },
        |h| {
            h.pointer().count(2);
            h.u32(1).u32(1).u32(65536).u32(1).fixed("RDP-Tcp", 33);
            h.u32(9).u32(9);
            h.u32(2).u32(0);
        },
    );
    check(
        &GetUserCertificatesResponse {
            certificate_count: 1,
            certificates: Some(vec![0x30]),
            status: 0,
        },
        |h| {
            h.u32(1).pointer().count(1).u8(0x30).u32(1).u32(0);
        },
    );
    check(
        &QuerySessionDataRequest {
            session_id: 3,
            data_type: NdrEnum(session_data::VIRTUALDATA),
            input: Some(vec![b'a', 0]),
            data_size: 16,
        },
        |h| {
            h.u32(3)
                .enumeration(2)
                .pointer()
                .count(2)
                .bytes(&[b'a', 0])
                .u32(2)
                .u32(16);
        },
    );
    check(
        &QuerySessionDataResponse {
            data: ConformantVaryingArray {
                max_count: 16,
                offset: 0,
                items: vec![1, 2, 3],
            },
            required_size: 3,
            status: 0,
        },
        |h| {
            // An array parameter is a reference: no referent.
            h.count(16).count(0).count(3).bytes(&[1, 2, 3]).u32(3).u32(3).u32(0);
        },
    );
}

#[test]
fn session_ip() {
    check(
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
        |h| {
            h.wide(8).u32(1).u32(3).u32(1);
            // The family, and the IPv4 arm: aligned to 4 for its address.
            h.wide(4).u16(2).align(4).u16(0).u32(0x0902_00C0).bytes(&[0; 8]);
            h.u32(24).u32(6).count(0).count(6).bytes(&[1, 2, 3, 4, 5, 6]);
            h.u32(7).u32(8).u32(9).wide(8).u32(0);
        },
    );
}

#[test]
fn shadow() {
    check(
        &Shadow2Request {
            target_session_id: 3,
            control: ShadowControl::TakeControl.into(),
            permission: ShadowPermission::RequestPermission.into(),
            invitation_size: 8192,
        },
        |h| {
            h.u32(3).enumeration(1).enumeration(1).u32(8192);
        },
    );
    check(
        &Shadow2Response {
            answer: ShadowAnswer::SessionAlreadyControlled.into(),
            invitation: RoomyText::new(8192, "<E/>"),
            status: 0,
        },
        |h| {
            h.enumeration(6).string("<E/>", 8192).u32(0);
        },
    );
}

#[test]
fn winstation() {
    let server = HANDLE;
    check(
        &WinStationEnumerateRequest {
            server,
            entries: 1,
            sessions: Some(vec![0; 3]),
            index: 4,
        },
        |h| {
            h.handle().u32(1).pointer().count(3).bytes(&[0; 3]).u32(3).u32(4);
        },
    );
    check(
        &WinStationEnumerateResponse {
            status: ntstatus::NO_MORE_ENTRIES,
            entries: 1,
            sessions: Some(vec![0; 3]),
            index: 4,
            succeeded: true,
        },
        |h| {
            h.u32(0x8000_001A)
                .u32(1)
                .pointer()
                .count(3)
                .bytes(&[0; 3])
                .u32(3)
                .u32(4)
                .u8(1);
        },
    );
    // The name is counted in characters, with its NUL.
    check(
        &LogonIdFromWinStationNameRequest {
            server,
            name: Characters::terminated("ab"),
        },
        |h| {
            h.handle().count(3).units("ab\0").u32(3);
        },
    );
    // The texts are counted in bytes, so the arrays have as many characters.
    check(
        &WinStationSendMessageRequest {
            server,
            session_id: 3,
            title: Characters::in_bytes("ab"),
            message: Characters::in_bytes("c"),
            style: 1,
            timeout: 2,
            do_not_wait: true,
        },
        |h| {
            h.handle().u32(3).count(4).units("ab\0\0").u32(4);
            h.count(2).units("c\0").u32(2).u32(1).u32(2).u8(1);
        },
    );
    check(
        &WinStationShadowRequest {
            server,
            session_id: 1,
            target_server: None,
            target_session_id: 3,
            hot_key: 0x6A,
            hot_key_modifiers: 2,
        },
        |h| {
            h.handle().u32(1).null().u32(0).u32(3).u8(0x6A).u16(2);
        },
    );
    check(
        &WinStationQueryInformationResponse {
            status: 0,
            buffer: Some(vec![1, 2]),
            return_length: 2,
            succeeded: true,
        },
        |h| {
            h.u32(0).pointer().count(2).bytes(&[1, 2]).u32(2).u8(1);
        },
    );
    check(
        &WinStationGetProcessSidRequest {
            server,
            process_id: 9,
            start_time: FileTime(8),
            sid: Some(vec![0; 2]),
            size_needed: 0,
        },
        |h| {
            h.handle().u32(9).u64(8).pointer().count(2).bytes(&[0; 2]).u32(2).u32(0);
        },
    );
    check(
        &WinStationGetTermSrvCountersValueRequest {
            server,
            counters: vec![SessionCounter::query(4)],
        },
        |h| {
            h.handle().u32(1).count(1).align(8).u32(4).u8(0).u32(0).u64(0);
        },
    );
    check(
        &WinStationGetLanAdapterNameResponse {
            status: 0,
            name: Some(Characters::terminated("a")),
            succeeded: true,
        },
        |h| {
            h.u32(0).u32(2).pointer().count(2).units("a\0").u8(1);
        },
    );
    check(
        &WinStationCloseServerExResponse {
            server: ContextHandle::default(),
            status: 0,
            succeeded: true,
        },
        |h| {
            h.bytes(&[0; 20]).u32(0).u8(1);
        },
    );
    check(
        &WinStationGetMachinePolicyResponse {
            policy: vec![1, 2, 3],
            succeeded: true,
        },
        |h| {
            h.count(3).bytes(&[1, 2, 3]).u8(1);
        },
    );
    check(
        &WinStationOpenSessionDirectoryRequest {
            server,
            server_name: RoomyText::new(SESSION_DIRECTORY_ROOM, "ab"),
        },
        |h| {
            h.handle().string("ab", 65);
        },
    );
}

/// `TS_ALL_PROCESSES_INFO` in NDR20: the older string counts its characters as its bytes.
#[test]
fn legacy_process() {
    let process = ServerProcess {
        information: Some(ProcessInformation {
            image_name: RpcUnicodeString::from("ab"),
            process_id: 9,
            ..ProcessInformation::default()
        }),
        sid_size: 2,
        sid: Some(vec![5, 6]),
    };
    let response = WinStationGetAllProcessesResponse {
        status: 0,
        processes: Some(vec![process.clone().into()]),
        succeeded: true,
    };
    let stub = response.encode(NdrSyntax::Ndr20).unwrap();
    let mut hand = Hand {
        out: Vec::new(),
        ndr64: false,
        referent: 0,
    };
    // The result, the number of processes, and the array with its element.
    hand.u32(0).u32(1).pointer().count(1).pointer().u32(2).pointer();
    assert_eq!(stub[..hand.out.len()], hand.out);
    // The name: 6 bytes with its NUL, and an array of 6 characters. Then the SID and the result.
    let mut end = Hand {
        out: Vec::new(),
        ndr64: false,
        referent: 0,
    };
    end.count(6)
        .count(0)
        .count(6)
        .units("ab\0\0\0\0")
        .count(2)
        .bytes(&[5, 6])
        .u8(1);
    assert!(stub.ends_with(&end.out));
    let decoded = WinStationGetAllProcessesResponse::decode(NdrSyntax::Ndr20, &stub).unwrap();
    assert_eq!(decoded.processes.unwrap(), [process.into()]);
}
